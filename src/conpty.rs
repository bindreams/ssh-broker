//! conpty: hand-rolled ConPTY#2 host for the agent's PTY path (Windows-only).
//!
//! `PtySession` creates a pseudoconsole, spawns the configured shell into it (inheriting
//! the agent's session-1 token → working DPAPI/profile + no RedirectionGuard), and
//! exposes its input/output pipes + resize + exit code to the agent's relay.
//!
//! Productionized from the feasibility spike with these hard requirements met:
//!  - `UpdateProcThreadAttribute` lpValue is the **HPCON value** (`hpc.0 as *const c_void`),
//!    never `&hpc` — the root cause of the 0xC0000142 DLL-init failure (microsoft/terminal
//!    diff). Std handles are nulled + `STARTF_USESTDHANDLES` set (microsoft/terminal#4380),
//!    since over SSH the agent's stdio are pipes that must not bleed into the child.
//!  - **RAII on every path:** `OwnedHandle`/`Pseudoconsole`/`OwnedAttrList` free pipes, the
//!    pseudoconsole (a conhost process), and the attribute list on every `?` early return.
//!  - **`write_all` loops** on the returned byte count (a short write drops VT tail bytes).
//!  - Decomposed (pipe / pseudoconsole / attribute-list / spawn).
//!
//! Relay threading + cancellation + the close-then-drain teardown ordering live in the
//! agent (it owns the pump threads); `PtySession` provides the cancelable primitive
//! (`close_pty` makes the output pipe hit EOF) and the raw handles for those threads.
//!
//! Session placement is NOT a ConPTY constraint. A pseudoconsole created in session 0 can
//! host a child launched into a *different* (interactive) session: with a SYSTEM process
//! using `WTSQueryUserToken` + `CreateProcessAsUserW`, the child landed in the console
//! session (confirmed parent-side via `ProcessIdToSessionId`), exited 0, and its VT came
//! back through the session-0 pseudoconsole byte-identical to a same-session control.
//! The agent still runs *inside* the target session, but by choice, not necessity: that
//! keeps the relay at the user's privilege instead of SYSTEM's, and inherits the real
//! profile/environment for free (`CreateProcessAsUserW` with a null environment block
//! hands the child SYSTEM's environment, not the user's).

use std::fs::File;
use std::path::Path;

use anyhow::Context;

use crate::handle_value::HandleValue;
use crate::session_host;
use crate::session_host::start::HostProcess;
use crate::session_host::wire::{Request, write_message};
use crate::shell::StartError;
use crate::winutil::{
    ChildConsole, OwnedHandle, SessionToken, UnelevatedToken, contain_and_resume, spawn_suspended, wait_for_exit,
};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows::Win32::System::Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole};
use windows::Win32::System::Pipes::CreatePipe;

// windows-rs 0.62 does not export these as plain flag values usable with the `u32`/`usize`
// FFI parameters, so they are named here with their documented winnt/consoleapi values.
/// `PSEUDOCONSOLE_RESIZE_QUIRK` (consoleapi.h) — fixes resize-reflow artifacts.
const PSEUDOCONSOLE_RESIZE_QUIRK: u32 = 0x0002;
/// `PSEUDOCONSOLE_WIN32_INPUT_MODE` — accept win32-input-mode CSI input sequences.
const PSEUDOCONSOLE_WIN32_INPUT_MODE: u32 = 0x0004;
/// `PSEUDOCONSOLE_PASSTHROUGH_MODE` (build ≥ 22621) — relay the child's VT directly.
const PSEUDOCONSOLE_PASSTHROUGH_MODE: u32 = 0x0008;

// ── the pseudoconsole (pipe/process handles use winutil::OwnedHandle) ────────────────

/// The pseudoconsole of a session. Closing it, by [`Pseudoconsole::close`] or a drop, makes the output pipe deliver
/// its buffered tail and then end; the close can wait until that output is read, so somebody must be reading it.
pub struct Pseudoconsole(Place);

/// Where a pseudoconsole is open.
enum Place {
    Here(LocalPseudoconsole),
    /// In a session host, which resizes it when the pipe of its requests says so and closes it when the pipe ends.
    InHost(File),
}

impl Pseudoconsole {
    /// Resize the pseudoconsole.
    pub fn resize(&self, cols: u16, rows: u16) -> anyhow::Result<()> {
        match &self.0 {
            Place::Here(console) => console.resize(cols, rows),
            Place::InHost(requests) => write_message(&mut &*requests, &Request::Resize { cols, rows }),
        }
    }

    /// Close the pseudoconsole.
    pub fn close(self) {
        drop(self);
    }
}

/// A pseudoconsole open in this process, closed by its drop.
pub(crate) struct LocalPseudoconsole(HPCON);

impl LocalPseudoconsole {
    /// Open a pseudoconsole of `cols`x`rows` that reads its input from `input` and writes its output to `output`.
    /// It keeps handles of its own to both: close these, or the output never ends.
    pub(crate) fn open(
        cols: u16,
        rows: u16,
        input: &OwnedHandle,
        output: &OwnedHandle,
    ) -> windows::core::Result<LocalPseudoconsole> {
        // SAFETY: both are open handles, which the call duplicates.
        unsafe { create_pty(coord(cols, rows), input.0, output.0) }.map(LocalPseudoconsole)
    }

    /// Resize the pseudoconsole.
    pub(crate) fn resize(&self, cols: u16, rows: u16) -> anyhow::Result<()> {
        // SAFETY: the pseudoconsole is open for as long as `self` lives.
        unsafe { ResizePseudoConsole(self.0, coord(cols, rows)) }.context("resize the pseudoconsole")
    }
}

impl Drop for LocalPseudoconsole {
    fn drop(&mut self) {
        // SAFETY: open until here, and closed once.
        unsafe { ClosePseudoConsole(self.0) };
    }
}

/// The size as the console API takes it: a dimension of zero is refused, so it becomes one.
fn coord(cols: u16, rows: u16) -> COORD {
    COORD {
        X: cols.max(1) as i16,
        Y: rows.max(1) as i16,
    }
}

// ── decomposed steps ─────────────────────────────────────────────────────────────────

/// Create an anonymous pipe, returning (read end, write end) as owned handles.
pub(crate) unsafe fn create_pipe_pair() -> windows::core::Result<(OwnedHandle, OwnedHandle)> {
    let mut read = HANDLE::default();
    let mut write = HANDLE::default();
    unsafe { CreatePipe(&mut read, &mut write, None, 0)? };
    Ok((OwnedHandle(read), OwnedHandle(write)))
}

/// Create the pseudoconsole, trying the full modern flag set and falling back to the base
/// flags if passthrough is unavailable.
unsafe fn create_pty(size: COORD, in_read: HANDLE, out_write: HANDLE) -> windows::core::Result<HPCON> {
    let full = PSEUDOCONSOLE_RESIZE_QUIRK | PSEUDOCONSOLE_WIN32_INPUT_MODE | PSEUDOCONSOLE_PASSTHROUGH_MODE;
    match unsafe { CreatePseudoConsole(size, in_read, out_write, full) } {
        Ok(h) => Ok(h),
        Err(_) => {
            let base = PSEUDOCONSOLE_RESIZE_QUIRK | PSEUDOCONSOLE_WIN32_INPUT_MODE;
            unsafe { CreatePseudoConsole(size, in_read, out_write, base) }
        }
    }
}

/// Write the whole buffer to `handle`, looping on the returned byte count. Returns false
/// on a write failure or a 0-byte write (broken pipe), so the relay stops cleanly rather
/// than dropping the tail of a VT sequence.
pub fn write_all_handle(handle: isize, mut buf: &[u8]) -> bool {
    let h = HANDLE(handle as *mut core::ffi::c_void);
    while !buf.is_empty() {
        let mut written = 0u32;
        if unsafe { WriteFile(h, Some(buf), Some(&mut written), None) }.is_err() || written == 0 {
            return false;
        }
        buf = &buf[written as usize..];
    }
    true
}

/// Read up to `buf.len()` bytes from `handle`; returns 0 on EOF or error (the relay treats
/// a closed/broken output pipe as end-of-stream).
pub fn read_handle(handle: isize, buf: &mut [u8]) -> usize {
    let h = HANDLE(handle as *mut core::ffi::c_void);
    let mut n = 0u32;
    if unsafe { ReadFile(h, Some(buf), Some(&mut n), None) }.is_err() {
        return 0;
    }
    n as usize
}

/// Create the program of `line` suspended in `console`, optionally in `cwd`, and return its process and primary
/// thread. It inherits `inherit` besides, an inheritable handle; the rest is as for [`spawn_suspended`].
pub(crate) fn create_suspended(
    line: &str,
    console: &LocalPseudoconsole,
    cwd: Option<&Path>,
    inherit: Option<&OwnedHandle>,
    as_user: Option<&UnelevatedToken>,
    extra_env: &[(&str, &str)],
) -> Result<(OwnedHandle, OwnedHandle), StartError> {
    // A handle besides the pseudoconsole's, when `inherit` names one.
    let inherited: Option<[HANDLE; 1]> = inherit.map(|handle| [handle.0]);
    // Null standard handles: over SSH the agent's own are pipes that must not bleed into the child
    // (microsoft/terminal#4380).
    let null = HANDLE::default();
    // SAFETY: `console` is open for the call, and the caller's handle to inherit is open and inheritable.
    unsafe {
        spawn_suspended(
            line,
            cwd,
            ChildConsole::Pseudo(console.0),
            [null; 3],
            inherited.as_ref().map_or(&[], |handles| handles.as_slice()),
            as_user,
            extra_env,
        )
    }
}

// ── PtySession ─────────────────────────────────────────────────────────────────────

/// What a session starts in its pseudoconsole.
#[derive(Clone, Copy)]
pub enum Program<'a> {
    /// The program of this command line.
    Line(&'a str),
    /// A program that inherits `handle` (an inheritable handle of this process, such as
    /// [`crate::winutil::Handoff::read`]) and is told its value on its command line, which `line` makes from it. The
    /// value is the one the program's parent has, and on an interactive logon the parent is a session host.
    WithHandle {
        handle: &'a OwnedHandle,
        line: &'a dyn Fn(HandleValue) -> String,
    },
}

/// A program just started, with the pseudoconsole it is in.
struct Started {
    process: OwnedHandle,
    thread: OwnedHandle,
    /// The program was put in it before it ran (`contain_and_resume`), or anything it forks first escapes containment.
    job: cosca::Job,
    console: Pseudoconsole,
    /// The session host that created it, if one did.
    host: Option<HostProcess>,
}

/// Start `program` in a pseudoconsole of this process's own over the pipe ends `input` and `output`, which are closed
/// here: the pseudoconsole has its own.
fn start_here(
    program: Program<'_>,
    (cols, rows): (u16, u16),
    (input, output): (OwnedHandle, OwnedHandle),
    cwd: Option<&Path>,
    as_user: Option<&UnelevatedToken>,
    extra_env: &[(&str, &str)],
) -> Result<Started, StartError> {
    let console = LocalPseudoconsole::open(cols, rows, &input, &output)?;
    drop((input, output));
    let (process, thread) = match program {
        Program::Line(line) => create_suspended(line, &console, cwd, None, as_user, extra_env),
        Program::WithHandle { handle, line } => {
            let line = line(HandleValue::of(handle.0).map_err(|e| StartError::Other(e.into()))?);
            create_suspended(&line, &console, cwd, Some(handle), as_user, extra_env)
        }
    }?;
    // SAFETY: the live handles of the program just created suspended.
    let job = unsafe { contain_and_resume(process.0, thread.0, "shell") }?;
    Ok(Started {
        process,
        thread,
        job,
        console: Pseudoconsole(Place::Here(console)),
        host: None,
    })
}

/// A shell hosted in a pseudoconsole. Holds the pseudoconsole, the child process/thread,
/// and the parent's input-write / output-read pipe ends.
pub struct PtySession {
    /// `None` once taken or closed.
    console: Option<Pseudoconsole>,
    process: OwnedHandle,
    /// Kernel-enforced containment for the shell and everything it spawns. Teardown always
    /// reaps the whole tree; a normal exit is no different from a disconnect here, for the
    /// measured reason in `agent::reap_tree`.
    job: std::sync::Arc<cosca::Job>,
    _thread: OwnedHandle,
    in_write: OwnedHandle,
    out_read: OwnedHandle,
    /// The session host that created the shell, if one did: held until this drops, after the last of the output was
    /// read.
    host: Option<HostProcess>,
}

impl PtySession {
    /// Spawn `program` in a fresh pseudoconsole of `cols`x`rows`, optionally in `cwd`. The child runs with the token
    /// `on` says and inherits the agent's environment, with `extra_env` put over it (see [`spawn_suspended`]), and
    /// no handle but the pseudoconsole's and the one `program` names.
    pub fn spawn(
        program: Program<'_>,
        cols: u16,
        rows: u16,
        cwd: Option<&Path>,
        on: SessionToken<'_>,
        extra_env: &[(&str, &str)],
    ) -> Result<PtySession, StartError> {
        unsafe {
            let (in_read, in_write) = create_pipe_pair()?;
            let (out_read, out_write) = create_pipe_pair()?;

            // The pseudoconsole owns the child-side ends; the parent keeps in_write+out_read.
            let (size, ends) = ((cols, rows), (in_read, out_write));
            let started = match on {
                SessionToken::Own => start_here(program, size, ends, cwd, None, extra_env)?,
                SessionToken::Cut(token) => start_here(program, size, ends, cwd, Some(token), extra_env)?,
                SessionToken::Interactive(logon) => {
                    let hosted = session_host::start::terminal(logon, program, size, ends, cwd, extra_env)?;
                    Started {
                        job: hosted.contain_and_resume("shell")?,
                        process: hosted.process,
                        thread: hosted.thread,
                        console: Pseudoconsole(Place::InHost(hosted.requests)),
                        host: Some(hosted.host),
                    }
                }
            };

            Ok(PtySession {
                console: Some(started.console),
                process: started.process,
                _thread: started.thread,
                job: std::sync::Arc::new(started.job),
                in_write,
                out_read,
                host: started.host,
            })
        }
    }

    /// Raw output-read handle (as `isize`) for the agent's reader thread.
    pub fn out_read_raw(&self) -> isize {
        self.out_read.0.0 as isize
    }

    /// Raw handle (as `isize`) of the shell's process, valid until the session is dropped; for a test
    /// that has to see the shell end.
    pub fn process_raw(&self) -> isize {
        self.process.0.0 as isize
    }

    /// Raw input-write handle (as `isize`) for forwarding decoded input.
    pub fn in_write_raw(&self) -> isize {
        self.in_write.0.0 as isize
    }

    /// Hand the pseudoconsole to the caller, who then owns closing it: the agent shares it (behind a mutex)
    /// between the resize and teardown paths. `None` once it was taken or closed.
    pub fn take_console(&mut self) -> Option<Pseudoconsole> {
        self.console.take()
    }

    /// Resize the pseudoconsole. An error once it was taken or closed.
    pub fn resize(&self, cols: u16, rows: u16) -> anyhow::Result<()> {
        self.console
            .as_ref()
            .context("the session has no pseudoconsole any more")?
            .resize(cols, rows)
    }

    /// Block until the child exits and return its exit code (bit-preserving `u32`→`i32`).
    pub fn wait(&self) -> windows::core::Result<i32> {
        wait_for_exit(&self.process).map(|code| code as i32)
    }

    /// End the session host and return its exit code; `None` for a session without one. Call it once the pseudoconsole
    /// is closed and the output was read to its end. Any code but 0 is that of a host that ended before, and took the
    /// pseudoconsole with it.
    pub fn end_host(&mut self) -> Option<windows::core::Result<u32>> {
        self.host.take().map(HostProcess::end)
    }

    /// A share of the containment handle, for a relay thread that must tear the tree down
    /// without owning the session.
    pub fn job(&self) -> std::sync::Arc<cosca::Job> {
        std::sync::Arc::clone(&self.job)
    }

    /// Close the pseudoconsole. This makes the output pipe deliver its buffered tail and
    /// then hit EOF, so the agent's reader thread ends and can be joined. Idempotent.
    pub fn close_pty(&mut self) {
        self.console = None;
    }
}

#[cfg(test)]
#[path = "conpty_tests.rs"]
mod conpty_tests;
