//! pipes: redirected-pipe EXEC child (Windows-only). Spawns the configured shell with
//! stdin/stdout/stderr wired to anonymous pipes, inheriting the agent's session-1 token.
//!
//! Inheritance is restricted to EXACTLY the three std-handle pipe ends via
//! `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, so the listening socket and other connections'
//! handles are never leaked into the child — even under concurrent EXEC spawns, where a
//! global inheritable-flag approach would race.

use crate::session_host;
use crate::session_host::start::HostProcess;
use crate::shell::StartError;
use crate::winutil::{
    ChildConsole, OwnedHandle, SessionToken, UnelevatedToken, contain_and_resume, spawn_suspended, wait_for_exit,
};
use std::path::Path;
use windows::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows::Win32::System::Pipes::CreatePipe;

/// A child process with redirected stdin/stdout/stderr (the EXEC path).
pub struct ExecChild {
    process: OwnedHandle,
    /// Kernel-enforced containment for the command and everything it spawns. Teardown always
    /// reaps the whole tree; a normal exit is no different from a disconnect here, for the
    /// measured reason in `agent::reap_tree`.
    job: std::sync::Arc<cosca::Job>,
    _thread: OwnedHandle,
    stdin_write: Option<OwnedHandle>,
    stdout_read: OwnedHandle,
    stderr_read: OwnedHandle,
    /// The session host that created the command, if one did: held until this drops, after the last of the output was
    /// read.
    pub(crate) host: Option<HostProcess>,
}

/// Create an anonymous pipe (read, write) as owned handles.
unsafe fn create_pipe() -> windows::core::Result<(OwnedHandle, OwnedHandle)> {
    let mut read = HANDLE::default();
    let mut write = HANDLE::default();
    unsafe { CreatePipe(&mut read, &mut write, None, 0)? };
    Ok((OwnedHandle(read), OwnedHandle(write)))
}

/// Mark a handle inheritable.
pub(crate) unsafe fn set_inheritable(h: HANDLE) -> windows::core::Result<()> {
    unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }
}

/// Create the program of `line` suspended with `ends` (its standard input, output and error, which must be
/// inheritable), and return its process and primary thread; the rest is as for [`ExecChild::spawn`]. The caller
/// closes `ends` after it, or the program's output never ends.
pub(crate) fn create_suspended(
    line: &str,
    ends: &[OwnedHandle; 3],
    cwd: Option<&Path>,
    as_user: Option<&UnelevatedToken>,
    extra_env: &[(&str, &str)],
) -> Result<(OwnedHandle, OwnedHandle), StartError> {
    // Inherit EXACTLY these three handles, so the listening socket and other connections'
    // handles never reach the command.
    let handles: [HANDLE; 3] = [ends[0].0, ends[1].0, ends[2].0];
    // The command has a console of its own with no window (see `agent::console`), which also keeps a
    // Ctrl+C it raises for its console (`GenerateConsoleCtrlEvent`, group 0) from reaching the agent
    // or other sessions' commands.
    // SAFETY: the handles are open for the call, and the caller made them inheritable.
    unsafe { spawn_suspended(line, cwd, ChildConsole::NoWindow, handles, &handles, as_user, extra_env) }
}

impl ExecChild {
    /// Spawn `command` with redirected std streams, optionally in `cwd`, with the token `on` says and `extra_env` put
    /// over the environment it inherits (see [`spawn_suspended`]). `CreateProcessW` cannot run leading whitespace,
    /// which [`crate::shim::spawn_line`] trims.
    pub fn spawn(
        command: &str,
        cwd: Option<&Path>,
        on: SessionToken<'_>,
        extra_env: &[(&str, &str)],
    ) -> Result<ExecChild, StartError> {
        unsafe {
            let (stdin_read, stdin_write) = create_pipe()?;
            let (stdout_read, stdout_write) = create_pipe()?;
            let (stderr_read, stderr_write) = create_pipe()?;
            let line = crate::shim::spawn_line(command);
            let ends = [stdin_read, stdout_write, stderr_write];
            // Only the child-side ends are inheritable; the parent-side ends stay private. Both ways close them:
            // the parent's reads see EOF when the child exits.
            let start = |ends: [OwnedHandle; 3], as_user| -> Result<_, StartError> {
                for end in &ends {
                    set_inheritable(end.0)?;
                }
                let (process, thread) = create_suspended(line, &ends, cwd, as_user, extra_env)?;
                let job = contain_and_resume(process.0, thread.0, "command")?;
                Ok((process, thread, job, None))
            };
            let (process, thread, job, host) = match on {
                SessionToken::Own => start(ends, None)?,
                SessionToken::Cut(token) => start(ends, Some(token))?,
                SessionToken::Interactive(logon) => {
                    let hosted = session_host::start::command(logon, line, ends, cwd, extra_env)?;
                    let job = hosted.contain_and_resume("command")?;
                    // Nothing more to ask: the host ends.
                    drop(hosted.requests);
                    (hosted.process, hosted.thread, job, Some(hosted.host))
                }
            };

            Ok(ExecChild {
                process,
                _thread: thread,
                job: std::sync::Arc::new(job),
                stdin_write: Some(stdin_write),
                stdout_read,
                stderr_read,
                host,
            })
        }
    }

    /// End the session host and return its exit code; `None` for a command without one. Call it once the output was read
    /// to its end. Any code but 0 is that of a host that failed after it had created the command.
    pub fn end_host(&mut self) -> Option<windows::core::Result<u32>> {
        self.host.take().map(HostProcess::end)
    }

    /// Raw stdout-read handle (`isize`) for the relay's reader thread.
    pub fn stdout_read_raw(&self) -> isize {
        self.stdout_read.raw()
    }
    /// Raw stderr-read handle (`isize`) for the relay's reader thread.
    pub fn stderr_read_raw(&self) -> isize {
        self.stderr_read.raw()
    }

    /// Take ownership of the stdin-write handle. The relay's stdin thread holds it and
    /// drops it (→ the child's stdin sees EOF) when the SSH side stops sending — so a
    /// reader like `sort`/`findstr` finishes instead of hanging.
    pub fn take_stdin_write(&mut self) -> Option<OwnedHandle> {
        self.stdin_write.take()
    }

    /// A share of the containment handle, for a relay thread that must tear the tree down
    /// without owning the session.
    pub fn job(&self) -> std::sync::Arc<cosca::Job> {
        std::sync::Arc::clone(&self.job)
    }

    /// Block until the child exits and return its exit code (bit-preserving `u32`→`i32`).
    pub fn wait(&self) -> windows::core::Result<i32> {
        wait_for_exit(&self.process).map(|code| code as i32)
    }
}

#[cfg(test)]
#[path = "pipes_tests.rs"]
mod pipes_tests;
