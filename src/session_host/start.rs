//! The agent's side: start a session host and take the program it creates.

use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::IntoRawHandle;
use std::path::Path;

use anyhow::Context;
use windows::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_HANDLE_OPTIONS, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithTokenW, GetCurrentProcess,
    GetExitCodeProcess, LOGON_WITH_PROFILE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};
use windows::core::{PCWSTR, PWSTR};

use super::host::value_of;
use super::wire::{Answer, Ends, HandleValue, Request, Start, read_message, write_message};
use crate::conpty::{Program, create_pipe_pair};
use crate::pipes::set_inheritable;
use crate::route::SESSION_HOST_VERB;
use crate::shell::StartError;
use crate::shell::pack::MAX_LINE_UNITS;
use crate::winutil::{InteractiveLogon, OwnedHandle, contain_and_resume, environment_block};

/// A program a host created, suspended and in no job but the host's.
pub(crate) struct HostedProgram {
    pub process: OwnedHandle,
    pub thread: OwnedHandle,
    /// The pipe the host reads its requests from. Closing it closes the program's pseudoconsole and ends the host.
    pub requests: File,
    /// The host's job. The program was born in it, and so was the pseudoconsole: dropping it ends all of them, so it
    /// is held until the program's output has been read.
    pub host: cosca::Job,
}

/// Have `program` created on `logon` in a pseudoconsole of `cols`x`rows` that reads the pipe end `input` and writes
/// `output`; `cwd` and `extra_env` are as for a session's program. Both ends are closed here, whatever comes of it.
pub(crate) fn terminal(
    logon: &InteractiveLogon,
    program: Program<'_>,
    (cols, rows): (u16, u16),
    (input, output): (OwnedHandle, OwnedHandle),
    cwd: Option<&Path>,
    extra_env: &[(&str, &str)],
) -> Result<HostedProgram, StartError> {
    let host = Host::start(logon, extra_env)?;
    // The program inherits the hand-off from the host, so its line names the value there.
    let (line, handoff) = match program {
        Program::Line(line) => (line.to_owned(), None),
        Program::WithHandle { handle, line } => {
            let value = host.give(handle, true)?;
            (line(u32::from(value) as usize), Some(value))
        }
    };
    let ends = Ends::Terminal {
        cols,
        rows,
        input: host.give(&input, false)?,
        output: host.give(&output, false)?,
        handoff,
    };
    drop((input, output));
    host.create(line, cwd, ends)
}

/// Have `line` created on `logon` with `ends` as its standard input, output and error; the rest is as for
/// [`terminal`].
pub(crate) fn command(
    logon: &InteractiveLogon,
    line: &str,
    ends: [OwnedHandle; 3],
    cwd: Option<&Path>,
    extra_env: &[(&str, &str)],
) -> Result<HostedProgram, StartError> {
    let host = Host::start(logon, extra_env)?;
    let given = Ends::Pipes {
        stdin: host.give(&ends[0], true)?,
        stdout: host.give(&ends[1], true)?,
        stderr: host.give(&ends[2], true)?,
    };
    drop(ends);
    host.create(line.to_owned(), cwd, given)
}

/// A running session host that has not been asked yet. Dropped, it is ended with whatever it created.
struct Host {
    /// First, so that a drop ends the host before anything it could still use is closed.
    job: cosca::Job,
    process: OwnedHandle,
    requests: File,
    answers: File,
}

impl Host {
    /// Start `ssh-broker session-host` on `logon`, in a job of its own, with this process's environment and
    /// `extra_env` over it: the program it creates inherits both.
    fn start(logon: &InteractiveLogon, extra_env: &[(&str, &str)]) -> Result<Host, StartError> {
        // SAFETY: no arguments.
        let ((requests_read, requests), (answers, answers_write)) =
            unsafe { (create_pipe_pair()?, create_pipe_pair()?) };
        // What a panic would print has nowhere to go: an answer is all this process reads.
        let nowhere = std::fs::OpenOptions::new()
            .write(true)
            .open("NUL")
            .context("open NUL for the session host's standard error")
            .map_err(StartError::Other)?;
        let nowhere = OwnedHandle(HANDLE(nowhere.into_raw_handle()));
        for end in [&requests_read, &answers_write, &nowhere] {
            // SAFETY: an open handle.
            unsafe { set_inheritable(end.0) }?;
        }

        let broker = logon.broker();
        let exe = wide(broker.as_os_str());
        let mut line = wide(crate::cmdline::join_args(&[&broker.to_string_lossy(), SESSION_HOST_VERB]).as_ref());
        // This process's own directory may be one the logon cannot enter.
        let directory = broker.parent().map(|dir| wide(dir.as_os_str()));
        let environment = environment_block(std::env::vars_os(), extra_env);
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: requests_read.0,
            hStdOutput: answers_write.0,
            hStdError: nowhere.0,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: every pointer is to a local that outlives the call, the token is a primary one `logon` holds, and
        // the standard handles are open and inheritable.
        unsafe {
            CreateProcessWithTokenW(
                logon.token(),
                LOGON_WITH_PROFILE,
                PCWSTR(exe.as_ptr()),
                Some(PWSTR(line.as_mut_ptr())),
                CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                Some(environment.as_ptr().cast()),
                directory.as_ref().map_or(PCWSTR::null(), |dir| PCWSTR(dir.as_ptr())),
                &startup,
                &mut info,
            )
        }
        .context("start the session host on the interactive logon")
        .map_err(StartError::Other)?;
        let (process, thread) = (OwnedHandle(info.hProcess), OwnedHandle(info.hThread));
        // The host has its own copies. Kept here, they would hide its end from the reads and writes below.
        drop((requests_read, answers_write, nowhere));
        // SAFETY: the live handles of the process just created suspended.
        let job = unsafe { contain_and_resume(process.0, thread.0, "session host") }?;
        Ok(Host {
            job,
            process,
            requests: requests.into(),
            answers: answers.into(),
        })
    }

    /// Put a copy of `handle` into the host, which owns it from then on. `inheritable`: the program inherits it.
    fn give(&self, handle: &OwnedHandle, inheritable: bool) -> Result<HandleValue, StartError> {
        let mut copy = HANDLE::default();
        // SAFETY: open handles, a host held open, and a valid out-pointer. The copy is the host's to close.
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                handle.0,
                self.process.0,
                &mut copy,
                0,
                inheritable,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .context("give the session host a pipe")
        .and_then(|()| value_of(copy))
        .map_err(StartError::Other)
    }

    /// Ask for the program and take it. An error ends the host, with the program if it had created one.
    fn create(mut self, line: String, cwd: Option<&Path>, ends: Ends) -> Result<HostedProgram, StartError> {
        let units = line.encode_utf16().count();
        if units >= MAX_LINE_UNITS {
            // What `CreateProcessW` refuses, and blames on the line, when there is no host.
            return Err(StartError::Program(anyhow::anyhow!(
                "the command line is {units} UTF-16 units; Windows takes at most {MAX_LINE_UNITS} with the terminating NUL"
            )));
        }
        let start = Request::Start(Start {
            line,
            cwd: cwd.map(|dir| dir.as_os_str().encode_wide().collect()),
            ends,
        });
        let answer = write_message(&mut self.requests, &start)
            .and_then(|()| read_message(&mut self.answers)?.context("it gave no answer"))
            .with_context(|| format!("the session host failed ({})", self.exit_status()))
            .map_err(StartError::Other)?;
        match answer {
            Answer::Failed { program, cause } => Err(if program {
                StartError::Program(anyhow::anyhow!(cause))
            } else {
                StartError::Other(anyhow::anyhow!(cause))
            }),
            Answer::Started { process, thread } => Ok(HostedProgram {
                process: self.take(process)?,
                thread: self.take(thread)?,
                requests: self.requests,
                host: self.job,
            }),
        }
    }

    /// Move the handle `value` out of the host into this process. The value is the host's word, so it only ever names
    /// something the host itself had open, with the access it had.
    fn take(&self, value: HandleValue) -> windows::core::Result<OwnedHandle> {
        let mut taken = HANDLE::default();
        // SAFETY: a host held open and a valid out-pointer; a value the host has no handle for fails the call.
        unsafe {
            DuplicateHandle(
                self.process.0,
                HANDLE(u32::from(value) as usize as *mut core::ffi::c_void),
                GetCurrentProcess(),
                &mut taken,
                0,
                false,
                DUPLICATE_HANDLE_OPTIONS(DUPLICATE_SAME_ACCESS.0 | DUPLICATE_CLOSE_SOURCE.0),
            )
        }?;
        Ok(OwnedHandle(taken))
    }

    /// What became of the host so far, for an error text.
    fn exit_status(&self) -> String {
        const STILL_ACTIVE: u32 = 259;
        let mut code = 0;
        // SAFETY: an open process handle and a valid out-pointer.
        match unsafe { GetExitCodeProcess(self.process.0, &mut code) } {
            Ok(()) if code == STILL_ACTIVE => "it is still running".to_owned(),
            Ok(()) => format!("it ended with {code:#x}"),
            Err(e) => format!("its exit code cannot be read: {e}"),
        }
    }
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}
