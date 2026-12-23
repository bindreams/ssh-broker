//! The host's side: the hidden verb `session-host`.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use anyhow::Context;
use windows::Win32::Foundation::HANDLE;

use super::wire::{Answer, Ends, HandleValue, Request, Start, read_message, write_message};
use crate::conpty::Pseudoconsole;
use crate::shell::StartError;
use crate::winutil::OwnedHandle;
use crate::{conpty, pipes};

/// `session-host`: serve the agent that started this process, on its standard input and output, to the end of the
/// session.
pub fn run() -> anyhow::Result<()> {
    crate::agent::reset_inherited_start_state().context("clear the inherited ignore of Ctrl+C")?;
    serve(&mut std::io::stdin().lock(), &mut std::io::stdout().lock())
}

/// Create the program the first of `requests` asks for, answer, and then carry out resizes until `requests` ends,
/// which closes the pseudoconsole. An error before the answer leaves the agent without one, which it takes for a host
/// that failed.
///
/// The process and thread handles of an answer are never closed here: the agent takes them out of this process.
fn serve(requests: &mut impl Read, answers: &mut impl Write) -> anyhow::Result<()> {
    let start = match read_message(requests)? {
        None => return Ok(()),
        Some(Request::Start(start)) => start,
        Some(Request::Resize { .. }) => anyhow::bail!("the agent asked for a resize before a start"),
    };
    // SAFETY: the agent put the handles of `start` into this process for this one start.
    let (answer, console) = match unsafe { create(start) } {
        Ok((answer, console)) => (answer, console),
        Err(error) => (
            Answer::Failed {
                program: matches!(error, StartError::Program(_)),
                cause: error.to_string(),
            },
            None,
        ),
    };
    write_message(answers, &answer)?;
    while let Some(request) = read_message(requests)? {
        match (request, &console) {
            // A size that could not be set leaves the terminal at the old one, as in the agent.
            (Request::Resize { cols, rows }, Some(console)) => drop(console.resize(cols, rows)),
            (request, _) => anyhow::bail!("the agent asked for what this session has not: {request:?}"),
        }
    }
    if let Some(console) = console {
        console.close();
    }
    Ok(())
}

/// Create the program of `start` suspended, with this process's token and environment. Every handle `start` names is
/// closed when this returns, or the agent would never see the program's output end, nor a dead reader of the
/// hand-off.
///
/// # Safety
/// The handles `start` names are open in this process, nothing else owns them, and those a program inherits (all but a
/// terminal's `input` and `output`) are inheritable.
unsafe fn create(start: Start) -> Result<(Answer, Option<Pseudoconsole>), StartError> {
    let cwd = start.cwd.map(|units| PathBuf::from(OsString::from_wide(&units)));
    let cwd = cwd.as_deref();
    let (console, (process, thread)) = match start.ends {
        Ends::Terminal {
            cols,
            rows,
            input,
            output,
            handoff,
        } => {
            // SAFETY: the caller's promise.
            let (input, output, handoff) = unsafe { (owned(input), owned(output), handoff.map(|h| owned(h))) };
            let console = Pseudoconsole::open(cols, rows, &input, &output)?;
            let made = conpty::create_suspended(&start.line, &console, cwd, handoff.as_ref(), None, &[])?;
            (Some(console), made)
        }
        Ends::Pipes { stdin, stdout, stderr } => {
            // SAFETY: the caller's promise.
            let ends = unsafe { [owned(stdin), owned(stdout), owned(stderr)] };
            (None, pipes::create_suspended(&start.line, &ends, cwd, None, &[])?)
        }
    };
    let answer = Answer::Started {
        process: value_of(process.0).map_err(StartError::Other)?,
        thread: value_of(thread.0).map_err(StartError::Other)?,
    };
    // The agent's from here on.
    std::mem::forget((process, thread));
    Ok((answer, console))
}

/// # Safety
/// `value` is a handle open in this process that nothing else owns.
unsafe fn owned(value: HandleValue) -> OwnedHandle {
    OwnedHandle(HANDLE(u32::from(value) as usize as *mut core::ffi::c_void))
}

/// The value of `handle`, for the other process.
pub(super) fn value_of(handle: HANDLE) -> anyhow::Result<HandleValue> {
    let value = u32::try_from(handle.0 as usize).context("a handle's value is wider than 32 bits")?;
    Ok(HandleValue::try_from(value)?)
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod host_tests;
