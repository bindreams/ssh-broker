//! The host's side: the hidden verb `session-host`.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use anyhow::Context;

use super::wire::{Answer, Ends, Failure, Request, Start, read_message, write_message};
use crate::conpty::LocalPseudoconsole;
use crate::handle_value::HandleValue;
use crate::shell::StartError;
use crate::winutil::{OwnedHandle, reset_inherited_start_state};
use crate::{conpty, pipes};

/// `session-host`: serve the agent that started this process, on its standard input and output, to the end of the
/// session.
pub fn run() -> anyhow::Result<()> {
    let ready = reset_inherited_start_state().context("clear the inherited ignore of Ctrl+C");
    serve(ready, &mut std::io::stdin().lock(), &mut std::io::stdout().lock())
}

/// Create the program the first of `requests` asks for, answer, and then carry out resizes until `requests` ends,
/// which closes the pseudoconsole. A host that is not `ready`, or cannot read what it is asked, answers with the reason.
///
/// The process and thread handles of an answer are never closed here: the agent takes them out of this process.
fn serve(ready: anyhow::Result<()>, requests: &mut impl Read, answers: &mut impl Write) -> anyhow::Result<()> {
    let start = match ready.and_then(|()| read_start(requests)) {
        Ok(Some(start)) => start,
        Ok(None) => return Ok(()),
        Err(cause) => {
            write_message(answers, &Answer::Failed(Failure::Host(format!("{cause:#}"))))?;
            // An agent that is still writing its start reads the answer after that.
            std::io::copy(requests, &mut std::io::sink())?;
            return Err(cause);
        }
    };
    // SAFETY: the agent put the handles of `start` into this process for this one start.
    let (answer, console) = match unsafe { create(start) } {
        Ok((answer, console)) => (answer, console),
        Err(error) => (Answer::Failed(error.into()), None),
    };
    write_message(answers, &answer)?;
    while let Some(request) = read_message(requests)? {
        match (request, &console) {
            // A size that could not be set leaves the terminal at the old one, as in the agent.
            (Request::Resize { cols, rows }, Some(console)) => drop(console.resize(cols, rows)),
            (request, _) => anyhow::bail!("the agent asked for what this session has not: {request:?}"),
        }
    }
    drop(console);
    Ok(())
}

/// The start the agent asks for; `None` when it ended before it asked.
fn read_start(requests: &mut impl Read) -> anyhow::Result<Option<Start>> {
    match read_message(requests)? {
        None => Ok(None),
        Some(Request::Start(start)) => Ok(Some(start)),
        Some(Request::Resize { .. }) => anyhow::bail!("the agent asked for a resize before a start"),
    }
}

/// Create the program of `start` suspended, with this process's token and environment. Every handle `start` names is
/// closed when this returns, or the agent would never see the program's output end, nor a dead reader of the
/// hand-off.
///
/// # Safety
/// The handles `start` names are open in this process, nothing else owns them, and those a program inherits (all but a
/// terminal's `input` and `output`) are inheritable.
unsafe fn create(start: Start) -> Result<(Answer, Option<LocalPseudoconsole>), StartError> {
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
            let console = LocalPseudoconsole::open(cols, rows, &input, &output)
                .context("open the pseudoconsole")
                .map_err(StartError::Host)?;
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
        process: HandleValue::of(process.0).map_err(|e| StartError::Host(e.into()))?,
        thread: HandleValue::of(thread.0).map_err(|e| StartError::Host(e.into()))?,
    };
    // The agent's from here on.
    std::mem::forget((process, thread));
    Ok((answer, console))
}

/// # Safety
/// `value` is a handle open in this process that nothing else owns.
unsafe fn owned(value: HandleValue) -> OwnedHandle {
    OwnedHandle(value.to_handle())
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod host_tests;
