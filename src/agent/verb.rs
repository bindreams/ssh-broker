//! Starting the hidden `session-shell` verb with its session in an inherited pipe.

use std::path::Path;

use crate::cmdline::join_args;
use crate::conpty::Program;
use crate::handle_value::HandleValue;
use crate::handoff::SessionRequest;
use crate::shell::StartError;
use crate::winutil::Handoff;

/// Start the verb of the program at `exe` with `start`, which gets the verb's program with the read end of the
/// pipe it inherits, and returns what it started. The verb's argument is that handle's value in the process that
/// creates it, the same in the child; `--login` ahead of it says that the session has no command, for a verb that
/// cannot read the pipe. Once the verb runs, `request` is written into the pipe, which is sized to hold it, and the
/// pipe is closed; a write that fails is logged, and the verb reports the short read on its console.
///
/// Only a failure of `start` or of the pipe is an error, and then nothing runs.
pub(super) fn start<T>(
    exe: &Path,
    request: &SessionRequest,
    start: impl FnOnce(Program<'_>) -> Result<T, StartError>,
) -> Result<T, StartError> {
    let bytes = request.encode().map_err(StartError::Other)?;
    // Holds the whole message, so the write below does not wait for a verb that has not read yet.
    let capacity = u32::try_from(bytes.len())
        .map_err(|_| StartError::Other(anyhow::anyhow!("the verb's hand-off is larger than 4 GiB")))?;
    let pipe = Handoff::new(capacity)?;
    let exe = exe.to_string_lossy();
    let verb_line = |handle: HandleValue| {
        let value = handle.to_string();
        let mut args: Vec<&str> = vec![&exe, crate::route::SESSION_SHELL_VERB];
        if request.command.is_none() {
            args.push("--login");
        }
        args.push(&value);
        join_args(&args)
    };
    let started = start(Program::WithHandle {
        handle: pipe.read(),
        line: &verb_line,
    })?;
    if let Err(e) = pipe.send(&bytes) {
        tracing::warn!("could not hand the session to its verb: {e}");
    }
    Ok(started)
}

#[cfg(test)]
#[path = "verb_tests.rs"]
mod verb_tests;
