//! Tests for [`super::start`]: no process is started; the "child" reads the pipe in this process.

use std::io::Read;
use std::os::windows::io::{BorrowedHandle, RawHandle};
use std::path::Path;

use super::start;
use crate::cmdline::split_args;
use crate::conpty::Program;
use crate::handle_value::HandleValue;
use crate::handoff::SessionRequest;
use crate::route::{Route, route};
use crate::shell::StartError;
use crate::winutil::OwnedHandle;

const EXE: &str = r"C:\Program Files\ssh-broker\ssh-broker.exe";

/// The handle and the line maker of the verb's program.
fn parts(program: Program<'_>) -> (&OwnedHandle, &dyn Fn(HandleValue) -> String) {
    match program {
        Program::WithHandle { handle, line } => (handle, line),
        Program::Line(line) => panic!("the verb was given no handle: {line}"),
    }
}

/// What a verb started by `start` is given: its route, and what it reads from the handle it names.
fn given(request: &SessionRequest) -> (Route, SessionRequest) {
    let mut seen = None;
    start(Path::new(EXE), request, |program| {
        let (read, line_for) = parts(program);
        // A parent in which the handle has another value, as a session host's.
        let verb_line = line_for(HandleValue::try_from(4711).unwrap());
        let args = split_args(&verb_line);
        assert_eq!(args[0], EXE, "{verb_line}");
        let routed = route(&args[1..], &verb_line);
        // The child's inherited copy of the handle.
        let copy = unsafe { BorrowedHandle::borrow_raw(read.0.0 as RawHandle) }
            .try_clone_to_owned()
            .unwrap();
        let mut reader = std::fs::File::from(copy);
        let reading = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).unwrap();
            bytes
        });
        seen = Some((routed, reading));
        Ok(())
    })
    .unwrap();
    let (routed, reading) = seen.unwrap();
    (routed, SessionRequest::decode(&reading.join().unwrap()).unwrap())
}

fn request(command: Option<&str>) -> SessionRequest {
    SessionRequest {
        notices: vec!["the notice".to_owned()],
        command: command.map(str::to_owned),
    }
}

#[test]
fn the_verb_names_its_parents_value_of_the_handle_and_reads_the_session_from_it() {
    let long = r#"echo "a  b" \"#.repeat(500);
    for command in [Some(long.as_str()), None] {
        let request = request(command);
        let (routed, got) = given(&request);
        let Route::SessionShell { handle, login } = routed else {
            panic!("{routed:?}")
        };
        assert_eq!(
            u32::from(handle),
            4711,
            "the line names another value than its parent has"
        );
        assert_eq!(login, command.is_none());
        assert_eq!(got, request);
    }
}

#[test]
fn a_start_that_fails_is_the_error_and_nothing_is_written() {
    let mut reached = false;
    let mut pipe_read = None;
    let error = start(Path::new(EXE), &request(None), |program| -> Result<(), StartError> {
        let (read, _) = parts(program);
        reached = true;
        // A copy of the read end outlives `start`, so what the failed start left in the pipe can be read.
        pipe_read = Some(
            unsafe { BorrowedHandle::borrow_raw(read.0.0 as RawHandle) }
                .try_clone_to_owned()
                .unwrap(),
        );
        Err(StartError::Program(anyhow::anyhow!("blocked")))
    })
    .unwrap_err();
    assert!(reached, "the starter was never called");
    assert!(matches!(error, StartError::Program(_)), "{error:?}");
    let mut bytes = Vec::new();
    std::fs::File::from(pipe_read.unwrap()).read_to_end(&mut bytes).unwrap();
    assert!(bytes.is_empty(), "{} bytes were written", bytes.len());
}

/// The agent writes before the verb has read anything, and a verb that is slow to read (stuck in
/// the loader) must not hold the agent's session thread: the longest command fits the pipe.
#[test]
fn start_returns_when_the_verb_has_not_read_the_longest_command() {
    let request = request(Some(&"x".repeat(3 * 32_766)));
    let mut unread = None;
    start(Path::new(EXE), &request, |program| {
        let (read, _) = parts(program);
        unread = Some(
            unsafe { BorrowedHandle::borrow_raw(read.0.0 as RawHandle) }
                .try_clone_to_owned()
                .unwrap(),
        );
        Ok(())
    })
    .unwrap();
    let mut bytes = Vec::new();
    std::fs::File::from(unread.unwrap()).read_to_end(&mut bytes).unwrap();
    assert_eq!(SessionRequest::decode(&bytes).unwrap(), request);
}
