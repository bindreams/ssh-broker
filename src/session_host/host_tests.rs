//! Tests of the host's side, run in this process: the test is the agent, and a handle "in the host" is one of this
//! process's own. What only a host of its own process shows (the token, the handles passed between processes, its end)
//! is `tests/interactive_logon_windows.rs`.

use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::thread::JoinHandle;
use std::time::Duration;

use super::*;
use crate::conpty::{create_pipe_pair, read_handle};
use crate::test_support::{Watchdog, drain, logged, pipe_pending, text_of};
use windows::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows::Win32::System::Threading::ResumeThread;

/// The bound on a test of a host that may hang.
const BOUND: Duration = Duration::from_secs(60);

/// [`serve`] on a thread, with the agent's ends of its two pipes.
struct Host {
    requests: File,
    answers: File,
    /// What it logged, and how it ended.
    serving: JoinHandle<(String, anyhow::Result<()>)>,
}

impl Host {
    fn new() -> Host {
        Host::started(Ok(()))
    }

    fn started(ready: anyhow::Result<()>) -> Host {
        let ((requests_read, requests), (answers, answers_write)) = (pipe(), pipe());
        let serving = std::thread::spawn(move || {
            logged(|| serve(ready, &mut File::from(requests_read), &mut File::from(answers_write)))
        });
        Host {
            requests: requests.into(),
            answers: answers.into(),
            serving,
        }
    }

    fn ask(&mut self, start: Start) -> Option<Answer> {
        write_message(&mut self.requests, &Request::Start(start)).unwrap();
        read_message(&mut self.answers).unwrap()
    }

    /// Close the request pipe and return how serving ended.
    fn end(self) -> anyhow::Result<()> {
        self.end_with_log().1
    }

    /// [`Host::end`], with what the host logged.
    fn end_with_log(self) -> (String, anyhow::Result<()>) {
        drop(self.requests);
        self.serving.join().expect("the host panicked")
    }
}

/// (read end, write end)
fn pipe() -> (OwnedHandle, OwnedHandle) {
    // SAFETY: no arguments.
    unsafe { create_pipe_pair() }.unwrap()
}

/// Give `end` to the host: from here on the host closes it.
fn give(end: OwnedHandle, inheritable: bool) -> HandleValue {
    if inheritable {
        // SAFETY: no pointers.
        unsafe { SetHandleInformation(end.0, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }.unwrap();
    }
    let value = HandleValue::of(end.0).unwrap();
    std::mem::forget(end);
    value
}

fn a_terminal(line: &str) -> (Start, OwnedHandle, OwnedHandle) {
    let ((input, in_write), (out_read, output)) = (pipe(), pipe());
    let start = Start {
        line: line.into(),
        cwd: None,
        ends: Ends::Terminal {
            cols: 80,
            rows: 24,
            input: give(input, false),
            output: give(output, false),
            handoff: None,
        },
    };
    (start, in_write, out_read)
}

/// (start, the program's stdin, stdout and stderr)
fn a_command(line: &str) -> (Start, OwnedHandle, OwnedHandle, OwnedHandle) {
    let ((stdin, in_write), (out_read, stdout), (err_read, stderr)) = (pipe(), pipe(), pipe());
    let start = Start {
        line: line.into(),
        cwd: None,
        ends: Ends::Pipes {
            stdin: give(stdin, true),
            stdout: give(stdout, true),
            stderr: give(stderr, true),
        },
    };
    (start, in_write, out_read, err_read)
}

/// The process of the program the host made, set running.
fn run_program(answer: Option<Answer>) -> OwnedHandle {
    let Some(Answer::Started { process, thread }) = answer else {
        panic!("the program was not created: {answer:?}")
    };
    // SAFETY: the host gave both up to the agent, which is this test.
    let (process, thread) = unsafe { (owned(process), owned(thread)) };
    // SAFETY: the primary thread of the program, which is suspended.
    assert_eq!(
        unsafe { ResumeThread(thread.0) },
        1,
        "the program was not suspended once"
    );
    process
}

fn exit_code(process: &OwnedHandle) -> u32 {
    crate::winutil::wait_for_exit(process).unwrap()
}

/// What the pipe `read` holds, once nobody writes to it any more: panics when somebody still can.
fn everything_in(read: &OwnedHandle) -> String {
    let mut held = Vec::new();
    while let Ok(pending) = pipe_pending(read.raw()) {
        assert!(
            pending > 0,
            "the write end is still open in the host after the program's end"
        );
        let mut chunk = vec![0; pending as usize];
        let n = read_handle(read.raw(), &mut chunk);
        held.extend(&chunk[..n]);
    }
    String::from_utf8_lossy(&held).into_owned()
}

/// The program's pipes end with the program while the host still serves: the host kept no copy of their ends. (The
/// agent's output pumps wait for that end.)
#[test]
fn a_command_runs_on_the_pipes_it_was_given_and_they_end_with_it() {
    let mut host = Host::new();
    let (start, _stdin, stdout, stderr) = a_command("cmd.exe /c echo OUT& echo ERR 1>&2& exit 5");
    let program = run_program(host.ask(start));
    assert_eq!(exit_code(&program), 5);
    assert_eq!(everything_in(&stdout).trim_end(), "OUT");
    assert_eq!(everything_in(&stderr).trim_end(), "ERR");
    host.end().expect("the host served to the end of the requests");
}

/// The end of the requests is what closes the pseudoconsole: the program's last output comes, and then the end.
#[test]
fn a_terminal_program_s_output_arrives_whole_and_ends_when_the_requests_do() {
    let mut host = Host::new();
    let (start, _input, output) = a_terminal("cmd.exe /c (for /l %i in (1,1,300) do @echo line-%i.)& exit 7");
    let program = run_program(host.ask(start));
    let _watchdog = Watchdog::arm("a hosted terminal's output", BOUND, String::new);
    let shown = drain(output.raw());
    assert_eq!(exit_code(&program), 7);
    host.end().expect("the host served to the end of the requests");
    let shown = text_of(shown);
    assert!(shown.contains("line-300."), "the last line is missing:\n{shown}");
}

#[test]
fn a_resize_reaches_the_program_and_its_first_size_is_the_start_s() {
    let mut host = Host::new();
    let probe = crate::command_line_probe::example("size_probe");
    let (start, _input, output) = a_terminal(&format!("\"{}\"", probe.display()));
    let program = run_program(host.ask(start));
    let _watchdog = Watchdog::arm("a resize to reach the program", BOUND, String::new);
    let mut shown = String::new();
    let mut read_until = |wanted: &str| {
        while !shown.contains(wanted) {
            let mut chunk = [0; 4096];
            let n = read_handle(output.raw(), &mut chunk);
            assert!(n > 0, "the console ended before it showed {wanted:?}:\n{shown}");
            shown.push_str(&String::from_utf8_lossy(&chunk[..n]));
        }
    };
    read_until("size 80x24.");
    write_message(&mut host.requests, &Request::Resize { cols: 101, rows: 41 }).unwrap();
    read_until("size 101x41.");
    let rest = drain(output.raw());
    host.end().expect("the host served to the end of the requests");
    text_of(rest);
    exit_code(&program); // the close of its console ended it
}

/// The hand-off is inherited under the value the host was given, which is the one the program's line names.
#[test]
fn a_terminal_program_inherits_the_hand_off_under_the_value_the_host_has() {
    let mut host = Host::new();
    let (handoff, mut write) = pipe_for_a_file();
    let handoff = give(handoff, true);
    let probe = crate::command_line_probe::example("handle_probe");
    let line = format!("\"{}\" {} 4", probe.display(), u32::from(handoff));
    let (mut start, _input, output) = a_terminal(&line);
    let Ends::Terminal { handoff: slot, .. } = &mut start.ends else {
        unreachable!("a_terminal makes a terminal")
    };
    *slot = Some(handoff);
    let program = run_program(host.ask(start));
    let _watchdog = Watchdog::arm("a program that reads its hand-off", BOUND, String::new);
    let shown = drain(output.raw());
    std::io::Write::write_all(&mut write, b"handed over").unwrap();
    drop(write);
    let code = exit_code(&program);
    host.end().expect("the host served to the end of the requests");
    let shown = text_of(shown);
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("read:handed over"), "{shown}");
}

/// The host keeps no copy of the hand-off: with one, the agent's write to a program that is gone would wait for a reader.
#[test]
fn a_hand_off_whose_program_ended_without_reading_it_refuses_the_write_while_the_host_serves() {
    let mut host = Host::new();
    let (handoff, mut write) = pipe_for_a_file();
    let (mut start, _input, output) = a_terminal("cmd.exe /c exit 3");
    let Ends::Terminal { handoff: slot, .. } = &mut start.ends else {
        unreachable!("a_terminal makes a terminal")
    };
    *slot = Some(give(handoff, true));
    let program = run_program(host.ask(start));
    let shown = drain(output.raw());
    let code = exit_code(&program);
    let written = std::io::Write::write_all(&mut write, b"for nobody");
    host.end().expect("the host served to the end of the requests");
    let shown = text_of(shown);
    assert_eq!(code, 3, "{shown}");
    assert_eq!(
        written.expect_err("somebody still holds the read end").kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

fn pipe_for_a_file() -> (OwnedHandle, File) {
    let (read, write) = pipe();
    (read, write.into())
}

/// The agent falls back to the built-in shell for a program that cannot start, and for nothing else.
#[test]
fn a_program_that_cannot_start_is_told_from_a_directory_that_is_not_there() {
    let dir = std::env::temp_dir().join(format!("sb-host-stub-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let stub = dir.join("stub.exe");
    std::fs::write(&stub, b"MZ").unwrap();
    let line = format!("\"{}\"", stub.display());

    let mut host = Host::new();
    let (start, _stdin, stdout, _stderr) = a_command(&line);
    let on_pipes = host.ask(start);
    assert_eq!(everything_in(&stdout), "", "nothing ran");
    host.end()
        .expect("a failed start is answered, not an error of the host");

    let mut host = Host::new();
    let (start, _input, output) = a_terminal(&line);
    let shown = drain(output.raw());
    let in_a_terminal = host.ask(start);
    host.end()
        .expect("a failed start is answered, not an error of the host");
    text_of(shown);

    let mut host = Host::new();
    let (mut start, ..) = a_command("cmd.exe /c exit");
    start.cwd = Some(dir.join("gone").as_os_str().encode_wide().collect());
    let no_directory = host.ask(start);
    host.end()
        .expect("a failed start is answered, not an error of the host");

    let _ = std::fs::remove_dir_all(&dir);
    for answer in [on_pipes, in_a_terminal] {
        assert!(
            matches!(answer, Some(Answer::Failed(Failure::Program(_)))),
            "{answer:?}"
        );
    }
    assert!(
        matches!(&no_directory, Some(Answer::Failed(Failure::Other(cause))) if cause.contains("gone")),
        "{no_directory:?}"
    );
}

/// The answer that the host could not do its part, which costs the session its host and not its start.
#[track_caller]
fn assert_the_host_failed(answer: Option<Answer>, why: &str) {
    assert!(
        matches!(&answer, Some(Answer::Failed(Failure::Host(cause))) if cause.contains(why)),
        "{answer:?}"
    );
}

/// The agent can open a pseudoconsole itself where the host cannot.
#[test]
fn a_pseudoconsole_that_cannot_be_opened_is_the_host_s_failure() {
    let mut host = Host::new();
    let (mut start, ..) = a_terminal("cmd.exe /c exit");
    let Ends::Terminal { input, .. } = &mut start.ends else {
        unreachable!("a_terminal makes a terminal")
    };
    *input = HandleValue::try_from(0x7FFF_FFF0).unwrap(); // open nowhere
    assert_the_host_failed(host.ask(start), "pseudoconsole");
    host.end()
        .expect("a failed start is answered, not an error of the host");
}

/// The answer comes to an agent that has not finished writing: the start is larger than the pipe.
#[test]
fn a_host_that_is_not_ready_answers_a_long_start_with_the_reason() {
    let mut host = Host::started(Err(anyhow::anyhow!("access is denied").context("get ready")));
    let (start, ..) = a_command(&format!("cmd.exe /c rem {}", "x".repeat(30_000)));
    assert_the_host_failed(host.ask(start), "get ready: access is denied");
    assert!(host.end().is_err());
}

#[test]
fn a_request_the_host_cannot_read_is_answered_with_the_reason() {
    let mut host = Host::new();
    std::io::Write::write_all(&mut host.requests, &[1, 0, 0, 0, 7]).unwrap(); // no request has the tag 7
    assert_the_host_failed(read_message(&mut host.answers).unwrap(), "decode");
    assert!(host.end().is_err());
}

/// One host creates one program, and a session on pipes has no console to resize.
#[test]
fn a_second_start_and_a_resize_of_a_command_end_the_host_with_an_error() {
    let again = Request::Start(a_command("cmd.exe /c exit").0);
    for refused in [again, Request::Resize { cols: 101, rows: 41 }] {
        let mut host = Host::new();
        let (start, ..) = a_command("cmd.exe /c exit 5");
        assert_eq!(exit_code(&run_program(host.ask(start))), 5);
        write_message(&mut host.requests, &refused).unwrap();
        let answer = read_message::<Answer>(&mut host.answers).unwrap();
        assert!(answer.is_none(), "{refused:?} was answered: {answer:?}");
        let (log, ended) = host.end_with_log();
        assert!(ended.is_err(), "{refused:?} was served");
        assert!(log.contains("what this session has not"), "{refused:?}: {log}");
    }
}

/// A size the console API cannot take costs the terminal its new size and nothing else, and the log says so.
#[test]
fn a_resize_that_is_refused_is_logged_and_the_next_one_is_carried_out() {
    let mut host = Host::new();
    let probe = crate::command_line_probe::example("size_probe");
    let (start, _input, output) = a_terminal(&format!("\"{}\"", probe.display()));
    let program = run_program(host.ask(start));
    let _watchdog = Watchdog::arm("a resize after a refused one", BOUND, String::new);
    for (cols, rows) in [(40000, 41), (101, 41)] {
        write_message(&mut host.requests, &Request::Resize { cols, rows }).unwrap();
    }
    let mut shown = String::new();
    while !shown.contains("size 101x41.") {
        let mut chunk = [0; 4096];
        let n = read_handle(output.raw(), &mut chunk);
        assert!(n > 0, "the terminal ended before it had its size:\n{shown}");
        shown.push_str(&String::from_utf8_lossy(&chunk[..n]));
    }
    // The probe ends with its console, whose last output has to be read.
    let rest = drain(output.raw());
    let (log, ended) = host.end_with_log();
    text_of(rest);
    exit_code(&program);
    ended.expect("the host served to the end of the requests");
    assert_eq!(
        log.matches("could not resize the terminal to 40000x41: ").count(),
        1,
        "{log}"
    );
}

/// An agent that ended before it asked leaves a host with nothing to do; one that was cut off while asking, or asks
/// for a resize of nothing, gets no program.
#[test]
fn a_host_without_a_whole_start_creates_nothing_and_ends() {
    Host::new().end().expect("no request is not an error");

    let mut host = Host::new();
    std::io::Write::write_all(&mut host.requests, &[9, 0]).unwrap();
    assert!(host.end().is_err(), "a start cut short was served");

    let mut host = Host::new();
    write_message(&mut host.requests, &Request::Resize { cols: 1, rows: 1 }).unwrap();
    assert_the_host_failed(read_message(&mut host.answers).unwrap(), "before a start");
    assert!(host.end().is_err(), "a resize before the start was served");
}
