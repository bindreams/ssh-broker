//! Unit tests for `session_host::start`. What takes a host on a logon of its own is in `tests/interactive_logon_windows.rs`.
use super::*;

/// A host that is only a process in its job: `line`'s.
fn stand_in_host(line: &str) -> HostProcess {
    let nowhere = || inheritable_nul().unwrap();
    let ends = [nowhere(), nowhere(), nowhere()];
    let (process, thread) = crate::pipes::create_suspended(line, &ends, None, None, &[]).unwrap();
    // SAFETY: the live handles of the process just created suspended.
    let job = unsafe { contain_and_resume(process.0, thread.0, "stand-in host") }.unwrap();
    HostProcess { _job: job, process }
}

/// A session's end sends the exit code after this, so a host that does not end by itself must not hold it up. Were it
/// waited for, this test would not return.
#[test]
fn a_host_that_still_runs_is_ended_and_not_waited_for() {
    // `waitfor` with no time limit waits for a signal nobody sends.
    let host = stand_in_host("waitfor.exe sbNoSuchSignal");
    assert_eq!(host.end().unwrap(), 0);
}

#[test]
fn a_host_that_ended_before_keeps_its_exit_code() {
    let host = stand_in_host("cmd.exe /c exit 77");
    wait_for_exit(&host.process).unwrap();
    assert_eq!(host.end().unwrap(), 77);
}

/// The program's job is inside the host's, which no other way of starting a session has: a failure there costs the
/// session its host, not its start.
#[test]
fn a_program_that_cannot_be_put_in_its_job_is_the_host_s_failure() {
    // SAFETY: no arguments.
    let pair = || unsafe { create_pipe_pair() }.unwrap();
    let ((requests_read, requests), (not_a_process, not_a_thread)) = (pair(), pair());
    let program = HostedProgram {
        process: not_a_process,
        thread: not_a_thread,
        requests: requests.into(),
        host: stand_in_host("cmd.exe /c exit"),
    };
    let error = program.contain_and_resume("shell").err();
    assert!(matches!(error, Some(StartError::Host(_))), "{error:?}");
    drop(requests_read);
}
