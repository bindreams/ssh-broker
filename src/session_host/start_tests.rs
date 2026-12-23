//! Unit tests for `session_host::start`. What takes a host on a logon of its own is in `tests/interactive_logon_windows.rs`.
use super::*;

/// The program's job is inside the host's, which no other way of starting a session has: a failure there costs the
/// session its host, not its start.
#[test]
fn a_program_that_cannot_be_put_in_its_job_is_the_host_s_failure() {
    // SAFETY: no arguments.
    let pair = || unsafe { create_pipe_pair() }.unwrap();
    let ((requests_read, requests), (not_a_process, not_a_thread)) = (pair(), pair());
    let nowhere = || inheritable_nul().unwrap();
    // A stand-in for the host: only its job matters here.
    let ends = [nowhere(), nowhere(), nowhere()];
    let (process, thread) = crate::pipes::create_suspended("cmd.exe /c exit", &ends, None, None, &[]).unwrap();
    // SAFETY: the live handles of the process just created suspended.
    let job = unsafe { contain_and_resume(process.0, thread.0, "stand-in host") }.unwrap();
    let program = HostedProgram {
        process: not_a_process,
        thread: not_a_thread,
        requests: requests.into(),
        host: HostProcess { _job: job, process },
    };
    let error = program.contain_and_resume("shell").err();
    assert!(matches!(error, Some(StartError::Host(_))), "{error:?}");
    drop(requests_read);
}
