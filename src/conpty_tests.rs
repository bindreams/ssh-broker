//! Unit tests for the `conpty` module. Windows-only (the module is `#[cfg(windows)]`);
//! they run on a real Windows host via the cross-compile -> scp -> run loop.
use super::*;
use crate::test_support::drain;

#[test]
fn conpty_runs_child_and_captures_output() {
    let mut session = PtySession::spawn(
        Program::Line("cmd.exe /c echo conpty-works"),
        80,
        24,
        None,
        SessionToken::Own,
        &[],
    )
    .unwrap();
    let reader = drain(session.out_read_raw());

    let code = session.wait().unwrap();
    session.close_pty(); // -> output pipe hits EOF -> reader ends
    let out = reader.join().unwrap();

    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("conpty-works"), "captured output was: {text:?}");
    assert_eq!(code, 0);
}

#[test]
fn conpty_resize_on_live_session_succeeds() {
    // A shell that stays open so the pseudoconsole is live when we resize it.
    let mut session = PtySession::spawn(Program::Line("cmd.exe /k"), 80, 24, None, SessionToken::Own, &[]).unwrap();
    let reader = drain(session.out_read_raw());

    session.resize(120, 40).expect("ResizePseudoConsole on a live session");

    session.job().kill_tree().unwrap();
    let _ = session.wait();
    session.close_pty();
    let _ = reader.join();
}

/// Closing a pseudoconsole ends its output, by `close` and by a drop alike, once its opener has let go of the pipe
/// ends it was given.
#[test]
fn closing_a_pseudoconsole_ends_its_output() {
    for close in [Pseudoconsole::close as fn(Pseudoconsole), drop] {
        // SAFETY: no arguments.
        let ((in_read, _in_write), (out_read, out_write)) =
            unsafe { (create_pipe_pair().unwrap(), create_pipe_pair().unwrap()) };
        let console = LocalPseudoconsole::open(80, 24, &in_read, &out_write).expect("open a pseudoconsole");
        let console = Pseudoconsole(Place::Here(console));
        drop((in_read, out_write));
        let reader = drain(out_read.raw());
        console.resize(100, 30).expect("resize an open pseudoconsole");
        close(console);
        reader.join().expect("the output ended");
    }
}

/// What the session of a host does to its pseudoconsole reaches the host in order, and the close as the end.
#[test]
fn a_pseudoconsole_in_a_host_is_resized_and_closed_through_its_pipe() {
    use crate::session_host::wire::read_message;
    // SAFETY: no arguments.
    let (read, write) = unsafe { create_pipe_pair() }.unwrap();
    let console = Pseudoconsole(Place::InHost(write.into()));
    console.resize(100, 30).expect("ask for a resize");
    console.resize(120, 40).expect("ask for another");
    console.close();
    let mut requests = File::from(read);
    for (cols, rows) in [(100, 30), (120, 40)] {
        assert_eq!(
            read_message(&mut requests).unwrap(),
            Some(Request::Resize { cols, rows })
        );
    }
    assert_eq!(read_message::<Request>(&mut requests).unwrap(), None);
}

/// Whoever took the pseudoconsole owns it: the session neither resizes nor closes it, and it still works.
#[test]
fn a_session_whose_pseudoconsole_was_taken_leaves_it_to_the_taker() {
    let mut session = PtySession::spawn(Program::Line("cmd.exe /k"), 80, 24, None, SessionToken::Own, &[]).unwrap();
    let reader = drain(session.out_read_raw());
    let console = session.take_console().expect("a new session has its pseudoconsole");
    assert!(session.take_console().is_none(), "it was given away twice");
    session.close_pty();
    let by_the_session = session.resize(100, 30);
    let by_the_taker = console.resize(120, 40);
    session.job().kill_tree().unwrap();
    let _ = session.wait();
    console.close();
    let _ = reader.join();
    assert!(by_the_session.is_err(), "the session resized what it gave away");
    by_the_taker.expect("the taker resizes it");
}

/// As `pipes_tests::a_file_that_cannot_start_is_an_error_and_not_a_message_box`, for a pseudoconsole.
#[test]
fn a_file_that_cannot_start_is_an_error_and_not_a_message_box() {
    let dir = std::env::temp_dir().join(format!("sb-conpty-stub-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let stub = dir.join("stub.exe");
    std::fs::write(&stub, b"MZ").unwrap();
    let result = PtySession::spawn(
        Program::Line(&format!("\"{}\" -c x", stub.display())),
        80,
        24,
        None,
        SessionToken::Own,
        &[],
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.is_err(), "a file that is not a program started");
}

/// As in `pipes_tests`, for a pseudoconsole: the program starts, and ends with the loader status. What it
/// wrote is conhost's own setup and the window title, nothing of the program's.
#[test]
fn a_program_with_a_missing_dll_starts_and_ends_with_the_loader_status() {
    use windows::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SetErrorMode};
    const STATUS_DLL_NOT_FOUND: u32 = 0xC000_0135;
    // SAFETY: no pointers. This process's own mode, so that the loader ends the program instead of raising a box.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };
    let exe = crate::command_line_probe::example("missing_dll");
    let mut session = PtySession::spawn(
        Program::Line(&format!("\"{}\"", exe.display())),
        80,
        24,
        None,
        SessionToken::Own,
        &[],
    )
    .expect("the program starts");
    let reader = drain(session.out_read_raw());
    let code = session.wait().unwrap();
    session.close_pty();
    reader.join().unwrap();
    assert_eq!(code as u32, STATUS_DLL_NOT_FOUND, "{code:#x}");
}

/// As in `pipes_tests`: the working directory is not the program's fault.
#[test]
fn a_missing_working_directory_is_not_the_programs_fault() {
    let missing = std::env::temp_dir().join(format!("sb-conpty-no-such-dir-{}", std::process::id()));
    let error = PtySession::spawn(
        Program::Line("cmd.exe /c exit"),
        80,
        24,
        Some(&missing),
        SessionToken::Own,
        &[],
    )
    .err()
    .expect("a missing working directory started a program");
    assert!(matches!(error, StartError::Other(_)), "{error:?}");
}

/// A pseudoconsole child can be given one handle besides its console, and the spawn still reports a program
/// that cannot start as the program's fault.
#[test]
fn a_file_that_cannot_start_is_the_programs_fault_with_a_handle_to_inherit() {
    let dir = std::env::temp_dir().join(format!("sb-conpty-fault-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let stub = dir.join("stub.exe");
    std::fs::write(&stub, b"MZ").unwrap();
    let pipe = crate::winutil::Handoff::new(0).unwrap();
    let program = Program::WithHandle {
        handle: pipe.read(),
        line: &|_| format!("\"{}\"", stub.display()),
    };
    let error = PtySession::spawn(program, 80, 24, None, SessionToken::Own, &[])
        .err()
        .expect("a file that is not a program started");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(matches!(error, StartError::Program(_)), "{error:?}");
}

/// The verb's child reads the hand-off pipe by the value it is given, and no other handle of its parent
/// reaches it: the handle list is exactly the one handle. The other handle here is a pipe of this process
/// that is inheritable (as every handle another thread creates while the child starts is).
#[test]
fn a_child_reads_the_handed_pipe_and_inherits_no_other_handle_of_its_parent() {
    let pipe = crate::winutil::Handoff::new(0).unwrap();
    let other = crate::winutil::Handoff::new(0).unwrap();
    let probe = crate::command_line_probe::example("handle_probe");
    let other_value = (other.read().0.0 as usize).to_string();
    let line = |handle: crate::handle_value::HandleValue| {
        crate::cmdline::join_args(&[probe.to_str().unwrap(), &handle.to_string(), &other_value])
    };
    let program = Program::WithHandle {
        handle: pipe.read(),
        line: &line,
    };
    let mut session = PtySession::spawn(program, 80, 24, None, SessionToken::Own, &[]).expect("start the probe");
    let reader = drain(session.out_read_raw());
    pipe.send(b"handed over").expect("write the pipe");
    let code = session.wait().unwrap();
    session.close_pty();
    let output = String::from_utf8_lossy(&reader.join().unwrap()).into_owned();
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("read:handed over"),
        "the child did not read the pipe:\n{output}"
    );
    assert!(
        output.contains("other:invalid"),
        "the child can see another handle of its parent:\n{output}"
    );
    assert!(output.contains("finished."), "{output}");
    drop(other);
}
