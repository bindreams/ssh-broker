//! Tests that the agent answers every connection it cannot serve with a frame the shim prints, and
//! closes none of them without a byte while it is alive. No shell is started: the starters of the
//! hooks fail on purpose, and the connections are AF_UNIX pairs in a temp dir.
use super::*;
use crate::afunix::{self, ConnTx};
use crate::protocol::{ElevationPolicy, FrameKind, Handshake, Launch, Mode, Stream, write_frame};
use crate::relay::{Outcome, TestSink, pump_decode, write_data};
use crate::shell::test_host::{TestHost, USER_CONFIG};
use crate::socket_loc::StepDown;
use crate::winutil::{InteractiveLogon, UnelevatedToken};

/// What a client saw: how the session ended, what the agent wrote to its stderr and to its terminal, and whether its
/// first frame was the answer `Serving`.
struct Answer {
    outcome: Outcome,
    served: usize,
    stderr: String,
    stdout: String,
}

/// Connect a client that runs `send`, let the agent handle the server side with `hooks`, and return
/// what the client was told and what the handler returned. The client closes after the reply, which
/// is what the agent waits for.
fn answered(tag: &str, hooks: Hooks, send: impl FnOnce(&mut ConnTx) + Send + 'static) -> (Answer, anyhow::Result<()>) {
    let (answer, result, _log) = answered_and_logged(tag, hooks, send);
    (answer, result)
}

/// [`answered`], with what the agent logged on the connection's thread.
fn answered_and_logged(
    tag: &str,
    hooks: Hooks,
    send: impl FnOnce(&mut ConnTx) + Send + 'static,
) -> (Answer, anyhow::Result<()>, String) {
    let (server, client, dir) = crate::test_support::raw_socket_pair(tag);
    let agent = std::thread::spawn(move || {
        crate::test_support::logged(|| handle_connection_in(Conn::new(server).unwrap(), hooks, &Control::standalone()))
    });
    let (mut rx, mut tx) = afunix::split(client).unwrap();
    send(&mut tx);
    let mut sink = TestSink::default();
    let outcome = pump_decode(&mut rx, &mut FrameReader::new(), &mut sink).expect("the reply was lost");
    drop((rx, tx));
    let (log, result) = agent.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (
        Answer {
            outcome,
            served: sink.served,
            stderr: String::from_utf8(sink.stderr).unwrap(),
            stdout: String::from_utf8(sink.stdout).unwrap(),
        },
        result,
        log,
    )
}

fn handshake(mode: Mode, command: &str) -> impl FnOnce(&mut ConnTx) + Send + 'static {
    let hs = Handshake {
        mode,
        command: Some(command.to_owned()),
        ..Handshake::pty_default()
    };
    move |tx| {
        write_frame(tx, FrameKind::Handshake, &hs.encode().unwrap()).unwrap();
        write_data(tx, Stream::Stdin, b"").unwrap();
    }
}

fn failing_starters() -> Hooks {
    Hooks {
        start_exec: |_, _, _, _| Err(StartError::Program(anyhow::anyhow!("the system cannot find the file"))),
        start_pty: |_, _, _, _, _, _| Err(StartError::Program(anyhow::anyhow!("the system cannot find the file"))),
        ..Hooks::production()
    }
}

#[test]
fn a_command_that_cannot_be_started_is_answered_with_the_cause_and_255() {
    let (answer, result) = answered("exec-spawn", failing_starters(), handshake(Mode::Exec, "nosuchprogram"));
    assert_eq!(answer.outcome, Outcome::Exited(255));
    assert_eq!(
        answer.stderr,
        "ssh-broker: the agent could not start the command: the system cannot find the file\r\n"
    );
    assert!(format!("{:#}", result.unwrap_err()).contains("cannot find the file"));
}

#[test]
fn a_shell_that_cannot_be_started_is_answered_with_the_cause_and_255() {
    let (answer, result) = answered("pty-spawn", failing_starters(), handshake(Mode::Pty, "pwsh.exe"));
    assert_eq!(answer.outcome, Outcome::Exited(255));
    assert_eq!(
        answer.stderr,
        "ssh-broker: the agent could not start the shell: the system cannot find the file\r\n"
    );
    assert!(result.is_err());
}

#[test]
fn a_first_frame_that_is_not_a_handshake_is_answered_with_254() {
    let (answer, result) = answered("not-handshake", Hooks::production(), |tx| {
        write_data(tx, Stream::Pty, b"oops").unwrap();
    });
    assert_eq!(answer.outcome, Outcome::Exited(254));
    assert!(
        answer
            .stderr
            .starts_with("ssh-broker: the agent could not read the request: "),
        "{}",
        answer.stderr
    );
    assert!(answer.stderr.contains("not a handshake"), "{}", answer.stderr);
    assert!(result.is_err());
}

#[test]
fn a_handshake_that_cannot_be_decoded_is_answered_with_254() {
    let (answer, result) = answered("junk-handshake", Hooks::production(), |tx| {
        write_frame(tx, FrameKind::Handshake, b"not a handshake").unwrap();
    });
    assert_eq!(answer.outcome, Outcome::Exited(254));
    assert!(
        answer
            .stderr
            .starts_with("ssh-broker: the agent could not read the request: "),
        "{}",
        answer.stderr
    );
    assert!(result.is_err());
}

#[test]
fn a_frame_cut_short_is_answered_not_dropped() {
    // The header promises more than comes: the client then closes its write half and waits.
    let (answer, _result) = answered("cut-short", Hooks::production(), |tx| {
        use std::io::Write;
        tx.write_all(&[FrameKind::Handshake as u8, 100, 0, 0, 0, 1, 2, 3])
            .unwrap();
        tx.shutdown_write().unwrap();
    });
    assert_eq!(answer.outcome, Outcome::Exited(254));
    assert!(
        answer.stderr.contains("could not read the request"),
        "{}",
        answer.stderr
    );
}

#[test]
fn a_client_that_connects_and_leaves_without_a_byte_is_not_a_fault() {
    // The wake that ends the accept loop is such a client.
    let (server, client, dir) = crate::test_support::raw_socket_pair("left");
    drop(client);
    let result = handle_connection_in(Conn::new(server).unwrap(), Hooks::production(), &Control::standalone());
    assert!(result.is_ok(), "{:#}", result.unwrap_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_client_that_leaves_in_the_middle_of_a_frame_is_still_a_bad_request() {
    // It sent something, so it is not the wake: the log keeps the fault.
    let (server, client, dir) = crate::test_support::raw_socket_pair("left-midway");
    let (_rx, mut tx) = afunix::split(client).unwrap();
    std::io::Write::write_all(&mut tx, &[FrameKind::Handshake as u8, 100, 0, 0, 0, 1]).unwrap();
    tx.shutdown_both().unwrap();
    let result = handle_connection_in(Conn::new(server).unwrap(), Hooks::production(), &Control::standalone());
    assert!(result.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_handler_that_panics_answers_its_connection_with_255_before_it_closes() {
    let hooks = Hooks {
        start_pty: |_, _, _, _, _, _| panic!("the starter failed"),
        ..Hooks::production()
    };
    let (server, client, dir) = crate::test_support::raw_socket_pair("panic-reply");
    let agent = std::thread::spawn(move || serve_connection(server, hooks, &Control::standalone()));
    let (mut rx, mut tx) = afunix::split(client).unwrap();
    handshake(Mode::Pty, "pwsh.exe")(&mut tx);
    let mut sink = TestSink::default();
    let outcome = pump_decode(&mut rx, &mut FrameReader::new(), &mut sink).expect("the reply was lost");
    drop((rx, tx));
    let handler = agent.join();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(outcome, Outcome::Exited(255));
    assert_eq!(
        String::from_utf8(sink.stderr).unwrap(),
        "ssh-broker: the agent failed while serving this connection: the handler panicked\r\n"
    );
    assert!(handler.is_err(), "the panic is not swallowed");
}

/// The share of the connection a panic reply keeps is not a second handle a child can inherit: a child started
/// while it is held must not keep the connection open once the agent has closed everything of its own.
#[test]
fn a_panic_reply_does_not_let_a_child_hold_the_connection_open() {
    let control = Control::standalone();
    crate::test_support::assert_a_child_does_not_hold_a_connection_open("panic-reply-child", |conn| {
        logout::PanicReply::new(conn.clone(), &control)
    });
}

#[test]
fn a_handler_that_does_not_panic_adds_nothing_to_its_reply() {
    // A desktop agent answers a logout request and returns without closing anything itself: the
    // connection ends with the handler, and no second reply is behind the first.
    let (server, client, dir) = crate::test_support::raw_socket_pair("no-panic-reply");
    let agent = std::thread::spawn(move || serve_connection(server, Hooks::production(), &Control::standalone()));
    let (mut rx, mut tx) = afunix::split(client).unwrap();
    // Nothing after the handshake: unread input at the agent's close would reset the connection.
    let logout = Handshake {
        mode: Mode::Logout,
        ..Handshake::pty_default()
    };
    write_frame(&mut tx, FrameKind::Handshake, &logout.encode().unwrap()).unwrap();
    let mut sink = TestSink::default();
    let outcome = pump_decode(&mut rx, &mut FrameReader::new(), &mut sink).expect("the reply was lost");
    let mut rest = Vec::new();
    std::io::Read::read_to_end(&mut rx, &mut rest).unwrap();
    drop((rx, tx));
    let result = agent.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(outcome, Outcome::Exited(2));
    assert!(result.is_ok());
    assert!(rest.is_empty(), "bytes after the reply: {rest:?}");
}

#[test]
fn a_connection_refused_at_accept_is_answered_with_255_not_dropped() {
    // The system hands out a connection the agent must not give to a shell: its peer is told why.
    let (server, client, dir) = crate::test_support::raw_socket_pair("refused");
    let connections = Connections::new();
    let control = Arc::new(Control::standalone());
    let mut script = Some(AcceptError::Refused {
        socket: server,
        cause: anyhow::anyhow!("the connection is inheritable by child processes"),
    });
    let end = accept_loop_with(
        || {
            Err(script
                .take()
                .unwrap_or_else(|| AcceptError::Fatal(anyhow::anyhow!("end of script"))))
        },
        &connections,
        &control,
        || false,
        |conn, control| serve_connection(conn, Hooks::production(), control),
    );
    assert!(format!("{end:#}").ends_with("end of script"), "{end:#}");

    let (mut rx, tx) = afunix::split(client).unwrap();
    let mut sink = TestSink::default();
    let outcome = pump_decode(&mut rx, &mut FrameReader::new(), &mut sink).expect("the reply was lost");
    drop((rx, tx));
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(outcome, Outcome::Exited(255));
    assert_eq!(
        String::from_utf8(sink.stderr).unwrap(),
        "ssh-broker: the agent could not use the connection: the connection is inheritable by child processes\r\n"
    );
}

// Which line a handshake starts -----

/// `command` as a `Launch::Shell` request in `mode`.
fn shell_request(mode: Mode, command: Option<&str>) -> impl FnOnce(&mut ConnTx) + Send + 'static {
    let hs = Handshake {
        mode,
        command: command.map(str::to_owned),
        launch: Launch::Shell,
        ..Handshake::pty_default()
    };
    move |tx| {
        write_frame(tx, FrameKind::Handshake, &hs.encode().unwrap()).unwrap();
        write_data(tx, Stream::Stdin, b"").unwrap();
    }
}

fn with_host(host: TestHost) -> Hooks {
    Hooks {
        shell_host: Box::new(host),
        ..failing_starters()
    }
}

#[test]
fn a_request_without_the_command_it_needs_is_answered_with_254_and_starts_nothing() {
    for (tag, mode, launch) in [
        ("exec-shell", Mode::Exec, Launch::Shell),
        ("exec-direct", Mode::Exec, Launch::Direct),
        ("pty-direct", Mode::Pty, Launch::Direct),
    ] {
        let hs = Handshake {
            mode,
            launch,
            ..Handshake::pty_default()
        };
        let (answer, result) = answered(tag, failing_starters(), move |tx| {
            write_frame(tx, FrameKind::Handshake, &hs.encode().unwrap()).unwrap();
            write_data(tx, Stream::Stdin, b"").unwrap();
        });
        assert_eq!(answer.outcome, Outcome::Exited(254), "{tag}");
        assert!(
            answer
                .stderr
                .starts_with("ssh-broker: the agent could not read the request: "),
            "{tag}: {}",
            answer.stderr
        );
        assert!(answer.stderr.contains("needs a command"), "{tag}: {}", answer.stderr);
        assert!(result.is_err(), "{tag}");
    }
}

#[test]
fn a_command_too_long_for_a_command_line_is_answered_with_255_and_starts_nothing() {
    let long = "x".repeat(40_000);
    let (answer, result) = answered(
        "too-long",
        with_host(TestHost::new()),
        shell_request(Mode::Exec, Some(&long)),
    );
    assert_eq!(answer.outcome, Outcome::Exited(255));
    assert!(answer.stderr.contains("32,767"), "{}", answer.stderr);
    assert!(
        !answer.stderr.contains("could not start"),
        "a starter was reached: {}",
        answer.stderr
    );
    assert!(result.is_err());
}

#[test]
fn a_broken_config_shows_one_warning_before_anything_else() {
    let host = TestHost::new().with_user_config("shell: {strt: pwsh.exe}\n");
    let (answer, _result) = answered("warn-exec", with_host(host), shell_request(Mode::Exec, Some("echo hi")));
    let warning = format!("ssh-broker: cannot use the shell from {USER_CONFIG}");
    assert!(answer.stderr.starts_with(&warning), "{}", answer.stderr);
    assert_eq!(
        answer.stderr.matches("cannot use the shell").count(),
        1,
        "{}",
        answer.stderr
    );
    assert!(
        answer.stderr.contains("using the built-in cmd.exe\n"),
        "{}",
        answer.stderr
    );
    // The starter fails on purpose after it: the failure reply follows the warning.
    assert!(
        answer.stderr.contains("could not start the command"),
        "{}",
        answer.stderr
    );
}

#[test]
fn a_working_config_shows_no_warning() {
    let host = TestHost::new();
    let (answer, _result) = answered("no-warn", with_host(host), shell_request(Mode::Exec, Some("echo hi")));
    assert!(!answer.stderr.contains("cannot use the shell"), "{}", answer.stderr);
}

// The elevation policy of a login -----

/// [`request_asking`] for a login that did set the variable.
fn request_for(
    mode: Mode,
    command: Option<&str>,
    elevation: ElevationPolicy,
) -> impl FnOnce(&mut ConnTx) + Send + 'static {
    request_asking(mode, command, Some(elevation))
}

/// A `Launch::Shell` request in `mode` from a login that asked for `elevation` (`None`: it set nothing).
fn request_asking(
    mode: Mode,
    command: Option<&str>,
    elevation: Option<ElevationPolicy>,
) -> impl FnOnce(&mut ConnTx) + Send + 'static {
    let hs = Handshake {
        mode,
        command: command.map(str::to_owned),
        launch: Launch::Shell,
        elevation,
        ..Handshake::pty_default()
    };
    move |tx| {
        write_frame(tx, FrameKind::Handshake, &hs.encode().unwrap()).unwrap();
        write_data(tx, Stream::Stdin, b"").unwrap();
    }
}

/// The three starts a session can be given a token at: a command on pipes, a shell, and the line a shell
/// that cannot be used falls back to.
const REQUESTS: [(&str, Mode, Option<&str>); 3] = [
    ("exec", Mode::Exec, Some("whoami")),
    ("pty", Mode::Pty, None),
    ("pty-command", Mode::Pty, Some("whoami")),
];

/// A login that asked for a level the agent cannot prepare is refused, and the refusal names both ways out.
#[test]
fn agent_refuses_a_login_that_asked_when_the_token_cannot_be_made_and_names_both_ways_out() {
    for (tag, mode, command) in REQUESTS {
        let hooks = Hooks {
            make_unelevated: |_, _| Err(anyhow::anyhow!("the token cannot be made")),
            start_exec: |_, _, _, _| panic!("a command was started for a session with no token"),
            start_pty: |_, _, _, _, _, _| panic!("a shell was started for a session with no token"),
            ..Hooks::production()
        };
        let (answer, result) = answered(
            &format!("no-token-{tag}"),
            hooks,
            request_for(mode, command, ElevationPolicy::Prompt),
        );
        assert_eq!(answer.outcome, Outcome::Exited(255), "{tag}");
        assert_eq!(
            answer.stderr,
            format!(
                "{}\r\n",
                crate::offer::text::unelevated_unavailable(Some(ElevationPolicy::Prompt), "the token cannot be made")
            ),
            "{tag}"
        );
        assert!(
            answer.stderr.contains("leaves SSH_BROKER_ELEVATION unset") && !answer.stderr.contains("always"),
            "{tag}"
        );
        assert!(result.is_err(), "{tag}");
    }
}

/// A login that asked for `always` whose level the agent cannot read is told that, and never to ask for `always`.
#[test]
fn agent_refuses_always_with_an_unreadable_level_and_does_not_tell_it_to_ask_for_always() {
    let hooks = Hooks {
        make_unelevated: |_, _| Err(anyhow::anyhow!("the level cannot be read")),
        start_exec: |_, _, _, _| panic!("a command was started for a refused login"),
        start_pty: |_, _, _, _, _, _| panic!("a shell was started for a refused login"),
        ..Hooks::production()
    };
    let (answer, result) = answered(
        "unreadable-always",
        hooks,
        request_for(Mode::Exec, Some("whoami"), ElevationPolicy::Always),
    );
    assert_eq!(answer.outcome, Outcome::Exited(255));
    assert_eq!(
        answer.stderr,
        format!(
            "{}\r\n",
            crate::offer::text::unelevated_unavailable(Some(ElevationPolicy::Always), "the level cannot be read")
        )
    );
    assert!(!answer.stderr.contains("sets it to always"), "{}", answer.stderr);
    assert!(result.is_err());
}

/// An agent below High cannot give `always`: it answers with the one sentence, exit 255, and starts nothing.
#[test]
fn agent_refuses_always_below_high_with_the_sentence_and_starts_nothing() {
    for (tag, mode, command) in REQUESTS {
        let hooks = Hooks {
            make_unelevated: |policy, _| {
                crate::account::step_down(
                    policy,
                    || Ok(crate::socket_loc::Integrity::Medium),
                    || -> anyhow::Result<Unelevated> { panic!("a token was made below High") },
                )
            },
            start_exec: |_, _, _, _| panic!("a command was started for a refused login"),
            start_pty: |_, _, _, _, _, _| panic!("a shell was started for a refused login"),
            ..Hooks::production()
        };
        let (answer, result) = answered(
            &format!("refused-{tag}"),
            hooks,
            request_for(mode, command, ElevationPolicy::Always),
        );
        assert_eq!(answer.outcome, Outcome::Exited(255), "{tag}");
        assert_eq!(
            answer.stderr,
            crate::offer::text::always_below_high(),
            "{tag}: one `ssh-broker: ` prefix and one line break"
        );
        assert!(result.is_err(), "{tag}");
    }
}

static MADE_FOR: std::sync::Mutex<Vec<Option<ElevationPolicy>>> = std::sync::Mutex::new(Vec::new());

/// The agent hands the login's policy to the maker, once, and starts with no token when it answers `Own`.
#[test]
fn the_agent_asks_for_the_token_once_with_the_policy_of_the_login() {
    let hooks = Hooks {
        make_unelevated: |policy, _| {
            MADE_FOR.lock().unwrap().push(policy);
            Ok(StepDown::Own)
        },
        ..failing_starters()
    };
    let (answer, _result) = answered(
        "asks-once",
        hooks,
        request_for(Mode::Exec, Some("whoami"), ElevationPolicy::AutoApprove),
    );
    assert_eq!(
        *MADE_FOR.lock().unwrap(),
        [Some(ElevationPolicy::AutoApprove)],
        "the maker was called once, with the login's policy"
    );
    assert!(
        answer.stderr.contains("could not start the command"),
        "{}",
        answer.stderr
    );
}

/// The starts of the tests below: `(starter, the shell inherits a handle from the verb, it was given a token)`.
static STARTS: std::sync::Mutex<Vec<(&'static str, bool, bool)>> = std::sync::Mutex::new(Vec::new());

/// An agent at High, whatever the level of the test process: the rule with the level fixed, and a real token.
fn at_high(tag: &str, policy: ElevationPolicy, host: TestHost, mode: Mode, command: Option<&str>) {
    let recording = Hooks {
        shell_host: Box::new(host),
        make_unelevated: |policy, _| {
            crate::account::step_down(
                policy,
                || Ok(crate::socket_loc::Integrity::High),
                || UnelevatedToken::of_this_process().map(Unelevated::Cut),
            )
        },
        start_exec: |_, _, token, _| {
            STARTS
                .lock()
                .unwrap()
                .push(("exec", false, matches!(token, SessionToken::Cut(_))));
            Err(StartError::Program(anyhow::anyhow!("recorded")))
        },
        start_pty: |program, _, _, _, token, _| {
            let verb = matches!(program, Program::WithHandle { .. });
            STARTS
                .lock()
                .unwrap()
                .push(("pty", verb, matches!(token, SessionToken::Cut(_))));
            Err(StartError::Program(anyhow::anyhow!("recorded")))
        },
        ..Hooks::production()
    };
    let _ = answered(tag, recording, request_for(mode, command, policy));
}

/// Serialises the tests that read [`STARTS`]: the starters are plain function pointers recording into one list.
static STARTS_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn taken_starts() -> Vec<(&'static str, bool, bool)> {
    std::mem::take(&mut *STARTS.lock().unwrap())
}

#[test]
fn agent_gives_prompt_never_and_auto_approve_the_stepped_down_token_at_high() {
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    taken_starts();
    let broken = || TestHost::new().with_user_config("shell: {strt: x}\n");
    for (n, policy) in [
        ElevationPolicy::Never,
        ElevationPolicy::Prompt,
        ElevationPolicy::AutoApprove,
    ]
    .into_iter()
    .enumerate()
    {
        at_high(
            &format!("stepped-exec-{n}"),
            policy,
            TestHost::new(),
            Mode::Exec,
            Some("whoami"),
        );
        at_high(&format!("stepped-pty-{n}"), policy, TestHost::new(), Mode::Pty, None);
        // A shell that cannot be used is started through the `session-shell` verb first, and that start is
        // given the token too.
        at_high(&format!("stepped-verb-{n}"), policy, broken(), Mode::Pty, None);
        assert_eq!(
            taken_starts(),
            [
                ("exec", false, true),
                ("pty", false, true),
                // The verb's start, then the shell the agent starts itself when the verb cannot be started.
                ("pty", true, true),
                ("pty", false, true),
            ],
            "{policy:?}"
        );
    }
}

#[test]
fn agent_gives_always_its_own_token_at_high() {
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    taken_starts();
    let broken = || TestHost::new().with_user_config("shell: {strt: x}\n");
    at_high(
        "own-exec",
        ElevationPolicy::Always,
        TestHost::new(),
        Mode::Exec,
        Some("whoami"),
    );
    at_high("own-pty", ElevationPolicy::Always, TestHost::new(), Mode::Pty, None);
    at_high("own-verb", ElevationPolicy::Always, broken(), Mode::Pty, None);
    assert_eq!(
        taken_starts(),
        [
            ("exec", false, false),
            ("pty", false, false),
            ("pty", true, false),
            ("pty", false, false),
        ]
    );
}

// A login that set nothing and cannot be stepped down -----

/// The hooks of an agent at High whose unelevated token cannot be made: the one rule, with a maker that fails, and
/// starters that record into [`STARTS`].
fn hooks_at_high_without_a_token(host: TestHost) -> Hooks {
    Hooks {
        shell_host: Box::new(host),
        make_unelevated: |asked, _| {
            crate::account::step_down(
                asked,
                || Ok(crate::socket_loc::Integrity::High),
                || -> anyhow::Result<Unelevated> { Err(anyhow::anyhow!("the token cannot be made")) },
            )
        },
        start_exec: |_, _, token, _| {
            STARTS
                .lock()
                .unwrap()
                .push(("exec", false, matches!(token, SessionToken::Cut(_))));
            Err(StartError::Program(anyhow::anyhow!("recorded")))
        },
        start_pty: |program, _, _, _, token, _| {
            let verb = matches!(program, Program::WithHandle { .. });
            STARTS
                .lock()
                .unwrap()
                .push(("pty", verb, matches!(token, SessionToken::Cut(_))));
            Err(StartError::Program(anyhow::anyhow!("recorded")))
        },
        ..Hooks::production()
    }
}

/// The agent at High whose unelevated token cannot be made, asked by a login that set nothing.
fn at_high_without_a_token(tag: &str, host: TestHost, mode: Mode, command: Option<&str>) -> Answer {
    answered(
        tag,
        hooks_at_high_without_a_token(host),
        request_asking(mode, command, None),
    )
    .0
}

/// The real agent handler hands a command back to the real command relay of the shim, over one connection:
/// the shim says why, runs nothing and reads none of its stdin, and the agent's handler returns once the shim's
/// side has closed (the agent waits for that after it ends its own).
#[test]
fn a_real_agent_that_cannot_step_a_command_down_hands_it_back_to_the_real_relay_with_stdin_unread() {
    use crate::test_support::RecordedInput;
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    taken_starts();
    let (server, client, dir) = crate::test_support::raw_socket_pair("handback-relay");
    let agent =
        std::thread::spawn(move || handle_connection_with(server, hooks_at_high_without_a_token(TestHost::new())));
    let (stdin, input_dropped, reads) = RecordedInput::new(b"for the shell that runs the command");
    let mut stderr = Vec::new();

    let relayed = crate::shim_pty::relay_exec(client, "whoami", None, stdin, &mut stderr).unwrap();
    let handler = agent.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(relayed, None, "the command falls open");
    let stderr = String::from_utf8(stderr).unwrap();
    let prefix = crate::shim_pty::unavailable_message(None);
    assert!(stderr.starts_with(&prefix), "{stderr}");
    assert!(stderr.contains("the token cannot be made"), "{stderr}");
    input_dropped.recv().expect("the input is dropped when the relay ends");
    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0, "stdin was read");
    assert!(taken_starts().is_empty(), "a start hook was called");
    assert!(handler.is_ok(), "{:#}", handler.unwrap_err());
}

/// A login that set nothing is not refused when its session cannot be stepped down, and the agent hosts no session
/// it could not step down: it answers one `HandBack` with the cause, in both modes, and starts nothing.
#[test]
fn agent_hands_back_a_login_that_set_nothing_when_it_cannot_step_it_down_and_starts_nothing() {
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for (tag, mode, command) in REQUESTS {
        taken_starts();
        let answer = at_high_without_a_token(&format!("handback-{tag}"), TestHost::new(), mode, command);
        assert_eq!(
            answer.outcome,
            Outcome::HandedBack("the token cannot be made".to_owned()),
            "{tag}"
        );
        assert!(taken_starts().is_empty(), "{tag}: the start hook was called");
        assert_eq!(answer.served, 0, "{tag}");
        assert!(answer.stderr.is_empty() && answer.stdout.is_empty(), "{tag}");
    }
}

/// A shell configuration the agent cannot plan changes nothing about a hand-back: the shell is the shim's business
/// after it, and the agent reads the configuration only for a session it hosts. Here the configured shell is
/// broken and the built-in `cmd.exe` cannot be found, so planning fails.
#[test]
fn agent_hands_back_before_it_reads_a_broken_shell_into_a_warning() {
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    taken_starts();
    let host = TestHost {
        no_system_dir: true,
        ..TestHost::new().with_user_config("shell: {strt: x}\n")
    };
    assert!(
        crate::shell::plan(&host, &crate::shell::Session::Interactive).is_err(),
        "the host must fail the planning, or this test says nothing"
    );
    let answer = at_high_without_a_token("handback-broken", host, Mode::Exec, Some("whoami"));
    assert_eq!(
        answer.outcome,
        Outcome::HandedBack("the token cannot be made".to_owned())
    );
    assert!(taken_starts().is_empty());
    assert!(answer.stderr.is_empty(), "{}", answer.stderr);
}

/// A login that set a level is not handed back: the shim could not run it as it asked.
#[test]
fn agent_does_not_hand_back_a_login_that_set_a_level() {
    for (tag, mode, command) in REQUESTS {
        let hooks = Hooks {
            make_unelevated: |asked, _| {
                crate::account::step_down(
                    asked,
                    || Ok(crate::socket_loc::Integrity::High),
                    || -> anyhow::Result<Unelevated> { Err(anyhow::anyhow!("the token cannot be made")) },
                )
            },
            start_exec: |_, _, _, _| panic!("a command was started for a refused login"),
            start_pty: |_, _, _, _, _, _| panic!("a shell was started for a refused login"),
            ..Hooks::production()
        };
        let (answer, result) = answered(
            &format!("no-handback-{tag}"),
            hooks,
            request_for(mode, command, ElevationPolicy::Prompt),
        );
        assert_eq!(answer.outcome, Outcome::Exited(255), "{tag}");
        assert_eq!(answer.served, 0, "{tag}");
        assert!(result.is_err(), "{tag}");
    }
}

// The interactive logon -----

/// How many tokens were cut by [`cuts_a_token`], and what it answers.
static CUTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn cuts_a_token() -> anyhow::Result<Unelevated> {
    CUTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    UnelevatedToken::of_this_process().map(Unelevated::Cut)
}

/// The rule of an agent at High that has an interactive logon; without it, the token is what `cut` makes.
fn with_the_logon(
    asked: Option<ElevationPolicy>,
    logon: Option<&SharedLogon>,
    cut: fn() -> anyhow::Result<Unelevated>,
) -> anyhow::Result<StepDown<Unelevated>> {
    crate::account::step_down(
        asked,
        || Ok(crate::socket_loc::Integrity::High),
        || match logon {
            Some(logon) => Ok(Unelevated::Interactive(Arc::clone(logon))),
            None => cut(),
        },
    )
}

/// An agent at High whose session host fails, and which has no luck with the program either once it is started
/// without a host. The starters record into [`STARTS`].
fn hooks_with_a_failing_host(host: TestHost, make: UnelevatedMaker) -> Hooks {
    fn outcome(token: SessionToken<'_>) -> StartError {
        match token {
            SessionToken::Interactive(_) => StartError::Host(anyhow::anyhow!("the host is gone")),
            SessionToken::Cut(_) | SessionToken::Own => StartError::Program(anyhow::anyhow!("recorded")),
        }
    }
    let logon = InteractiveLogon::new(
        crate::test_support::own_token_at(crate::account::INTEGRITY_MEDIUM),
        PathBuf::from("ssh-broker.exe"),
    )
    .unwrap();
    Hooks {
        shell_host: Box::new(host),
        logon: SessionsLogon::Received(Arc::new(logon)),
        make_unelevated: make,
        start_exec: |_, _, token, _| {
            let cut = matches!(token, SessionToken::Cut(_));
            STARTS.lock().unwrap().push(("exec", false, cut));
            Err(outcome(token))
        },
        start_pty: |program, _, _, _, token, _| {
            let verb = matches!(program, Program::WithHandle { .. });
            let cut = matches!(token, SessionToken::Cut(_));
            STARTS.lock().unwrap().push(("pty", verb, cut));
            Err(outcome(token))
        },
        ..Hooks::production()
    }
}

/// A host that fails costs the session the interactive logon, not its start: the start is made again with the cut
/// token, which is made once and used by every attempt of it, and the client is told. A terminal session is told
/// through the verb, which here cannot be started either.
#[test]
fn a_session_whose_host_fails_is_started_on_the_cut_token_with_a_warning() {
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let broken = || TestHost::new().with_user_config("shell: {strt: x}\n");
    for (tag, host, mode, command, starts) in [
        (
            "exec",
            TestHost::new(),
            Mode::Exec,
            Some("whoami"),
            vec![("exec", false, false), ("exec", false, true)],
        ),
        (
            "pty",
            TestHost::new(),
            Mode::Pty,
            None,
            vec![("pty", true, false), ("pty", true, true), ("pty", false, true)],
        ),
        (
            "verb",
            broken(),
            Mode::Pty,
            None,
            vec![("pty", true, false), ("pty", true, true), ("pty", false, true)],
        ),
    ] {
        taken_starts();
        CUTS.store(0, std::sync::atomic::Ordering::SeqCst);
        let hooks = hooks_with_a_failing_host(host, |asked, logon| with_the_logon(asked, logon, cuts_a_token));
        let hs = Handshake {
            mode,
            command: command.map(str::to_owned),
            launch: Launch::Shell,
            elevation: None,
            notices: vec!["the login's notice".to_owned()],
            ..Handshake::pty_default()
        };
        let (answer, _) = answered(&format!("host-{tag}"), hooks, move |tx| {
            write_frame(tx, FrameKind::Handshake, &hs.encode().unwrap()).unwrap();
        });
        assert_eq!(taken_starts(), starts, "{tag}");
        assert_eq!(CUTS.load(std::sync::atomic::Ordering::SeqCst), 1, "{tag}");
        assert_eq!(answer.outcome, Outcome::Exited(255), "{tag}: the program did not start");
        let shown = format!("{}{}", answer.stdout, answer.stderr);
        let warning = crate::offer::text::session_host_failed("the host is gone");
        for text in [warning.as_str(), "the login's notice"] {
            assert_eq!(shown.matches(text).count(), 1, "{tag}: {shown}");
        }
        assert!(shown.starts_with(&warning), "{tag}: {shown}");
    }
}

/// After the host's failure the session is an ordinary one on the cut token: its output and its exit code arrive, after
/// the warning. The verb is refused in a terminal, since this test's program has none, so the warning comes ahead of the
/// shell's output as frames.
#[test]
fn a_session_whose_host_fails_runs_on_the_cut_token_after_one_warning() {
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for (tag, mode) in [("exec", Mode::Exec), ("pty", Mode::Pty)] {
        let hooks = Hooks {
            start_exec: |line, cwd, token, env| match token {
                SessionToken::Interactive(_) => Err(StartError::Host(anyhow::anyhow!("the host is gone"))),
                SessionToken::Cut(_) => ExecChild::spawn(line, cwd, token, env),
                SessionToken::Own => panic!("an unelevated login got the agent's own token"),
            },
            start_pty: |program, cols, rows, cwd, token, env| match (token, program) {
                (SessionToken::Interactive(_), _) => Err(StartError::Host(anyhow::anyhow!("the host is gone"))),
                (SessionToken::Cut(_), Program::WithHandle { .. }) => {
                    Err(StartError::Program(anyhow::anyhow!("no verb here")))
                }
                (SessionToken::Cut(_), program) => PtySession::spawn(program, cols, rows, cwd, token, env),
                (SessionToken::Own, _) => panic!("an unelevated login got the agent's own token"),
            },
            ..hooks_with_a_failing_host(TestHost::new(), |asked, logon| {
                with_the_logon(asked, logon, cuts_a_token)
            })
        };
        let hs = Handshake {
            mode,
            command: Some("cmd.exe /c echo served& exit 7".to_owned()),
            elevation: None,
            ..Handshake::pty_default()
        };
        let (answer, result) = answered(&format!("host-runs-{tag}"), hooks, move |tx| {
            write_frame(tx, FrameKind::Handshake, &hs.encode().unwrap()).unwrap();
            if mode == Mode::Exec {
                write_data(tx, Stream::Stdin, b"").unwrap();
            }
        });
        result.unwrap();
        assert_eq!(answer.served, 1, "{tag}");
        assert_eq!(answer.outcome, Outcome::Exited(7), "{tag}");
        let warning = crate::offer::text::session_host_failed("the host is gone");
        let (told, output) = match mode {
            Mode::Exec => (&answer.stderr, &answer.stdout),
            _ => (&answer.stdout, &answer.stdout),
        };
        assert_eq!(told.matches(&warning).count(), 1, "{tag}: {told}");
        assert!(told.starts_with(&warning), "{tag}: {told}");
        assert!(output.contains("served"), "{tag}: {output}");
    }
}

/// A host that fails after it has created a command does not change the command's session, so only the log can tell.
#[test]
fn a_command_whose_host_failed_after_it_started_ends_as_usual_and_the_log_has_the_hosts_code() {
    /// A command whose host is a program that has ended with `host_code`.
    fn start(line: &str, cwd: Option<&Path>, env: &[(&str, &str)], host_code: u32) -> Result<ExecChild, StartError> {
        let host = crate::test_support::stand_in_host(&format!("cmd.exe /c exit {host_code}"));
        assert_eq!(crate::winutil::wait_for_exit(&host.process).unwrap(), host_code);
        let mut child = ExecChild::spawn(line, cwd, SessionToken::Own, env)?;
        child.host = Some(host);
        Ok(child)
    }
    let starters: [(u32, ExecStarter); 2] = [
        (0, |line, cwd, _, env| start(line, cwd, env, 0)),
        (3, |line, cwd, _, env| start(line, cwd, env, 3)),
    ];
    for (code, start_exec) in starters {
        let hooks = Hooks {
            start_exec,
            ..Hooks::production()
        };
        let line = "cmd.exe /c echo served& exit 7";
        let (answer, result, log) =
            answered_and_logged(&format!("lost-host-{code}"), hooks, handshake(Mode::Exec, line));
        result.unwrap();
        assert_eq!(answer.outcome, Outcome::Exited(7), "{code}");
        assert_eq!(answer.stdout.trim_end(), "served", "{code}");
        assert_eq!(log.contains("a session host ended with"), code != 0, "{code}: {log}");
        assert_eq!(log.contains("ended with 0x3 after"), code == 3, "{code}: {log}");
    }
}

/// The start after a failed host is told that first and then what the login brought, and it is the last.
#[test]
fn the_start_after_a_failed_host_has_the_cut_token_and_says_so_first() {
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let logon = InteractiveLogon::new(
        crate::test_support::own_token_at(crate::account::INTEGRITY_MEDIUM),
        PathBuf::from("ssh-broker.exe"),
    )
    .unwrap();
    let token = token::LoginToken::prepare(
        |asked, logon| with_the_logon(asked, logon, cuts_a_token),
        None,
        &SessionsLogon::Received(Arc::new(logon)),
    )
    .expect("the interactive logon is the token");
    let mut starts = Vec::new();
    let ended = token.start(&["the login's".to_owned()], |token, texts| {
        starts.push((matches!(token, SessionToken::Cut(_)), texts.to_vec()));
        Err::<(), _>(StartError::Host(anyhow::anyhow!("the host is gone")))
    });
    let warning = crate::offer::text::session_host_failed("the host is gone");
    assert_eq!(
        starts,
        [
            (false, vec!["the login's".to_owned()]),
            (true, vec![warning, "the login's".to_owned()]),
        ]
    );
    assert!(matches!(ended, Err(NotStarted::Failed(_))));
}

/// An agent that could not take the interactive logon it was promised runs its unelevated sessions on the cut token, and
/// each of them says why, ahead of what the login brought. An elevated session would not have run on that logon.
#[test]
fn every_unelevated_session_of_an_agent_that_lost_its_logon_says_why() {
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lost = SessionsLogon::Lost {
        cause: "nothing came".to_owned(),
    };
    let line = crate::offer::text::no_interactive_logon("nothing came");
    for (asked, on_the_cut_token) in [
        (None, true),
        (Some(ElevationPolicy::Prompt), true),
        (Some(ElevationPolicy::Always), false),
    ] {
        let make: UnelevatedMaker = |asked, logon| with_the_logon(asked, logon, cuts_a_token);
        let token = token::LoginToken::prepare(make, asked, &lost).expect("there is a token without the logon");
        let mut starts = Vec::new();
        let started = token.start(&["the login's".to_owned()], |token, texts| {
            starts.push((matches!(token, SessionToken::Cut(_)), texts.to_vec()));
            Ok(())
        });
        assert!(started.is_ok(), "{asked:?}");
        let told = on_the_cut_token.then(|| line.clone()).into_iter();
        let texts: Vec<String> = told.chain(["the login's".to_owned()]).collect();
        assert_eq!(starts, [(on_the_cut_token, texts)], "{asked:?}");
    }

    // To the client, in both modes.
    for (tag, mode, command) in [("exec", Mode::Exec, Some("whoami")), ("pty", Mode::Pty, None)] {
        let hooks = Hooks {
            logon: lost.clone(),
            ..hooks_with_a_failing_host(TestHost::new(), |asked, logon| {
                with_the_logon(asked, logon, cuts_a_token)
            })
        };
        let hs = Handshake {
            mode,
            command: command.map(str::to_owned),
            launch: Launch::Shell,
            ..Handshake::pty_default()
        };
        let (answer, _) = answered(&format!("lost-logon-{tag}"), hooks, move |tx| {
            write_frame(tx, FrameKind::Handshake, &hs.encode().unwrap()).unwrap();
        });
        let shown = format!("{}{}", answer.stdout, answer.stderr);
        assert_eq!(shown.matches(&line).count(), 1, "{tag}: {shown}");
    }
}

/// Without a cut token either, the login gets the answer of an agent that could not step it down, and no program.
#[test]
fn a_login_whose_host_fails_and_that_cannot_be_cut_down_is_answered_as_without_the_logon() {
    let _serial = STARTS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let no_token: UnelevatedMaker =
        |asked, logon| with_the_logon(asked, logon, || Err(anyhow::anyhow!("the token cannot be made")));
    let broken = || TestHost::new().with_user_config("shell: {strt: x}\n");
    for (tag, mode, command) in REQUESTS {
        for asked in [None, Some(ElevationPolicy::Prompt)] {
            taken_starts();
            let (answer, _) = answered(
                &format!("host-no-token-{tag}-{}", asked.is_some()),
                hooks_with_a_failing_host(broken(), no_token),
                request_asking(mode, command, asked),
            );
            assert_eq!(taken_starts().len(), 1, "{tag}: only the host was tried");
            let expected = match asked {
                None => (
                    Outcome::HandedBack("the token cannot be made".to_owned()),
                    String::new(),
                ),
                Some(_) => (
                    Outcome::Exited(255),
                    format!(
                        "{}\r\n",
                        crate::offer::text::unelevated_unavailable(asked, "the token cannot be made")
                    ),
                ),
            };
            assert_eq!((answer.outcome, answer.stderr), expected, "{tag} {asked:?}");
            assert!(answer.stdout.is_empty(), "{tag} {asked:?}: {}", answer.stdout);
        }
    }
}

// The answer -----

/// `Serving` means the session's process has started: a start that fails is answered with the ordinary failure
/// reply, and `Serving` was never sent. A working maker, `Own` and a `Token` alike.
#[test]
fn a_start_that_fails_is_never_answered_with_serving() {
    fn own(_: Option<ElevationPolicy>, _: Option<&SharedLogon>) -> anyhow::Result<StepDown<Unelevated>> {
        Ok(StepDown::Own)
    }
    fn token(_: Option<ElevationPolicy>, _: Option<&SharedLogon>) -> anyhow::Result<StepDown<Unelevated>> {
        Ok(StepDown::Token(Unelevated::Cut(UnelevatedToken::of_this_process()?)))
    }
    for (tag, mode, command) in REQUESTS {
        for (which, maker) in [("own", own as UnelevatedMaker), ("token", token)] {
            let hooks = Hooks {
                make_unelevated: maker,
                ..failing_starters()
            };
            let (answer, result) = answered(
                &format!("serving-{tag}-{which}"),
                hooks,
                request_for(mode, command, ElevationPolicy::Prompt),
            );
            assert_eq!(
                answer.served, 0,
                "{tag} {which}: Serving was sent for a start that failed"
            );
            assert_eq!(answer.outcome, Outcome::Exited(255), "{tag} {which}");
            assert!(
                answer.stderr.contains("could not start the"),
                "{tag} {which}: {}",
                answer.stderr
            );
            assert!(result.is_err(), "{tag} {which}");
        }
    }
}

/// A session that starts and ends by itself: `Serving` first, then its output and its exit code, in both modes.
#[test]
fn agent_answers_serving_first_and_then_the_output_of_a_session_that_starts() {
    for (tag, mode) in [("exec", Mode::Exec), ("pty", Mode::Pty)] {
        let hooks = Hooks {
            make_unelevated: |_, _| Ok(StepDown::Own),
            ..Hooks::production()
        };
        let hs = Handshake {
            mode,
            command: Some("cmd.exe /c echo served & exit 7".to_owned()),
            elevation: Some(ElevationPolicy::Prompt),
            ..Handshake::pty_default()
        };
        let (answer, result) = answered(&format!("serving-runs-{tag}"), hooks, move |tx| {
            write_frame(tx, FrameKind::Handshake, &hs.encode().unwrap()).unwrap();
            if mode == Mode::Exec {
                write_data(tx, Stream::Stdin, b"").unwrap();
            }
        });
        result.unwrap();
        // The pump takes `Serving` only as the first frame, so once is first.
        assert_eq!(answer.served, 1, "{tag}");
        assert_eq!(answer.outcome, Outcome::Exited(7), "{tag}");
        assert!(answer.stdout.contains("served"), "{tag}: {}", answer.stdout);
    }
}

/// `Serving` is written after the session's process has started, not before, in both modes. The hook that runs
/// right after the start holds the agent there until the client has looked at its connection: a write that had
/// completed is readable at once on this socket, so a client that finds nothing proves nothing was written yet.
#[test]
fn nothing_is_written_to_the_client_until_the_session_has_started() {
    for (tag, mode) in [("exec", Mode::Exec), ("pty", Mode::Pty)] {
        nothing_is_written_until_started(tag, mode);
    }
}

fn nothing_is_written_until_started(tag: &str, mode: Mode) {
    use std::sync::{Mutex, mpsc};
    let (started, client_hears_of_it) = mpsc::channel::<()>();
    let (client_has_looked, agent_waits_for_it) = mpsc::channel::<()>();
    let agent_waits_for_it = Mutex::new(agent_waits_for_it);
    let hooks = Hooks {
        make_unelevated: |_, _| Ok(StepDown::Own),
        after_spawn: Box::new(move || {
            started.send(()).unwrap();
            // An error is the test having failed before it looked; the agent goes on and ends.
            let _ = agent_waits_for_it.lock().unwrap().recv();
        }),
        ..Hooks::production()
    };
    let (server, client, dir) = crate::test_support::raw_socket_pair(&format!("serving-after-start-{tag}"));
    let agent =
        std::thread::spawn(move || handle_connection_in(Conn::new(server).unwrap(), hooks, &Control::standalone()));
    let (mut rx, mut tx) = afunix::split(client).unwrap();
    let hs = Handshake {
        mode,
        command: Some("cmd.exe /c exit 0".to_owned()),
        ..Handshake::pty_default()
    };
    write_frame(&mut tx, FrameKind::Handshake, &hs.encode().unwrap()).unwrap();
    client_hears_of_it
        .recv()
        .expect("the agent ended before it started the session");

    // The agent is held in the hook: the session has started, and nothing has been written to this connection.
    // A read with a limit that has already passed makes one `recv` and says `TimedOut` when it finds nothing.
    rx.set_read_timeout(Some(std::time::Duration::ZERO));
    let found = std::io::Read::read(&mut rx, &mut [0u8; 1]);
    rx.set_read_timeout(None);
    client_has_looked.send(()).unwrap();
    assert!(
        matches!(&found, Err(e) if e.kind() == std::io::ErrorKind::TimedOut),
        "something was written before the session had started: {found:?}"
    );

    let mut sink = TestSink::default();
    let outcome = pump_decode(&mut rx, &mut FrameReader::new(), &mut sink).expect("the reply was lost");
    drop((rx, tx));
    agent.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(sink.served, 1);
    assert_eq!(outcome, Outcome::Exited(0));
}
