//! Host tests for the line a handshake asks the agent to start (pure; runs on any platform).

use std::path::{Path, PathBuf};

use super::{Launched, Spawn, launch_line, notice_frame, start};
use crate::handoff::SessionRequest;
use crate::protocol::{Handshake, Launch, Mode, Stream};
use crate::shell::StartError;
use crate::shell::test_host::{SYSTEM_CMD, TestHost, USER_CONFIG};

const PWSH: &str = r"C:\Program Files\PowerShell\7\pwsh.exe";

fn pwsh_host() -> TestHost {
    TestHost::new()
        .with_program("pwsh.exe", PWSH)
        .with_user_config("shell: pwsh.exe\n")
}

fn handshake(mode: Mode, command: Option<&str>, launch: Launch) -> Handshake {
    Handshake {
        mode,
        command: command.map(str::to_owned),
        launch,
        ..Handshake::pty_default()
    }
}

fn launched<'a>(hs: &'a Handshake, host: &TestHost) -> Launched<'a> {
    match launch_line(hs, host) {
        Ok(launched) => launched,
        Err(error) => panic!("{hs:?} was refused: {error:?}"),
    }
}

#[test]
fn a_direct_launch_runs_the_line_unchanged() {
    for mode in [Mode::Exec, Mode::Pty] {
        let line = r#""C:\a b\ssh-broker.exe" doctor-probe"#;
        let hs_got = handshake(mode, Some(line), Launch::Direct);
        let got = launched(&hs_got, &pwsh_host());
        assert_eq!(got.line, line);
        assert_eq!(got.notice, None);
    }
}

#[test]
fn a_shell_launch_runs_the_command_through_the_configured_shell() {
    let host = pwsh_host();
    let hs_exec = handshake(Mode::Exec, Some("echo hi"), Launch::Shell);
    let exec = launched(&hs_exec, &host);
    assert_eq!(exec.line, format!(r#""{PWSH}" -c "echo hi""#));
    // A terminal with a command appends it as written, the way OpenSSH does.
    let hs_pty = handshake(Mode::Pty, Some("echo  hi"), Launch::Shell);
    let pty = launched(&hs_pty, &host);
    assert_eq!(pty.line, format!(r#""{PWSH}" -c echo  hi"#));
    let hs_login = handshake(Mode::Pty, None, Launch::Shell);
    let login = launched(&hs_login, &host);
    assert_eq!(login.line, format!(r#""{PWSH}""#));
}

#[test]
fn the_built_in_cmd_exe_runs_with_cmd_packing() {
    let host = TestHost::new();
    let hs_exec = handshake(Mode::Exec, Some("echo hi"), Launch::Shell);
    let exec = launched(&hs_exec, &host);
    assert_eq!(exec.line, format!(r#"{SYSTEM_CMD} /c "echo hi""#));
}

#[test]
fn exec_without_a_command_and_direct_without_a_command_are_bad_requests() {
    for hs in [
        handshake(Mode::Exec, None, Launch::Shell),
        handshake(Mode::Exec, None, Launch::Direct),
        handshake(Mode::Pty, None, Launch::Direct),
    ] {
        assert!(launch_line(&hs, &pwsh_host()).is_err(), "{hs:?}");
    }
}

#[test]
fn a_broken_config_sends_one_warning_then_runs_cmd_exe() {
    let host = TestHost::new().with_user_config("shell: {strt: pwsh.exe}\n");
    let hs_got = handshake(Mode::Exec, Some("echo hi"), Launch::Shell);
    let got = launched(&hs_got, &host);
    assert_eq!(got.line, format!(r#"{SYSTEM_CMD} /c "echo hi""#));
    let notice = got.notice.expect("a warning");
    assert!(
        notice.contains(USER_CONFIG) && notice.contains("strt") && notice.contains("cmd.exe"),
        "{notice}"
    );
}

#[test]
fn an_unresolvable_program_warns_with_its_name() {
    let host = TestHost::new().with_user_config("shell: nonesuch.exe\n");
    let hs_got = handshake(Mode::Pty, None, Launch::Shell);
    let got = launched(&hs_got, &host);
    assert_eq!(got.line, SYSTEM_CMD);
    assert!(got.notice.unwrap().contains("nonesuch.exe"));
}

#[test]
fn a_line_that_cannot_be_made_is_an_error() {
    let long = "x".repeat(40_000);
    assert!(launch_line(&handshake(Mode::Exec, Some(&long), Launch::Shell), &pwsh_host()).is_err());
    assert!(launch_line(&handshake(Mode::Exec, Some("a\0b"), Launch::Shell), &pwsh_host()).is_err());
}

#[test]
fn the_config_is_read_once_per_connection_and_again_for_the_next() {
    let host = pwsh_host();
    let hs = handshake(Mode::Exec, Some("echo hi"), Launch::Shell);
    launched(&hs, &host);
    assert_eq!(
        host.read_log(),
        [PathBuf::from(USER_CONFIG)],
        "one connection reads each layer once"
    );
    launched(&hs, &host);
    assert_eq!(
        host.read_log(),
        [PathBuf::from(USER_CONFIG), PathBuf::from(USER_CONFIG)]
    );
}

#[test]
fn a_direct_launch_reads_no_config() {
    let host = pwsh_host();
    launched(&handshake(Mode::Exec, Some("x"), Launch::Direct), &host);
    assert!(host.read_log().is_empty());
}

#[test]
fn the_warning_goes_to_the_stream_the_session_shows() {
    let text = "ssh-broker: cannot use the shell from x (pwsh.exe): not found on PATH; using the built-in cmd.exe";
    let (stream, bytes) = notice_frame(Mode::Pty, text);
    assert_eq!(stream, Stream::Pty);
    assert_eq!(
        bytes,
        format!("{text}\r\n").into_bytes(),
        "a terminal needs a carriage return"
    );
    let (stream, bytes) = notice_frame(Mode::Exec, text);
    assert_eq!(stream, Stream::Stderr);
    assert_eq!(bytes, format!("{text}\n").into_bytes());
}

#[test]
fn a_shell_that_cannot_start_is_replaced_by_cmd_exe_and_the_warning_names_the_error() {
    let host = pwsh_host();
    for (mode, command) in [
        (Mode::Exec, Some("echo hi")),
        (Mode::Pty, Some("echo hi")),
        (Mode::Pty, None),
    ] {
        let hs = handshake(mode, command, Launch::Shell);
        let first = launched(&hs, &host);
        let mut tried = Vec::new();
        let mut notice = None;
        let (started, configured) = start(
            &host,
            &first,
            &[],
            None,
            |spawn| {
                let Spawn::Line(line) = spawn else { panic!("{spawn:?}") };
                tried.push(line.to_owned());
                if line.contains("pwsh.exe") {
                    return Err(StartError::Program(anyhow::anyhow!(
                        "%1 is not a valid Win32 application. (os error 193)"
                    )));
                }
                Ok(line.to_owned())
            },
            |text| notice = Some(text.to_owned()),
        )
        .unwrap();
        assert!(started.starts_with(SYSTEM_CMD), "{started}");
        assert_eq!(configured, None, "the built-in cmd.exe is not a configured shell");
        assert_eq!(tried.len(), 2, "{tried:?}");
        let notice = notice.expect("a warning for the replacement");
        assert!(
            notice.contains("pwsh.exe") && notice.contains(USER_CONFIG) && notice.contains("os error 193"),
            "{notice}"
        );
    }
}

#[test]
fn a_direct_launch_is_never_replaced() {
    let hs = handshake(Mode::Exec, Some(r"C:\ssh-broker.exe doctor-probe"), Launch::Direct);
    let first = launched(&hs, &pwsh_host());
    let mut tried = 0;
    let error = start(
        &pwsh_host(),
        &first,
        &[],
        verb(),
        |_| -> Result<(), StartError> {
            tried += 1;
            Err(StartError::Program(anyhow::anyhow!("refused")))
        },
        |_| panic!("nothing to warn about"),
    )
    .unwrap_err();
    assert_eq!((tried, format!("{error:#}")), (1, "refused".to_string()));
}

#[test]
fn a_shell_that_starts_has_no_extra_warning() {
    let hs = handshake(Mode::Exec, Some("echo hi"), Launch::Shell);
    let first = launched(&hs, &pwsh_host());
    start(
        &pwsh_host(),
        &first,
        &[],
        None,
        |_| Ok(()),
        |_| panic!("nothing to warn about"),
    )
    .unwrap();
}

// The warnings of a session =====

/// What `start` asked to spawn, in the owned form a test compares.
#[derive(Debug, PartialEq, Eq)]
enum Try {
    Line(String),
    Verb(PathBuf, SessionRequest),
}

/// The verb asked to say `notices` and to run `command`.
fn verb_for(notices: &[&str], command: Option<&str>) -> Try {
    Try::Verb(
        BROKER.into(),
        SessionRequest {
            notices: owned(notices),
            command: command.map(str::to_owned),
        },
    )
}

fn owned(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

/// What `start` came to.
struct Seen {
    tried: Vec<Try>,
    /// The texts it asked the caller to show ahead of the program.
    ahead: Vec<String>,
    /// Whether a configured shell was reported as what started, or the error.
    ended: Result<bool, StartError>,
}

/// `start` for `launched` and a login's `notices`. `fails` says which spawns fail, and how.
fn started(
    host: &TestHost,
    launched: &Launched<'_>,
    notices: &[&str],
    verb: Option<&Path>,
    fails: impl Fn(&Try) -> Option<StartError>,
) -> Seen {
    let (mut tried, mut ahead) = (Vec::new(), Vec::new());
    let ended = start(
        host,
        launched,
        &owned(notices),
        verb,
        |spawn| {
            let attempt = match spawn {
                Spawn::Line(line) => Try::Line(line.to_owned()),
                Spawn::Verb { exe, request } => Try::Verb(exe.to_owned(), request.clone()),
            };
            let failure = fails(&attempt);
            tried.push(attempt);
            failure.map_or(Ok(()), Err)
        },
        |text| ahead.push(text.to_owned()),
    )
    .map(|((), configured)| configured.is_some());
    Seen { tried, ahead, ended }
}

const BROKER: &str = r"C:\Program Files\ssh-broker\ssh-broker.exe";

fn verb() -> Option<&'static Path> {
    Some(Path::new(BROKER))
}

const NOT_VALID: &str = "%1 is not a valid Win32 application. (os error 193)";

/// The configured shell cannot be started.
fn no_pwsh(attempt: &Try) -> Option<StartError> {
    matches!(attempt, Try::Line(line) if line.contains("pwsh.exe"))
        .then(|| StartError::Program(anyhow::anyhow!(NOT_VALID)))
}

/// The verb cannot be started, and nor can the configured shell.
fn no_verb_and_no_pwsh(attempt: &Try) -> Option<StartError> {
    match attempt {
        Try::Verb(..) => Some(StartError::Other(anyhow::anyhow!("the verb is blocked"))),
        Try::Line(_) => no_pwsh(attempt),
    }
}

fn never(_: &Try) -> Option<StartError> {
    None
}

fn broken_config() -> TestHost {
    TestHost::new().with_user_config("shell: {strt: pwsh.exe}\n")
}

/// A pseudoconsole clears the screen after anything written to it ahead of the shell, so what a terminal session has
/// to say is said from inside it, by the verb. The verb finds a shell that cannot be used itself and says so, so
/// that warning is not handed to it: it would show twice. No configured shell is reported, because the verb reports
/// a missing DLL itself.
#[test]
fn a_terminal_session_with_something_to_say_starts_the_verb_with_the_notices_and_the_command_as_sent() {
    let as_sent = "  echo \"a  b\" \\\"\t\r\n✓"; // spaces-ok: the command is handed over byte for byte
    for command in [Some(as_sent), None] {
        for (host, notices) in [
            (broken_config(), &[][..]),
            (broken_config(), &["one", "two"]),
            (pwsh_host(), &["one", "two"]),
        ] {
            let hs = handshake(Mode::Pty, command, Launch::Shell);
            let seen = started(&host, &launched(&hs, &host), notices, verb(), never);
            assert_eq!(seen.tried, [verb_for(notices, command)]);
            assert!(seen.ahead.is_empty(), "{:?}", seen.ahead);
            assert!(!seen.ended.unwrap(), "{command:?} {notices:?}");
        }
    }
}

#[test]
fn a_shell_that_cannot_start_in_a_terminal_session_is_replaced_by_the_verb() {
    let host = pwsh_host();
    let hs = handshake(Mode::Pty, Some("echo hi"), Launch::Shell);
    let first = launched(&hs, &host);
    let seen = started(&host, &first, &[], verb(), no_pwsh);
    assert_eq!(seen.tried, [Try::Line(first.line), verb_for(&[], Some("echo hi"))]);
    assert!(seen.ahead.is_empty() && !seen.ended.unwrap(), "{:?}", seen.ahead);
}

/// The verb is never a way to lose the session: when it cannot be started it is not tried again, everything it would
/// have said goes ahead, in order, and the agent starts the shell, or its replacement, itself.
#[test]
fn a_verb_that_cannot_start_leaves_the_shell_to_the_agent_with_every_text_ahead() {
    for command in [Some("echo hi"), None] {
        let hs = handshake(Mode::Pty, command, Launch::Shell);

        let host = broken_config();
        let first = launched(&hs, &host);
        let seen = started(&host, &first, &["one", "two"], verb(), no_verb_and_no_pwsh);
        assert_eq!(
            seen.tried,
            [verb_for(&["one", "two"], command), Try::Line(first.line.clone())]
        );
        assert_eq!(seen.ahead, ["one", "two", first.notice.as_deref().unwrap()]);
        assert!(!seen.ended.unwrap(), "the built-in is no configured shell");

        let host = pwsh_host();
        let first = launched(&hs, &host);
        let seen = started(&host, &first, &["one"], verb(), no_verb_and_no_pwsh);
        assert_eq!(
            seen.tried[..2],
            [verb_for(&["one"], command), Try::Line(first.line.clone())]
        );
        assert!(
            matches!(&seen.tried[2..], [Try::Line(line)] if line.starts_with(SYSTEM_CMD)),
            "{:?}",
            seen.tried
        );
        assert_eq!(seen.ahead.len(), 2, "{:?}", seen.ahead);
        assert_eq!(seen.ahead[0], "one");
        assert!(seen.ahead[1].contains("os error 193"), "{:?}", seen.ahead);
        assert!(seen.ended.is_ok());
    }
}

/// A session host that failed is the caller's to answer, with another token: nothing else is tried on this one, and
/// nothing is shown ahead that the next start would show again.
#[test]
fn a_host_that_fails_ends_the_start_as_a_host_failure() {
    let host_gone = |_: &Try| Some(StartError::Host(anyhow::anyhow!("the host is gone")));
    let host = pwsh_host();
    for (mode, verb, notices) in [
        (Mode::Pty, verb(), &["one"][..]),
        (Mode::Pty, verb(), &[]),
        (Mode::Exec, None, &[]),
    ] {
        let hs = handshake(mode, Some("echo hi"), Launch::Shell);
        let seen = started(&host, &launched(&hs, &host), notices, verb, host_gone);
        assert_eq!(seen.tried.len(), 1, "{:?}", seen.tried);
        assert!(seen.ahead.is_empty(), "{:?}", seen.ahead);
        assert!(matches!(seen.ended, Err(StartError::Host(_))), "{:?}", seen.ended);
    }
}

/// A failure that is not the program's (here the pseudoconsole) is the error of the session: the shell is not blamed
/// and cmd.exe is not tried.
#[test]
fn a_failure_the_shell_did_not_cause_is_reported_as_itself() {
    let host = pwsh_host();
    let hs = handshake(Mode::Pty, None, Launch::Shell);
    let first = launched(&hs, &host);
    let seen = started(&host, &first, &[], verb(), |_| {
        Some(StartError::Other(anyhow::anyhow!("no pseudoconsole")))
    });
    assert_eq!(seen.tried, [Try::Line(first.line)]);
    assert!(seen.ahead.is_empty(), "{:?}", seen.ahead);
    assert_eq!(seen.ended.unwrap_err().to_string(), "no pseudoconsole");
}

/// The verb takes the command in a pipe, so a line at the command-line limit is no different.
#[test]
fn a_command_at_the_command_line_limit_still_gets_the_verb() {
    use crate::shell::pack::MAX_LINE_UNITS;
    let host = broken_config();
    // The longest command whose own line still fits: the line is the shell's name, `/c` and the command.
    let base = {
        let probe = handshake(Mode::Pty, Some(""), Launch::Shell);
        launched(&probe, &host).line.encode_utf16().count()
    };
    let command = "x".repeat(MAX_LINE_UNITS - 1 - base);
    let hs = handshake(Mode::Pty, Some(&command), Launch::Shell);
    let first = launched(&hs, &host);
    assert_eq!(first.line.encode_utf16().count(), MAX_LINE_UNITS - 1);
    let seen = started(&host, &first, &[], verb(), never);
    assert_eq!(seen.tried, [verb_for(&[], Some(&command))]);
}

/// Without a pseudoconsole to print on, the caller shows everything before the shell starts.
#[test]
fn a_session_without_a_pseudoconsole_has_its_texts_shown_before_the_shell() {
    let host = broken_config();
    let hs = handshake(Mode::Exec, Some("echo hi"), Launch::Shell);
    let first = launched(&hs, &host);
    let seen = started(&host, &first, &["one"], None, never);
    assert_eq!(seen.tried, [Try::Line(first.line.clone())]);
    assert_eq!(seen.ahead, ["one", first.notice.as_deref().unwrap()]);
}

#[test]
fn a_shell_that_cannot_start_in_a_session_without_a_pseudoconsole_is_warned_about_once() {
    let host = pwsh_host();
    let hs = handshake(Mode::Exec, Some("echo hi"), Launch::Shell);
    let seen = started(&host, &launched(&hs, &host), &[], None, no_pwsh);
    assert_eq!(seen.tried.len(), 2, "{:?}", seen.tried);
    assert_eq!(seen.ahead.len(), 1, "{:?}", seen.ahead);
    assert!(seen.ahead[0].contains("os error 193"), "{:?}", seen.ahead);
}

/// With nothing to say the agent starts the configured shell itself, and reports it for the missing-DLL warning.
#[test]
fn a_terminal_session_with_a_working_shell_and_nothing_to_say_starts_it_as_it_is() {
    let host = pwsh_host();
    let hs = handshake(Mode::Pty, Some("echo hi"), Launch::Shell);
    let first = launched(&hs, &host);
    let seen = started(&host, &first, &[], verb(), never);
    assert_eq!(seen.tried, [Try::Line(first.line)]);
    assert!(seen.ahead.is_empty() && seen.ended.unwrap(), "{:?}", seen.ahead);
}

#[test]
fn a_direct_launch_is_not_wrapped() {
    let hs = handshake(Mode::Pty, Some(r"C:\ssh-broker.exe doctor-probe"), Launch::Direct);
    let first = launched(&hs, &pwsh_host());
    let seen = started(&pwsh_host(), &first, &["one"], verb(), never);
    assert_eq!(seen.tried, [Try::Line(first.line)]);
    assert_eq!(seen.ahead, ["one"]);
}
