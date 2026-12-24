//! Sessions on an interactive logon that a session host starts. Windows only; **Elevated (CI only)**.
//!
//! The parent makes a throwaway administrator and starts the child half of this binary on that account's batch logon,
//! which is what an administrator's background agent runs on: High, signed on as a batch job, on nobody's desktop.
//! The child half stands in for the agent: it makes the one interactive logon and starts every session on it through
//! the production starters, one after another, with the real `ssh-broker.exe` as the host. The host's own side is
//! tested in `src/session_host/host_tests.rs`.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use ssh_broker::account::{AccountKind, Elevation, LocalAccount, elevation};
use ssh_broker::cmdline::join_args;
use ssh_broker::conpty::{Program, PtySession, read_handle, write_all_handle};
use ssh_broker::handle_value::HandleValue;
use ssh_broker::handoff::SessionRequest;
use ssh_broker::logon::{LogonType, log_on};
use ssh_broker::pipes::ExecChild;
use ssh_broker::shell::StartError;
use ssh_broker::socket_loc::Integrity;
use ssh_broker::winutil::{Handoff, InteractiveLogon, OwnedHandle, SessionToken, UnelevatedToken};
use windows::Win32::System::Threading::{CREATE_NO_WINDOW, GetCurrentProcess, LOGON_WITH_PROFILE, TerminateProcess};

#[path = "common/account.rs"]
mod account_fixture;
#[path = "common/bounded_wait.rs"]
mod bounded_wait;
#[path = "common/child_entry.rs"]
mod child_entry;
#[path = "common/command_line_probe.rs"]
mod command_line_probe;
#[path = "common/desktop.rs"]
mod desktop;
#[path = "common/drain.rs"]
mod drain;
#[path = "common/hard_errors.rs"]
mod hard_errors;
#[path = "common/machine.rs"]
mod machine;
#[path = "common/password.rs"]
mod password;
#[path = "common/process_list.rs"]
mod process_list;
#[path = "common/whoami_groups.rs"]
mod whoami_groups;

use account_fixture::{Account, SharedDir, Starter, spawn_with_token};
use whoami_groups::{TokenShown, logons_shown, token_shown};

const CHILD: &str = "the_agent_of_an_interactive_logon_runs_its_sessions";
/// The names of the copies in the pair's directory, which the account can run from.
const BROKER: &str = "ssh-broker.exe";
const PROBES: [&str; 3] = ["size_probe", "ctrl_probe", "handle_probe"];
/// The scenario the child is in, for the report on one that hangs.
const PROGRESS: &str = "progress.txt";

// The parent =====

#[test]
fn sessions_on_an_interactive_logon_are_those_of_a_terminal_at_the_desktop() {
    let _machine = machine::shared();
    let account = Account::create("inter", true);
    account.make_administrator();
    let shared = SharedDir::new("interactive");
    let dir = &shared.0;
    let copy = |from: &Path, name: &str| {
        let to = dir.join(name);
        std::fs::copy(from, &to).unwrap_or_else(|e| panic!("copy {from:?}: {e}"));
        to
    };
    let agent = copy(&std::env::current_exe().unwrap(), "agent.exe");
    copy(Path::new(env!("CARGO_BIN_EXE_ssh-broker")), BROKER);
    for probe in PROBES {
        copy(&command_line_probe::example(probe), &format!("{probe}.exe"));
    }
    child_entry::write_input(dir, &format!("{}\n{}", account.name, account.password));

    let token = signed_on(&account.name, &account.password, LogonType::Batch);
    let starter = ssh_broker::acl::Sid::current_user().unwrap().to_sddl().unwrap();
    // The runner's own window station is closed to the account, and a console program cannot start without one.
    let private = desktop::PrivateDesktop::create(&[&account.sid_text, &starter]).expect("make a desktop");
    let child = spawn_with_token(
        Starter::SecondaryLogon(LOGON_WITH_PROFILE),
        token.0,
        &account.name,
        Some(private),
        &agent,
        &child_entry::command_line(&agent, CHILD, dir),
        dir,
        &[dir.join(PROGRESS), child_entry::result_path(dir)],
        None,
        None,
        CREATE_NO_WINDOW,
    );
    child.resume();
    let code = child.wait();
    assert_eq!(
        child_entry::result(dir),
        "",
        "the scenarios that failed (exit code {code})"
    );
    assert_eq!(code, 0, "the child half failed after its scenarios");
}

fn signed_on(name: &str, password: &str, logon_type: LogonType) -> OwnedHandle {
    let account = LocalAccount {
        name: name.to_owned(),
        sid: String::new(), // the logon goes by the name
        kind: AccountKind::Local,
    };
    log_on(&account, &password::password(password), logon_type)
        .unwrap_or_else(|e| panic!("the {logon_type:?} logon of the account: {e:?}"))
}

// The child =====

/// What a scenario starts sessions with.
struct Agent {
    dir: PathBuf,
    logon: InteractiveLogon,
    /// A logon whose sessions have no host to start.
    no_broker: InteractiveLogon,
    /// One whose hosts end without an answer.
    mute_broker: InteractiveLogon,
}

fn agent_logon(name: &str, password: &str, broker: PathBuf) -> InteractiveLogon {
    let token = signed_on(name, password, LogonType::Interactive);
    InteractiveLogon::new(token, broker).expect("an administrator's interactive logon is the unelevated half")
}

/// The child half. Every scenario runs, whatever the ones before it did; the result is what failed.
#[test]
#[ignore = "the child half of a parent/child pair; its parent starts it with the pair's directory"]
fn the_agent_of_an_interactive_logon_runs_its_sessions() {
    let dir = child_entry::dir();
    assert_eq!(
        elevation().unwrap(),
        Elevation::Full,
        "the stand-in for the agent is not elevated"
    );
    let input = child_entry::input(&dir);
    let (name, password) = input.split_once('\n').expect("a name and a password");
    let agent = Agent {
        logon: agent_logon(name, password, dir.join(BROKER)),
        no_broker: agent_logon(name, password, dir.join("no-broker.exe")),
        // It wants two numbers as its arguments, and fails.
        mute_broker: agent_logon(name, password, dir.join("handle_probe.exe")),
        dir: dir.clone(),
    };
    type Scenario = fn(&Agent);
    let scenarios: [(&str, Scenario); 13] = [
        ("a host leaves nothing on the desktop", desktop_access), // first: it counts from the first host
        ("a command has the token of the desktop", command_token),
        ("a terminal has the token of the desktop", terminal_token),
        ("a command can read the services", services),
        ("a command's output, input and exit code arrive", command_streams),
        (
            "a command has its directory, its variables and a long line",
            command_surroundings,
        ),
        ("a terminal's last output and exit code arrive", terminal_output),
        (
            "a terminal follows a resize, and a command runs beside it",
            terminal_resize,
        ),
        ("a session ends when its host does", host_ended),
        ("a Ctrl+C reaches a command", ctrl_c),
        ("what cannot start is told apart", failures),
        ("the fallback shell gets its hand-off", hand_off),
        ("no host is left", no_host_left),
    ];
    let mut failed = String::new();
    for (what, scenario) in scenarios {
        std::fs::write(dir.join(PROGRESS), what).unwrap();
        if let Err(why) = bounded_wait::attempt(what, || scenario(&agent)) {
            failed.push_str(&why);
            failed.push_str("\n\n");
        }
    }
    child_entry::write_result(&dir, &failed);
}

/// What a finished program left.
#[derive(Debug)]
struct Finished {
    code: i32,
    out: String,
    err: String,
}

impl Agent {
    fn on(&self) -> SessionToken<'_> {
        SessionToken::Interactive(&self.logon)
    }

    /// Run `line` on pipes with the token `on`, with `stdin` as all of its input.
    fn run(&self, on: SessionToken<'_>, line: &str, stdin: &[u8]) -> Finished {
        self.run_in(on, line, stdin, None, &[])
    }

    fn run_in(
        &self,
        on: SessionToken<'_>,
        line: &str,
        stdin: &[u8],
        cwd: Option<&Path>,
        env: &[(&str, &str)],
    ) -> Finished {
        let mut child = ExecChild::spawn(line, cwd, on, env).unwrap_or_else(|e| panic!("start {line:.80}: {e}"));
        let (out, err) = (
            drain::drain(child.stdout_read_raw()),
            drain::drain(child.stderr_read_raw()),
        );
        let input = child.take_stdin_write().expect("a new command has its input");
        let written = write_all_handle(input.raw(), stdin);
        drop(input);
        let code = child.wait();
        // Join before any assert: the readers use handles `child` closes.
        let (out, err) = (drain::text_of(out), drain::text_of(err));
        assert!(written, "the command did not take its input: {out}{err}");
        Finished {
            code: code.expect("the exit code"),
            out,
            err,
        }
    }

    fn terminal(&self, program: Program<'_>, (cols, rows): (u16, u16)) -> PtySession {
        PtySession::spawn(program, cols, rows, None, self.on(), &[]).unwrap_or_else(|e| panic!("start a terminal: {e}"))
    }

    fn probe(&self, name: &str) -> String {
        self.dir.join(format!("{name}.exe")).to_string_lossy().into_owned()
    }
}

/// Wait for the program of `session`, close its terminal and return the exit code and the rest of the output.
fn finish(session: PtySession, output: JoinHandle<Vec<u8>>) -> (i32, String) {
    let (code, shown, host) = finish_with_host(session, output);
    assert_eq!(host, 0, "the host's exit code:\n{shown}");
    (code, shown)
}

/// [`finish`] with the exit code of the session's host, whatever it is.
fn finish_with_host(mut session: PtySession, output: JoinHandle<Vec<u8>>) -> (i32, String, u32) {
    let code = session.wait();
    session.close_pty(); // the output ends once the pseudoconsole is closed
    let shown = drain::text_of(output);
    let host = session.end_host().expect("the terminal has a host");
    (code.expect("the exit code"), shown, host.expect("the host's exit code"))
}

/// Read `session`'s output until it has shown `wanted`.
fn read_until(session: &PtySession, seen: &mut String, wanted: &str) {
    while !seen.contains(wanted) {
        let mut chunk = [0; 4096];
        let n = read_handle(session.out_read_raw(), &mut chunk);
        assert!(n > 0, "the terminal ended before it showed {wanted:?}:\n{seen}");
        seen.push_str(&String::from_utf8_lossy(&chunk[..n]));
    }
}

/// The hosts this process has started that the system still lists.
fn hosts() -> Vec<process_list::Member> {
    // SAFETY: the pseudo-handle of this process.
    let own = unsafe { GetCurrentProcess() };
    let found = process_list::descendants(own, std::process::id());
    assert!(found.unopened.is_empty(), "{:?}", found.unopened);
    let is_host = |member: &process_list::Member| member.exe.eq_ignore_ascii_case(BROKER);
    found.members.into_iter().filter(is_host).collect()
}

fn wait_for_exit_of(hosts: Vec<process_list::Member>) {
    for host in hosts {
        let bound = bounded_wait::CHILD_EXIT_BOUND;
        bounded_wait::wait_for_exit(host.handle(), host.pid, "a session host", bound, &[]);
    }
}

// The scenarios =====

/// The account's token as `whoami /groups` shows it.
fn assert_is_the_desktop_s(shown: &str) {
    assert_eq!(token_shown(shown), TokenShown::new("Medium", "deny-only"), "{shown}");
    assert_eq!(logons_shown(shown), ["interactive"], "{shown}");
}

/// `CreateProcessWithTokenW` grants its program the caller's window station and desktop on every call, and an agent
/// makes one call per session: the access entries must not pile up.
fn desktop_access(agent: &Agent) {
    let after_a_host = || {
        agent.run(agent.on(), "cmd.exe /c exit", b"");
        desktop::own_access_entries()
    };
    let first = after_a_host();
    after_a_host();
    assert_eq!(after_a_host(), first, "entries on the station and the desktop");
}

fn command_token(agent: &Agent) {
    let whoami = agent.run(agent.on(), "whoami.exe /groups /fo csv", b"");
    assert_eq!(whoami.code, 0, "{whoami:?}");
    assert_is_the_desktop_s(&whoami.out);
}

fn terminal_token(agent: &Agent) {
    // Wide enough that no row wraps.
    let session = agent.terminal(Program::Line("whoami.exe /groups /fo csv"), (400, 100));
    let output = drain::drain(session.out_read_raw());
    let (code, shown) = finish(session, output);
    assert_eq!(code, 0, "{shown}");
    assert_is_the_desktop_s(&shown);
}

/// Windows lets an interactive logon list the services. The token cut from the batch logon is the control: it is
/// refused the list itself.
fn services(agent: &Agent) {
    let list = |on| agent.run(on, "sc.exe query state= all", b"");
    let interactive = list(agent.on());
    assert_eq!(interactive.code, 0, "the interactive logon: {interactive:?}");
    assert!(interactive.out.contains("SERVICE_NAME:"), "{interactive:?}");
    let cut = UnelevatedToken::of_this_process().expect("cut this process's token");
    let batch = list(SessionToken::Cut(&cut));
    assert_eq!(batch.code, 5, "the token cut from the batch logon: {batch:?}"); // ERROR_ACCESS_DENIED
}

fn command_streams(agent: &Agent) {
    let line = "cmd.exe /c (for /l %i in (1,1,3000) do @echo line-%i.)& echo to-stderr 1>&2& exit 7";
    let many = agent.run(agent.on(), line, b"");
    let expected: String = (1..=3000).map(|i| format!("line-{i}.\r\n")).collect();
    assert_eq!(many.code, 7);
    assert!(
        many.out == expected,
        "the output is not whole: {} bytes",
        many.out.len()
    );
    assert_eq!(many.err.trim_end(), "to-stderr");

    let sorted = agent.run(agent.on(), "sort.exe", b"b\r\na\r\n");
    assert_eq!((sorted.code, sorted.out.as_str()), (0, "a\r\nb\r\n"), "{sorted:?}");
}

/// `CreateProcessWithTokenW` takes 1024 characters; the program's line does not go through it.
fn command_surroundings(agent: &Agent) {
    let long = "x".repeat(5000);
    let line = format!("cmd.exe /c cd& echo %SB_SESSION_TEST%& echo {long}");
    let env = [("SB_SESSION_TEST", "from the agent")];
    let shown = agent.run_in(agent.on(), &line, b"", Some(&agent.dir), &env);
    let lines: Vec<&str> = shown.out.lines().collect();
    assert_eq!(lines, [&*agent.dir.to_string_lossy(), "from the agent", &long]);
}

fn terminal_output(agent: &Agent) {
    let line = "cmd.exe /c (for /l %i in (1,1,3000) do @echo line-%i.)& exit 7";
    let session = agent.terminal(Program::Line(line), (80, 24));
    let output = drain::drain(session.out_read_raw());
    let (code, shown) = finish(session, output);
    assert_eq!(code, 7);
    assert!(shown.contains("line-3000."), "the last line is missing:\n{shown}");
}

fn terminal_resize(agent: &Agent) {
    let line = join_args(&[&agent.probe("size_probe")]);
    let mut session = agent.terminal(Program::Line(&line), (80, 24));
    let mut seen = String::new();
    read_until(&session, &mut seen, "size 80x24.");
    let beside = agent.run(agent.on(), "cmd.exe /c echo beside", b"");
    assert_eq!(beside.out.trim_end(), "beside", "{beside:?}");
    session
        .resize(40000, 41)
        .expect("ask for a resize that the host cannot make");
    session.resize(101, 41).expect("ask for a resize");
    read_until(&session, &mut seen, "size 101x41.");
    // The probe runs until its console closes, which is what closing the terminal does.
    let output = drain::drain(session.out_read_raw());
    session.close_pty();
    drain::text_of(output);
    session.wait().expect("the probe ends with its console");
    // The host's own log, in the folder of its level.
    let profile = ssh_broker::userdir::current_profile_dir().expect("the account's profile");
    let logs = ssh_broker::socket_loc::for_profile(&profile, Integrity::Medium)
        .expect("the profile path is short enough")
        .logs_dir();
    let mut logged = String::new();
    for file in std::fs::read_dir(&logs).unwrap_or_else(|e| panic!("{logs:?}: {e}")) {
        let path = file.unwrap().path();
        logged.push_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}")));
    }
    assert!(
        logged.contains("could not resize the terminal to 40000x41"),
        "the host did not say what failed: {logged}"
    );
}

/// The host is ended from outside while its terminal's program runs: the program goes with its console, the output
/// ends, and the wait returns.
fn host_ended(agent: &Agent) {
    wait_for_exit_of(hosts()); // of the scenarios before this one
    let line = join_args(&[&agent.probe("size_probe")]);
    let session = agent.terminal(Program::Line(&line), (80, 24));
    let mut seen = String::new();
    read_until(&session, &mut seen, "size 80x24.");
    let running = hosts();
    assert_eq!(running.len(), 1, "the hosts of one running terminal");
    // SAFETY: the host this process started, held open with the right to end it.
    unsafe { TerminateProcess(running[0].handle(), 77) }.expect("end the host");
    // `wait` returns once the program is gone, and the drain once nobody holds the output open.
    let output = drain::drain(session.out_read_raw());
    let (_, shown, host) = finish_with_host(session, output);
    assert_eq!(host, 77, "the session does not know how its host ended:\n{shown}");
}

/// A program started by the secondary logon service ignores Ctrl+C and hands that on; the host clears it. Were it not
/// cleared, the probe would wait for its event for ever, and the parent would report this scenario at its bound.
fn ctrl_c(agent: &Agent) {
    let line = join_args(&[&agent.probe("ctrl_probe"), "no-stdin", "raise-ctrl-c"]);
    let probe = agent.run(agent.on(), &line, b"");
    assert!(probe.out.contains("event 0"), "{probe:?}");
}

fn failures(agent: &Agent) {
    let stub = agent.dir.join("stub.exe");
    std::fs::write(&stub, b"MZ").unwrap();
    let line = join_args(&[&stub.to_string_lossy()]);
    let gone = agent.dir.join("gone");
    let too_long = format!("cmd.exe /c rem {}", "x".repeat(40_000));
    let on_pipes = |line: &str, cwd| ExecChild::spawn(line, cwd, agent.on(), &[]).err();
    let in_a_terminal = |line: &str, cwd| PtySession::spawn(Program::Line(line), 80, 24, cwd, agent.on(), &[]).err();
    for error in [
        on_pipes(&line, None),
        in_a_terminal(&line, None),
        on_pipes(&too_long, None),
    ] {
        assert!(matches!(error, Some(StartError::Program(_))), "{error:?}");
    }
    for error in [
        on_pipes("cmd.exe /c exit", Some(&gone)),
        in_a_terminal("cmd.exe /c exit", Some(&gone)),
    ] {
        assert!(matches!(error, Some(StartError::Other(_))), "{error:?}");
    }

    for (what, logon) in [("no host", &agent.no_broker), ("a mute host", &agent.mute_broker)] {
        let (line, on) = ("cmd.exe /c exit", SessionToken::Interactive(logon));
        for error in [
            ExecChild::spawn(line, None, on, &[]).err(),
            PtySession::spawn(Program::Line(line), 80, 24, None, on, &[]).err(),
        ] {
            assert!(matches!(error, Some(StartError::Host(_))), "{what}: {error:?}");
        }
    }
}

fn hand_off(agent: &Agent) {
    let request = SessionRequest {
        notices: vec!["the notice".to_owned()],
        command: Some("echo from-the-shell& exit 9".to_owned()),
    };
    let message = request.encode().unwrap();
    let xdg = agent.dir.join("xdg");
    std::fs::create_dir_all(xdg.join("ssh-broker")).unwrap();
    std::fs::write(xdg.join("ssh-broker").join("config.yaml"), "shell: cmd.exe\n").unwrap();
    let pipe = Handoff::new(message.len() as u32).unwrap();
    let broker = agent.dir.join(BROKER);
    let line = |handle: HandleValue| join_args(&[&broker.to_string_lossy(), "session-shell", &handle.to_string()]);
    let verb = Program::WithHandle {
        handle: pipe.read(),
        line: &line,
    };
    let env = [("XDG_CONFIG_HOME", &*xdg.to_string_lossy())];
    let session = PtySession::spawn(verb, 80, 24, None, agent.on(), &env).expect("start the verb");
    let output = drain::drain(session.out_read_raw());
    let sent = pipe.send(&message);
    let (code, shown) = finish(session, output);
    sent.expect("hand over the session");
    assert_eq!(code, 9, "{shown}");
    assert!(
        shown.contains("the notice") && shown.contains("from-the-shell"),
        "{shown}"
    );
}

/// A terminal's host lives as long as its session. The hosts of the scenarios before this one have ended.
fn no_host_left(agent: &Agent) {
    wait_for_exit_of(hosts());
    let line = join_args(&[&agent.probe("size_probe")]);
    let session = agent.terminal(Program::Line(&line), (80, 24));
    let while_it_runs = hosts();
    assert_eq!(while_it_runs.len(), 1, "the hosts of one running terminal");
    drop(session);
    wait_for_exit_of(while_it_runs);
    wait_for_exit_of(hosts());
}
