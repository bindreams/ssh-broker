//! End-to-end test of the shim's fail-open path, through the REAL binary.
//!
//! Windows-only: the shim is `#[cfg(windows)]`. This runs in CI's `Test (windows/amd64)` job.
//!
//! Why an integration test rather than a unit test: the property being gated is a wiring fact
//! about `shim_pty::run_on` — that the session fails open through the configured shell, with the
//! command packed the way the agent would have packed it — and `run_on` ends in `process::exit`,
//! so nothing in-process can observe it. Only running the actual binary traverses the real path.
//!
//! The shell is a copy of the `command_line_probe` example, named by a user config under
//! `XDG_CONFIG_HOME` (set on the child only), so each test reads back the exact line the shell was
//! started with. The shim tells a PTY session from a non-PTY one by its console and reads no registry
//! value, so these tests do not depend on the machine's OpenSSH settings. `shim_child` runs the same
//! entry point as the binary (`route`, then `shim_pty::run_on`) on a line the test built.
#![cfg(windows)]

use std::path::PathBuf;

use ssh_broker::cmdline::{join_args, split_args};
use ssh_broker::handoff::SessionRequest;
use ssh_broker::route::{Route, route};

#[path = "common/command_line_probe.rs"]
mod command_line_probe;
#[path = "common/pty.rs"]
mod pty;
#[path = "common/sshd_encoder.rs"]
mod sshd_encoder;
#[path = "common/whoami_groups.rs"]
mod whoami_groups;

use whoami_groups::{TokenShown, token_shown};

/// A directory holding a shell for the shim to find through `XDG_CONFIG_HOME`.
struct Home {
    root: PathBuf,
}

impl Home {
    /// A home whose `ssh-broker/config.yaml` holds `config`, with `{PROBE}` replaced by the path of
    /// a copy of the probe that is in the home too.
    fn with_config(tag: &str, config: &str) -> Home {
        let root = std::env::temp_dir().join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("xdg").join("ssh-broker")).unwrap();
        let home = Home { root };
        std::fs::copy(command_line_probe::path(), home.probe()).unwrap();
        let config = config.replace("{PROBE}", &home.probe().display().to_string());
        std::fs::write(home.xdg().join("ssh-broker").join("config.yaml"), config).unwrap();
        home
    }

    /// A home whose shell is the probe.
    fn probe_shell(tag: &str) -> Home {
        Home::with_config(tag, "shell: '{PROBE}'\n")
    }

    fn xdg(&self) -> PathBuf {
        self.root.join("xdg")
    }

    fn probe(&self) -> PathBuf {
        self.root.join("probe.exe")
    }

    /// Where the probe records the line it was started with.
    fn line_file(&self) -> PathBuf {
        let mut file = self.probe().into_os_string();
        file.push(".line");
        PathBuf::from(file)
    }

    /// The line the probe was started with.
    fn recorded_line(&self) -> String {
        let file = self.line_file();
        std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("the probe recorded nothing at {file:?}: {e}"))
    }

    /// Whether the probe was started.
    fn ran(&self) -> bool {
        self.line_file().exists()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Assert that the shim took the fail-open path rather than the relay: only fail-open says so.
fn assert_failed_open(stderr: &str) {
    assert!(
        stderr.contains("agent unavailable"),
        "precondition: the fail-open path must be the one that ran, not the relay.\nstderr: {stderr}"
    );
}

// A session without a PTY =====

/// The child of the tests below. It does what `main` does with the command line it is given —
/// `route`, then `shim_pty::run_on` — and exits as the shim does.
#[test]
#[ignore = "run as a child of the tests below"]
fn shim_child() {
    let line = std::env::var("SB_TEST_LINE").expect("SB_TEST_LINE: the command line");
    let args = split_args(&line);
    let Route::Shim { exec } = route(&args[1..], &line) else {
        panic!("{line:?} must select the shim");
    };
    ssh_broker::shim_pty::run_on(exec, ssh_broker::cmdline::detect).expect("run the shim");
}

/// Run the shim on `line` (a whole command line) with stdin on a pipe, as sshd gives it without a
/// PTY, and `XDG_CONFIG_HOME` at `home`.
fn run_shim_child(line: &str, home: &Home) -> std::process::Output {
    run_shim_child_with_env(line, home, &[])
}

/// [`run_shim_child`] with more environment: what sshd sets for a session, `SSH_ORIGINAL_COMMAND` for one and
/// `SSH_BROKER_ELEVATION` for a login that asks for a level.
fn run_shim_child_with_env(line: &str, home: &Home, env: &[(&str, &str)]) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "shim_child", "--ignored", "--nocapture"])
        .env_remove("SSH_ORIGINAL_COMMAND")
        .env_remove(ssh_broker::protocol::ElevationPolicy::VARIABLE)
        .envs(env.iter().copied())
        .env("SB_TEST_LINE", line)
        .env("XDG_CONFIG_HOME", home.xdg())
        .stdin(std::process::Stdio::piped())
        .output()
        .expect("run the shim child")
}

/// A session without a PTY that fails open hands the shell the command as one argument, exactly
/// as the client sent it: the same line the agent would have started, which `shell::plan` makes.
///
/// sshd turns the command into one escaped argument of the shim's line (`install` sets
/// `DefaultShellEscapeArguments`) and the shim undoes that; the encoder is the port of sshd's in
/// `tests/common/sshd_encoder.rs`. Each command is run in a home of its own, because the probe
/// records one line.
#[test]
fn exec_fail_open_hands_the_shell_the_command_as_one_argument() {
    for command in [
        "echo  two  spaces",
        r#"echo "a b" x"#,
        r#"git commit -m "a b""#,
        r"echo C:\a b\",
        r#"echo \"quoted\""#,
        "echo héllo wörld ✓",
        "echo %PATH% & echo b",
        "cmd /c echo a   b", // spaces-ok: the run of spaces is the input under test
    ] {
        let home = Home::probe_shell("sb-failopen-argument");
        let line = sshd_encoder::escaped_line(env!("CARGO_BIN_EXE_ssh-broker"), command);
        let out = run_shim_child(&line, &home);
        assert_failed_open(&String::from_utf8_lossy(&out.stderr));
        assert_eq!(
            home.recorded_line(),
            join_args(&[home.probe().to_str().unwrap(), "-c", command]),
            "{command:?}"
        );
        assert_eq!(out.status.code(), Some(0), "{command:?}");
    }
}

/// With the system `cmd.exe` as the shell, the command is wrapped in quotes and otherwise left as
/// the client wrote it, as sshd does: a quoted spaced program path and its quoted argument arrive
/// whole.
#[test]
fn exec_fail_open_through_cmd_exe_wraps_the_command_in_quotes() {
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot is set on Windows");
    let cmd = PathBuf::from(system_root).join(r"System32\cmd.exe");
    let home = Home::with_config("sb-failopen-cmd", &format!("shell: '{}'\n", cmd.display()));
    let copy = home.root.join("Spaced Dir").join("sftp-server.exe");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::copy(&cmd, &copy).unwrap();
    let command = format!(r#""{}" /c echo "quoted  ok""#, copy.display());
    let line = sshd_encoder::escaped_line(env!("CARGO_BIN_EXE_ssh-broker"), &command);

    let out = run_shim_child(&line, &home);

    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_failed_open(&stderr);
    assert!(
        stdout.contains(r#""quoted  ok""#),
        "the quoted argument lost its quotes or its double space.\nstdout: {stdout}\nstderr: {stderr}"
    );
}

/// A shell that cannot be used is one warning, naming the file and the value, and the built-in
/// `cmd.exe` runs the command.
#[test]
fn exec_fail_open_with_a_missing_shell_warns_once_and_runs_cmd_exe() {
    let home = Home::with_config("sb-failopen-missing", "shell: no-such-shell-for-ssh-broker.exe\n");
    let line = sshd_encoder::escaped_line(env!("CARGO_BIN_EXE_ssh-broker"), "echo built-in-ok");

    let out = run_shim_child(&line, &home);

    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_failed_open(&stderr);
    assert!(stdout.contains("built-in-ok"), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(stderr.matches("cannot use the shell").count(), 1, "stderr: {stderr}");
    assert!(
        stderr.contains("config.yaml") && stderr.contains("no-such-shell-for-ssh-broker.exe"),
        "the warning names the file and the value.\nstderr: {stderr}"
    );
    assert_eq!(out.status.code(), Some(0));
}

/// An exec whose command is empty or whitespace-only runs nothing and exits 0 with no output, as
/// the shell does for `-c ""`, rather than failing at `CreateProcessW("")` with 255. The check
/// comes before the agent is consulted, so this holds with or without one, and the shim stays
/// silent: no command needed the agent, so there is nothing to warn about.
#[test]
fn exec_of_a_blank_command_runs_nothing_and_exits_zero() {
    for blank in ["", " ", "   ", "\t "] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_ssh-broker"))
            .args(["-c", blank])
            .output()
            .expect("run the shim binary");
        assert_eq!(out.status.code(), Some(0), "{blank:?}");
        assert!(
            out.stdout.is_empty() && out.stderr.is_empty(),
            "{blank:?} produced output.\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// The level a login asks for (`SSH_BROKER_ELEVATION`) =====

/// The line the shim of `command` is started with, as sshd builds it for a session without a terminal.
fn shim_line(command: &str) -> String {
    sshd_encoder::escaped_line(env!("CARGO_BIN_EXE_ssh-broker"), command)
}

/// What `SSH_BROKER_ELEVATION` is in the shim's environment for a login that asks for `value`.
fn asking(value: &str) -> [(&str, &str); 1] {
    [(ssh_broker::protocol::ElevationPolicy::VARIABLE, value)]
}

/// The word `internal-unelevated` is a command like any other: the shell gets it whole, whatever sshd kept in
/// `SSH_ORIGINAL_COMMAND`.
#[test]
fn the_old_word_is_an_ordinary_command() {
    for (sent, original) in [
        ("internal-unelevated echo hi", None),
        ("internal-unelevated whoami /groups", None),
        ("internal-unelevated", Some("echo from the client")),
    ] {
        let home = Home::probe_shell("sb-failopen-word");
        let env: Vec<(&str, &str)> = original
            .map(|original| ("SSH_ORIGINAL_COMMAND", original))
            .into_iter()
            .collect();
        let out = run_shim_child_with_env(&shim_line(sent), &home, &env);
        assert_failed_open(&String::from_utf8_lossy(&out.stderr));
        assert_eq!(
            home.recorded_line(),
            join_args(&[home.probe().to_str().unwrap(), "-c", sent]),
            "{sent:?}"
        );
    }
}

/// A value that is not one of the four words fails the login with the sentence that names it, exit 255, before
/// anything runs: not the shell, and not a blank command's silent exit 0.
#[test]
fn an_unknown_value_fails_the_login_and_runs_nothing() {
    for value in ["Always", " always", "always ", "", "sometimes"] {
        for command in ["echo hi", " "] {
            let home = Home::probe_shell("sb-failopen-unknown");
            let out = run_shim_child_with_env(&shim_line(command), &home, &asking(value));
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(255), "{value:?}, {command:?}: {stderr}");
            assert!(
                stderr.contains(&ssh_broker::offer::text::unknown_elevation(value)),
                "{value:?}, {command:?}: the sentence is missing from:\n{stderr}"
            );
            assert!(!home.ran(), "{value:?}, {command:?}: the shell ran");
        }
    }
}

/// Elevated (CI only). The process here is at High, as sshd's token for an administrator is. The fail-open shell of
/// a login that sets no variable, or `never`, `prompt` or `auto-approve`, is unelevated (Medium, Administrators
/// deny-only); one that asks for `always` has this process's own token.
#[test]
fn the_failopen_shell_follows_the_same_rule() {
    assert_eq!(
        ssh_broker::account::integrity().expect("read this process's integrity level"),
        ssh_broker::socket_loc::Integrity::High,
        "this test needs the elevated process CI runs it in"
    );
    let system_root = std::env::var_os("SystemRoot").expect("SystemRoot is set on Windows");
    let cmd = PathBuf::from(system_root).join(r"System32\cmd.exe");
    let home = Home::with_config("sb-failopen-token", &format!("shell: '{}'\n", cmd.display()));
    let shown = |out: &std::process::Output| token_shown(&String::from_utf8_lossy(&out.stdout));

    let out = run_shim_child(&shim_line("whoami /groups"), &home);
    assert_failed_open(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(shown(&out), TokenShown::new("Medium", "deny-only"), "no variable");

    for value in ["never", "prompt", "auto-approve"] {
        let out = run_shim_child_with_env(&shim_line("whoami /groups"), &home, &asking(value));
        assert_failed_open(&String::from_utf8_lossy(&out.stderr));
        assert_eq!(shown(&out), TokenShown::new("Medium", "deny-only"), "{value}");
    }

    let out = run_shim_child_with_env(&shim_line("whoami /groups"), &home, &asking("always"));
    assert_failed_open(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(shown(&out), TokenShown::new("High", "enabled"), "always");
}

// A session with a PTY =====

/// What a PTY session of the shim produced.
struct PtyRun {
    console: String,
}

/// Run `command` as a PTY session of the shim does: `ssh -t host <command>` makes sshd start
/// `conhost.exe --headless ... -- "shim" -c <command>`, and the shim runs on its console.
fn run_pty_session(command: &str, home: &Home) -> PtyRun {
    let shim = env!("CARGO_BIN_EXE_ssh-broker");
    let xdg = home.xdg().into_os_string();
    let run = pty::run_under_conhost(
        &sshd_encoder::pty_line(shim, command),
        &[("XDG_CONFIG_HOME", xdg.as_os_str())],
    );
    PtyRun { console: run.console }
}

/// A PTY session's command is appended to the shell's arguments as it arrived, which is conhost's
/// rebuild of what the client wrote (see `tests/conhost_windows.rs`): runs of spaces become one and
/// quotes around an argument with no space go. An unquoted spaced program path arrives whole,
/// because conhost splits it at the space and joins the pieces again.
#[test]
fn exec_fail_open_appends_a_pty_command_as_conhost_rebuilt_it() {
    let spaced = r"C:\Spaced Dir\sftp-server.exe /c echo unquoted-ok";
    for (command, rebuilt) in [
        (spaced, spaced),
        (r#"echo   spread    out "tight""#, "echo spread out tight"), // spaces-ok: the run of spaces is the input under test
        ("echo hi", "echo hi"),
    ] {
        let home = Home::probe_shell("sb-failopen-pty");
        let run = run_pty_session(command, &home);
        assert_failed_open(&run.console);
        assert_eq!(
            home.recorded_line(),
            format!("{} -c {rebuilt}", join_args(&[home.probe().to_str().unwrap()])),
            "{command:?}\nconsole: {}",
            run.console
        );
    }
}

/// A login (no command) that fails open starts the shell with its `without-command` arguments and
/// nothing else.
#[test]
fn interactive_fail_open_starts_the_shell_with_its_login_arguments() {
    let home = Home::with_config(
        "sb-failopen-login",
        "shell: {start: ['{PROBE}', -NoLogo], append: {without-command: [-NoExit]}}\n",
    );
    // An interactive fail-open says nothing on the console, so the probe's record is the proof that it
    // ran: only the shim's own fail-open reads this home (an agent has its own environment).
    run_session_without_command(&home);
    assert_eq!(
        home.recorded_line(),
        join_args(&[home.probe().to_str().unwrap(), "-NoLogo", "-NoExit"])
    );
}

/// `ssh host` with no command, run on pipes: on a console the shim would offer to start a session and wait
/// for a password (`Prompting`), which is not the fail-open under test. What the shell is started with does
/// not depend on the console.
fn run_session_without_command(home: &Home) {
    std::process::Command::new(env!("CARGO_BIN_EXE_ssh-broker"))
        .env("XDG_CONFIG_HOME", home.xdg())
        .output()
        .expect("run the shim");
}

// The verb that runs a terminal session through the agent =====

/// What a run of `console-fallback` left: its exit code, and its stdout and stderr in the order they were written.
struct VerbRun {
    code: Option<i32>,
    shown: String,
}

/// Run `console-fallback` the way the agent does: with the read end of a pipe inherited and its value as
/// the argument, then `send` the hand-off. The verb's stdin is empty, and `home` configures the shell.
fn run_verb(home: &Home, login: bool, send: impl FnOnce(ssh_broker::winutil::Handoff)) -> VerbRun {
    use std::io::Read as _;
    let pipe = ssh_broker::winutil::Handoff::new(0).expect("make the hand-off pipe");
    let (mut output, both) = std::io::pipe().expect("make the output pipe");
    let mut verb = std::process::Command::new(env!("CARGO_BIN_EXE_ssh-broker"));
    verb.arg("console-fallback");
    if login {
        verb.arg("--login");
    }
    verb.arg((pipe.read().0.0 as usize).to_string())
        .env("XDG_CONFIG_HOME", home.xdg())
        .stdin(std::process::Stdio::null())
        .stdout(both.try_clone().expect("copy the output pipe"))
        .stderr(both);
    let mut child = verb.spawn().expect("start console-fallback");
    drop(verb); // its ends of the output pipe
    send(pipe);
    let mut shown = Vec::new();
    output.read_to_end(&mut shown).expect("read the verb's output");
    VerbRun {
        code: child.wait().expect("wait for console-fallback").code(),
        shown: String::from_utf8_lossy(&shown).into_owned(),
    }
}

/// The hand-off of a session that runs `command` (`None`: a login) and is told `notices` first.
fn hand_off(notices: &[&str], command: Option<&str>) -> Vec<u8> {
    let request = SessionRequest {
        notices: notices.iter().map(|notice| (*notice).to_owned()).collect(),
        command: command.map(str::to_owned),
    };
    request.encode().expect("encode the hand-off")
}

fn handed(notices: &[&str], command: Option<&str>) -> impl FnOnce(ssh_broker::winutil::Handoff) {
    let bytes = hand_off(notices, command);
    move |pipe| pipe.send(&bytes).expect("send the hand-off")
}

/// Fail unless `shown` holds each of `texts` once, in this order.
fn assert_in_order(shown: &str, texts: &[&str]) {
    let mut from = 0;
    for text in texts {
        assert_eq!(shown.matches(text).count(), 1, "{text:?}:\n{shown}");
        let at = shown.find(text).unwrap();
        assert!(at >= from, "{text:?} is out of order:\n{shown}");
        from = at;
    }
}

/// The verb finds the shell itself, by the configuration in its own environment, and packs the command as the client
/// sent it.
#[test]
fn console_fallback_runs_the_session_through_the_configured_shell() {
    for (command, arguments) in [(Some("echo \"a  b\" c"), " -c echo \"a  b\" c"), (None, "")] {
        let home = Home::probe_shell("sb-verb-probe");
        let run = run_verb(&home, command.is_none(), handed(&["the notice"], command));
        assert_eq!((run.code, run.shown.trim_end()), (Some(0), "the notice"));
        assert_eq!(
            home.recorded_line(),
            format!("{}{arguments}", join_args(&[home.probe().to_str().unwrap()]))
        );
    }
}

#[test]
fn console_fallback_says_the_notices_a_line_each_then_runs_the_command_and_exits_with_its_code() {
    let home = Home::with_config("sb-verb-code", "shell: cmd.exe\n");
    let run = run_verb(
        &home,
        false,
        handed(&["first notice", "second notice"], Some("echo from-shell& exit /b 7")),
    );
    assert_in_order(&run.shown, &["first notice", "second notice", "from-shell"]);
    assert_eq!(
        run.shown.lines().map(str::trim_end).collect::<Vec<_>>(),
        ["first notice", "second notice", "from-shell"]
    );
    assert_eq!(run.code, Some(7), "{}", run.shown);
}

/// A configured shell that is there and cannot start is no lockout: the warning follows the notice, and the built-in
/// `cmd.exe` runs the session.
#[test]
fn console_fallback_replaces_a_configured_shell_that_cannot_start_after_the_notice_and_a_warning() {
    let home = Home::probe_shell("sb-verb-stub");
    std::fs::write(home.probe(), b"MZ").unwrap(); // no program any more
    let run = run_verb(
        &home,
        false,
        handed(&["the notice"], Some("echo from-shell& exit /b 7")),
    );
    assert_in_order(&run.shown, &["the notice", "cannot use the shell from", "from-shell"]);
    assert_eq!(run.code, Some(7), "{}", run.shown);

    let run = run_verb(&home, true, handed(&["the notice"], None));
    assert_in_order(
        &run.shown,
        &["the notice", "cannot use the shell from", "Microsoft Windows"],
    );
}

/// A shell whose DLL is missing starts, says nothing and ends with the loader's status. The verb says so, once.
#[test]
fn console_fallback_reports_a_shell_that_ends_with_dll_not_found_once() {
    use windows::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SetErrorMode};
    // SAFETY: no pointers. This process's own mode, which the children inherit, so that the loader ends the program
    // instead of raising a box.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS) };
    let shell = command_line_probe::example("missing_dll");
    let home = Home::with_config("sb-verb-dll", &format!("shell: '{}'\n", shell.display()));
    for command in [Some("echo hi"), None] {
        let run = run_verb(&home, command.is_none(), handed(&["the notice"], command));
        assert_in_order(&run.shown, &["the notice", "STATUS_DLL_NOT_FOUND"]);
        assert_eq!(run.code, Some(0xC000_0135_u32 as i32), "{}", run.shown);
    }
}

/// A session that cannot be run is the broker's failure (255), and says why.
#[test]
fn console_fallback_with_a_command_too_long_for_a_line_exits_255() {
    let home = Home::probe_shell("sb-verb-long");
    let run = run_verb(&home, false, handed(&[], Some(&"x".repeat(40_000))));
    assert_eq!(run.code, Some(255), "{}", run.shown);
    assert_in_order(&run.shown, &["could not start the shell", "32,767"]);
    assert!(!home.ran());
}

/// A hand-off that is cut short is never read as a shorter command. A command runs nothing and exits 255.
#[test]
fn console_fallback_with_a_hand_off_cut_short_runs_nothing_for_a_command() {
    let home = Home::probe_shell("sb-verb-cut");
    let bytes = hand_off(&["the notice"], Some("echo must-not-run"));
    let run = run_verb(&home, false, |pipe| pipe.send(&bytes[..bytes.len() / 2]).unwrap());
    assert_eq!(run.code, Some(255), "{}", run.shown);
    assert_in_order(&run.shown, &["could not read the session"]);
    assert!(!home.ran(), "{}", run.shown);
}

/// ...and a login still gets its shell, so a broken hand-off is no lockout.
#[test]
fn console_fallback_with_an_unreadable_hand_off_starts_the_configured_shell_for_a_login() {
    let home = Home::probe_shell("sb-verb-unread");
    let run = run_verb(&home, true, |pipe| pipe.send(b"").unwrap());
    assert_eq!(run.code, Some(0), "{}", run.shown);
    assert_in_order(&run.shown, &["could not read the session"]);
    assert_eq!(home.recorded_line(), join_args(&[home.probe().to_str().unwrap()]));
}

/// Read the pseudoconsole's output into `seen` until it holds `needle`. A session that ends first is a failure.
fn read_console_until(output: isize, seen: &mut String, needle: &str) {
    let mut buf = [0u8; 4096];
    while !seen.contains(needle) {
        let n = ssh_broker::conpty::read_handle(output, &mut buf);
        assert!(
            n > 0,
            "the console ended before it showed {needle:?}; it showed:\n{seen}"
        );
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
}

/// The shell of a terminal session with something to say runs under the verb, which is the console's root process, so a
/// Ctrl+C raised on the console reaches the verb as well as the shell. The shell answers it (here a probe that
/// reports the event it gets), and the verb must stay: with the default handler it would end on the Ctrl+C, and
/// take the shell and the session with it.
///
/// The test clears the "ignore Ctrl+C" setting it may have inherited from whatever ran it, so the verb and
/// probe start as from a clean process.
#[test]
fn console_fallback_stays_through_a_ctrl_c_that_the_shell_answers() {
    use ssh_broker::conpty::{Program, PtySession, write_all_handle};
    use ssh_broker::vtinput::{KeyEvent, encode_key_event};
    use ssh_broker::winutil::SessionToken;
    use windows::Win32::System::Console::SetConsoleCtrlHandler;

    // SAFETY: no pointers. This process's own setting, which nextest gives to this test alone.
    unsafe { SetConsoleCtrlHandler(None, false) }.expect("clear the inherited ignore of Ctrl+C");
    let probe = command_line_probe::example("ctrl_probe");
    let home = Home::with_config("sb-verb-ctrl", &format!("shell: '{}'\n", probe.display()));
    let xdg = home.xdg().to_string_lossy().into_owned();
    let env = [("XDG_CONFIG_HOME", xdg.as_str())];
    let pipe = ssh_broker::winutil::Handoff::new(0).expect("make the hand-off pipe");
    let verb_line = |handle: usize| {
        join_args(&[
            env!("CARGO_BIN_EXE_ssh-broker"),
            "console-fallback",
            "--login",
            &handle.to_string(),
        ])
    };
    let verb = Program::WithHandle {
        handle: pipe.read(),
        line: &verb_line,
    };
    let mut console = PtySession::spawn(verb, 120, 30, None, SessionToken::Own, &env).expect("start the verb");
    pipe.send(&hand_off(&["the notice"], None))
        .expect("hand the verb its session");
    let output = console.out_read_raw();
    let mut seen = String::new();
    read_console_until(output, &mut seen, "ready");

    // Ctrl+C as the shim sends a keystroke: the Ctrl key, C with its character, and both released.
    const LEFT_CTRL: u32 = 0x0008;
    let key = |virtual_key_code, virtual_scan_code, unicode_char, key_down, control_key_state| {
        encode_key_event(&KeyEvent {
            virtual_key_code,
            virtual_scan_code,
            unicode_char,
            key_down,
            control_key_state,
            repeat_count: 1,
        })
    };
    let keys = [
        key(0x11, 0x1D, 0, true, LEFT_CTRL),
        key(0x43, 0x2E, 3, true, LEFT_CTRL),
        key(0x43, 0x2E, 3, false, LEFT_CTRL),
        key(0x11, 0x1D, 0, false, 0),
    ]
    .concat();
    assert!(write_all_handle(console.in_write_raw(), &keys), "write the keys");

    // The probe says it got the event and ends; the verb passes its exit code on.
    read_console_until(output, &mut seen, "finished.");
    assert!(seen.contains("event "), "the probe got no Ctrl+C:\n{seen}");
    let code = console.wait().unwrap();
    assert_eq!(code, 0, "the verb ended with {code:#x}:\n{seen}");
    console.close_pty();
}
