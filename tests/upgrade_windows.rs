//! `install` over a machine with background sessions: it ends them, restarts the auto-login ones, and
//! leaves SSH sessions alone. And `auto-login on` of the installed exe, typed at a console. Windows only;
//! **Elevated (CI only)**.
//!
//! This installs into the machine's real install directory, registers the real tasks and writes
//! sshd's DefaultShell and configuration files, so it takes the machine alone (`machine::exclusive()`) and
//! puts everything back (`install::Install`). It refuses to start where an install exists.
#![cfg(windows)]

use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use ssh_broker::autologin::{self, PasswordSource, WindowsEnv};
use ssh_broker::cmdline::split_args;
use ssh_broker::provision::procwait::{self, Process};
use ssh_broker::provision::session_task::{task_name, task_problem};
use ssh_broker::provision::{self, taskscheduler};
use ssh_broker::route::SESSION_HOST_VERB;
use windows::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{
    CREATE_PROCESS_LOGON_FLAGS, GetExitCodeProcess, GetProcessId, LOGON_WITH_PROFILE, TerminateProcess,
    WaitForSingleObject,
};

#[path = "common/account.rs"]
mod account_fixture;
#[path = "common/agent_conn.rs"]
mod agent_conn;
#[path = "common/bounded_wait.rs"]
mod bounded_wait;
#[path = "common/desktop.rs"]
mod desktop;
#[path = "common/hard_errors.rs"]
mod hard_errors;
#[path = "common/install.rs"]
mod install;
#[path = "common/logon_session.rs"]
mod logon_session;
#[path = "common/machine.rs"]
mod machine;
#[path = "common/password.rs"]
mod password;
#[path = "common/process_list.rs"]
mod process_list;
#[path = "common/psreadline.rs"]
mod psreadline;
#[path = "common/pty_client.rs"]
mod pty_client;
#[path = "common/session_end.rs"]
mod session_end;
#[path = "common/sshd_rig.rs"]
mod sshd_rig;
#[path = "common/stand_in.rs"]
mod stand_in;

use account_fixture::{Account, ServiceLogon};
use agent_conn::{BackgroundAgent, local_account};
use install::{Install, OPENSSH_KEY, reg};
use pty_client::PtyRun;
use sshd_rig::{ConsoleClient, assert_stars, password_line};
use stand_in::Kit;

/// How long a scheduled start may take before the test calls it failed; the start is an external event.
const TASK_START_BOUND: Duration = Duration::from_secs(180);

/// The process ids of the `agent --background --expect-user <sid>` processes of one account.
fn agent_pids(sid: &str) -> Vec<u32> {
    let out = desktop::output(Command::new("powershell").args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'ssh-broker.exe' } | \
         ForEach-Object { \"$($_.ProcessId) $($_.CommandLine)\" }",
    ]))
    .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| line.contains("agent --background") && line.contains(sid))
        .filter_map(|line| line.split_whitespace().next()?.parse().ok())
        .collect()
}

/// Run `exe install` and return its output.
fn run_install(exe: &Path) -> std::process::Output {
    desktop::output(Command::new(exe).arg("install")).expect("run install")
}

/// Removes an account's auto-login task when it goes, whether the test passed or not: a task left behind
/// starts the agent again as the account, and its session holds the profile. Declared before the account
/// and its session guards, so that it is the first to go.
struct AutoLoginOff(ssh_broker::account::LocalAccount);

impl Drop for AutoLoginOff {
    fn drop(&mut self) {
        let _ = autologin::off(&mut WindowsEnv::new(PasswordSource::Given(None)), &self.0);
    }
}

/// What the upgrade tests start from: the old build installed, an auto-login session running it from a
/// task, and a session the prompt started (no task behind it).
struct Scene {
    _auto_login_off: AutoLoginOff,
    broker: &'static Path,
    /// The build that is installed, as a file outside the install directory: `install` of it is an
    /// `install` of the installed build.
    old: PathBuf,
    installed: PathBuf,
    kit: Kit,
    /// The processes of the auto-login agent before the upgrade.
    before: Vec<u32>,
    session: BackgroundAgent,
    // Fields drop in order, and an account's profile stays in use while this test holds a handle on a process
    // of the account: `session` is the prompt-path agent of `prompted`, so `prompted` comes after it.
    _prompted: Account,
    // Ends the auto-login session with the product's `logout` before `auto` goes (see `session_end`).
    _end_auto: session_end::LogOutOnDrop,
    auto: Account,
    _install: Install,
}

fn scene() -> Scene {
    let install = Install::capture();
    let broker = Path::new(env!("CARGO_BIN_EXE_ssh-broker"));

    // The installed build: this exe with a few bytes appended, so the next build differs from it.
    let kit = Kit::copy_of_broker("up");
    let old = kit.dir().join("old").join("ssh-broker.exe");
    std::fs::create_dir_all(old.parent().unwrap()).unwrap();
    let mut bytes = std::fs::read(broker).unwrap();
    bytes.extend_from_slice(b"an older build");
    std::fs::write(&old, bytes).unwrap();
    let installed = provision::canonical_exe();
    let first = run_install(&old);
    assert!(
        first.status.success(),
        "installing the old build failed:\n{}{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(installed.is_file());

    // An auto-login session, from a task, running the installed exe.
    let auto = Account::create("up1", true);
    auto.grant_batch_logon_right();
    let end_auto = session_end::LogOutOnDrop::new(&installed, &auto, ServiceLogon::TaskScheduler);
    autologin::on(
        &mut WindowsEnv::new(PasswordSource::Given(Some(password::password(&auto.password)))),
        &local_account(&auto),
    )
    .unwrap();
    let auto_login_off = AutoLoginOff(local_account(&auto));
    let before = {
        let location = auto.socket_location();
        stand_in::wait_for_serving_marker_of_a_task(&location, TASK_START_BOUND);
        agent_pids(&auto.sid_text)
    };
    assert_eq!(
        before.len(),
        1,
        "one auto-login agent runs before the upgrade: {before:?}"
    );

    // A session the prompt started, with no task behind it.
    let prompted = Account::create("up2", true);
    let mut installed_kit = Kit::copy_of_broker("up2");
    installed_kit.exe = installed.clone();
    let session = BackgroundAgent::start(&installed_kit, &prompted);
    Scene {
        _auto_login_off: auto_login_off,
        broker,
        old,
        installed,
        kit,
        before,
        session,
        _prompted: prompted,
        _end_auto: end_auto,
        auto,
        _install: install,
    }
}

impl Scene {
    /// The prompt-path session was ended by `install`.
    fn assert_prompt_session_ended(&self) {
        bounded_wait::wait_for_exit(
            self.session.process.0,
            // SAFETY: a valid process handle.
            unsafe { GetProcessId(self.session.process.0) },
            "the prompt-path background agent after install",
            bounded_wait::CHILD_EXIT_BOUND,
            &[],
        );
    }

    /// The auto-login session was ended and started again: a different process serves the account.
    fn assert_auto_login_restarted(&self, install_output: &str) {
        let started = Instant::now();
        loop {
            let now = agent_pids(&self.auto.sid_text);
            if now.iter().any(|pid| !self.before.contains(pid)) {
                break;
            }
            assert!(
                started.elapsed() < TASK_START_BOUND,
                "the auto-login agent was not started again after install (before {:?}, now {now:?})\n{install_output}",
                self.before
            );
            std::thread::yield_now();
        }
    }
}

/// Elevated (CI only). With a background session the prompt started, an auto-login task, and an open
/// SSH-session shim all present: the prompt-path session ends, the shim survives (and holds the exe,
/// so the copy reports it), and the auto-login session is running again afterwards. The install
/// fails here, by design; the upgrade that succeeds is the next test.
#[test]
fn install_upgrade_that_fails_on_a_held_exe_still_restarts_auto_login() {
    let _machine = machine::exclusive();
    let scene = scene();
    let installed = &scene.installed;

    // An open SSH session: the shim holds the installed exe. It is the shim of an account that has no
    // agent (as sshd would run it, under that account's network token): it fails open and runs its
    // command itself, for as long as the command lasts. A shim relayed through an agent would end
    // when `install` ends that agent (exit 254, measured in CI), and so would not hold the exe.
    let no_agent = Account::create("up3", true);
    // Its standard handles are the null device: a shim with none cannot write the command's first line
    // of output and ends with it.
    let null = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("NUL")
        .expect("open NUL");
    let null_handle = HANDLE(null.as_raw_handle());
    // SAFETY: a valid handle; the service copies inheritable handles into the child.
    unsafe { SetHandleInformation(null_handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }
        .expect("make NUL inheritable");
    let shim = no_agent.spawn_with_stdio(
        installed,
        &format!("\"{}\" -c \"cmd.exe /c ping -n 100000 127.0.0.1\"", installed.display()),
        scene.kit.dir(),
        &[],
        CREATE_PROCESS_LOGON_FLAGS(0),
        None,
        Some([null_handle; 3]),
    );
    shim.resume();
    let shim_has_ended = || {
        // SAFETY: a valid process handle.
        let state = unsafe { WaitForSingleObject(shim.process.0, 0) }; // sleep-ok: zero-timeout state check of a process handle, not a wait
        state != WAIT_TIMEOUT
    };

    let shim_exit_code = || {
        let mut code = 0u32;
        // SAFETY: a valid process handle and out-pointer; the code is STILL_ACTIVE (259) while it runs.
        unsafe { GetExitCodeProcess(shim.process.0, &mut code) }
            .ok()
            .map(|()| code)
    };

    // A state check, not a wait: the shim runs for as long as its command does, and holds the exe from
    // its creation. If it has ended, the copy below has nothing to fail on.
    assert!(
        !shim_has_ended(),
        "the shim ended by itself before install ran, so it cannot hold the exe"
    );

    // The new build: the copy of this exe. It cannot replace the installed one while the shim runs.
    let output = run_install(scene.broker);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.status.success(),
        "the shim holds the exe, so the copy fails (shim ended by now: {}, exit code {:?}):\n{text}",
        shim_has_ended(),
        shim_exit_code()
    );
    assert!(
        text.contains("in use"),
        "today's message for a shim that holds the exe:\n{text}"
    );

    scene.assert_prompt_session_ended();
    // The shim was left alone.
    assert!(!shim_has_ended(), "install must not end an SSH session's shim");
    scene.assert_auto_login_restarted(&text);

    // SAFETY: a valid process handle; ending a shim that already ended is harmless.
    let _ = unsafe { TerminateProcess(shim.process.0, 1) };
}

/// Elevated (CI only). The upgrade that succeeds: nothing holds the installed exe (no SSH session is
/// open), so `install` ends the prompt-path session and the auto-login one, replaces the exe with the new
/// build, and enables and starts the auto-login task again.
#[test]
fn install_upgrade_that_succeeds_ends_a_background_session_and_restarts_auto_login() {
    let _machine = machine::exclusive();
    let scene = scene();
    let old_bytes = std::fs::read(&scene.installed).unwrap();

    let output = run_install(scene.broker);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "the upgrade failed:\n{text}");

    // The new build is installed.
    let new_bytes = std::fs::read(&scene.installed).unwrap();
    assert_ne!(new_bytes, old_bytes, "the installed exe is still the old build");
    assert_eq!(
        new_bytes,
        std::fs::read(scene.broker).unwrap(),
        "the installed exe is not the build that ran install"
    );

    scene.assert_prompt_session_ended();
    // The auto-login session runs again, from the new exe: a different process serves the account, and
    // the task is still enabled.
    scene.assert_auto_login_restarted(&text);
    let tasks = taskscheduler::session_tasks().unwrap();
    assert!(
        !tasks.is_empty() && tasks.iter().all(|task| task.enabled),
        "an auto-login task is not enabled after install: {tasks:?}"
    );
}

/// Elevated (CI only). An administrator's unelevated session has a host, which runs the installed exe too and ends only
/// after its agent has. With such a session open, `install` replaces the exe, and the host is gone by then.
#[test]
fn install_upgrade_with_an_administrators_session_open_succeeds_after_its_host_is_gone() {
    let _machine = machine::exclusive();
    account_fixture::assert_elevated();
    let scene = scene();
    let account = Account::create("up4", true);
    account.make_administrator();
    // The shim is a copy; the agent it starts runs the installed exe.
    let kit = Kit::broker_with_helper("up4");
    let location = account.try_socket_location();
    let mut run = PtyRun::start(&kit, &account, &kit.exe, LOGON_WITH_PROFILE, &[])
        .with_context(move || location.as_ref().map(stand_in::read_logs).unwrap_or_default());
    run.read_until("Enter your Windows password to start one.");
    run.type_line(&account.password);
    run.type_line("whoami");
    run.read_until(&format!("\\{}", account.name));
    let command_line = |pid| {
        let process = Process::open(pid)
            .unwrap()
            .expect("a process of the open session has exited");
        procwait::command_line_of(&process).unwrap()
    };
    // Only the host: a session on the fallback token runs under `session-shell`, with no host to wait for.
    let hosts: Vec<_> = run
        .descendants()
        .into_iter()
        .filter(|member| member.exe.eq_ignore_ascii_case("ssh-broker.exe"))
        .filter(|member| {
            split_args(&command_line(member.pid))
                .get(1)
                .is_some_and(|verb| verb == SESSION_HOST_VERB)
        })
        .collect();
    assert_eq!(hosts.len(), 1, "the open session has one host:\n{}", run.text());

    let output = run_install(scene.broker);
    let left: Vec<u32> = hosts
        .iter()
        .filter(|host| !process_list::has_exited(host.handle()))
        .map(|host| host.pid)
        .collect();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "the upgrade failed:\n{text}");
    assert_eq!(left, [0; 0], "these outlived the upgrade:\n{text}");
    assert_eq!(
        std::fs::read(&scene.installed).unwrap(),
        std::fs::read(scene.broker).unwrap(),
        "the installed exe is not the build that ran install"
    );
}

/// Elevated (CI only). An `install` of the build that is already installed repairs an auto-login task
/// that an interrupted upgrade left disabled with no session: it enables the task and starts its
/// session.
#[test]
fn install_of_the_installed_build_enables_a_disabled_auto_login_task_and_starts_its_session() {
    let _machine = machine::exclusive();
    let scene = scene();
    let tasks = taskscheduler::session_tasks().unwrap();
    assert!(!tasks.is_empty(), "the scene registers an auto-login task");
    for task in &tasks {
        // Disables the task and returns once its session has exited: what a killed upgrade leaves.
        taskscheduler::stop_instances(&task.name, &scene.installed).unwrap();
    }
    assert!(
        taskscheduler::session_tasks().unwrap().iter().all(|task| !task.enabled),
        "control: every auto-login task is disabled"
    );
    assert!(
        agent_pids(&scene.auto.sid_text).is_empty(),
        "control: the auto-login session is not running"
    );

    let output = run_install(&scene.old);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "the install failed:\n{text}");

    let tasks = taskscheduler::session_tasks().unwrap();
    assert!(
        !tasks.is_empty() && tasks.iter().all(|task| task.enabled),
        "an auto-login task is not enabled after install: {tasks:?}"
    );
    scene.assert_auto_login_restarted(&text);
}

/// Elevated (CI only). An `install` of the build that is already installed leaves a running auto-login
/// session running: the same process serves the account afterwards.
#[test]
fn install_of_the_installed_build_leaves_a_running_auto_login_session_running() {
    let _machine = machine::exclusive();
    let scene = scene();

    let output = run_install(&scene.old);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "the install failed:\n{text}");

    assert_eq!(
        agent_pids(&scene.auto.sid_text),
        scene.before,
        "the auto-login session was stopped or restarted by an install that replaced nothing\n{text}"
    );
}

/// Elevated (CI only). The command the login's prompt names, as an administrator types it: the installed exe on a
/// console asks for the password on its line, shows a star per character, and registers a task that starts the
/// account's session. `auto-login off` deletes the task. Here because `auto-login on` refuses an install directory
/// that `install` did not make.
#[test]
fn install_then_auto_login_on_at_a_console_registers_the_task_and_off_deletes_it() {
    let _machine = machine::exclusive();
    let _install = Install::capture();
    let output = run_install(Path::new(env!("CARGO_BIN_EXE_ssh-broker")));
    assert!(
        output.status.success(),
        "the install failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let installed = provision::canonical_exe();
    let account = Account::create("up4", true);
    account.grant_batch_logon_right();
    let _end = session_end::LogOutOnDrop::new(&installed, &account, ServiceLogon::TaskScheduler);
    let _off = AutoLoginOff(local_account(&account));
    let task = || taskscheduler::task_state(&task_name(&account.sid_text)).unwrap();

    let mut on = Command::new(&installed);
    on.args(["auto-login", "on", &account.name]);
    let mut console = ConsoleClient::start(&on, 80, 25, String::new);
    console.read_until(&password_line(&account));
    console.type_line(&account.password);
    console.read_until(&format!("auto-login is on for {}", account.name));
    assert_stars(console.text().as_bytes(), &account, account.password.chars().count());
    assert_eq!(console.finish(), 0);
    let state = task().expect("the task is registered");
    assert_eq!(
        task_problem(&state, &installed.to_string_lossy(), &account.sid_text),
        None
    );
    stand_in::wait_for_serving_marker_of_a_task(&account.socket_location(), TASK_START_BOUND);
    session_end::log_out_running(&installed, &account, ServiceLogon::TaskScheduler);

    let off = desktop::output(Command::new(&installed).args(["auto-login", "off", &account.name])).unwrap();
    assert!(
        off.status.success(),
        "auto-login off failed:\n{}{}",
        String::from_utf8_lossy(&off.stdout),
        String::from_utf8_lossy(&off.stderr)
    );
    assert!(task().is_none(), "off deletes the task");
}

/// Set one of sshd's values under the real key (`Install` puts them back).
fn set_sshd_value(name: &str, kind: &str, data: &str) {
    let out = reg(&["add", OPENSSH_KEY, "/v", name, "/t", kind, "/d", data, "/f"]);
    assert!(
        out.status.success(),
        "reg add {name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Elevated (CI only). `install` over a machine whose sshd runs another shell with options writes the
/// system config from all four values, before it overwrites them, and a second `install` (even over
/// yet another shell) leaves the file as it is.
#[test]
fn install_carries_all_four_values_and_a_second_install_does_not_rewrite_them() {
    use ssh_broker::shell::Escaping;
    use ssh_broker::shell::config::{ShellBlock, parse};

    let _machine = machine::exclusive();
    let _install = Install::capture();
    let dir = std::env::temp_dir().join(format!("sb-carry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Files that exist; `install` never runs them.
    let (pwsh, other) = (dir.join("pwsh.exe"), dir.join("other.exe"));
    for file in [&pwsh, &other] {
        std::fs::write(file, b"MZ").unwrap();
    }
    let broker = Path::new(env!("CARGO_BIN_EXE_ssh-broker"));
    let config = Path::new(provision::BASE_DIR).join("config.yaml");

    set_sshd_value("DefaultShell", "REG_SZ", &pwsh.to_string_lossy());
    set_sshd_value("DefaultShellCommandOption", "REG_SZ", "-NoProfile -Command");
    set_sshd_value("DefaultShellArguments", "REG_SZ", r#"-NoLogo -File "C:\a b\x.ps1""#);
    set_sshd_value("DefaultShellEscapeArguments", "REG_DWORD", "0");

    let first = run_install(broker);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(first.status.success(), "the install failed:\n{text}");
    let written = std::fs::read(&config).unwrap_or_else(|e| panic!("no config after install: {e}\n{text}"));
    assert_eq!(
        parse(&written).unwrap(),
        Some(ShellBlock {
            start: vec![pwsh.to_string_lossy().into_owned()],
            without_command: Some(vec!["-NoLogo".into(), "-File".into(), r"C:\a b\x.ps1".into()]),
            with_command: Some(vec!["-NoProfile".into(), "-Command".into()]),
            escaping: Some(Escaping::Cmd),
        })
    );

    // The reads came before the overwrites: sshd now runs ssh-broker with its own option and flag.
    let (shell, option) = provision::registry::read_default_shell_under(provision::registry::OPENSSH_KEY).unwrap();
    assert!(
        shell.ends_with("ssh-broker.exe") && option == "-c",
        "{shell:?} {option:?}"
    );
    assert!(provision::registry::escape_arguments_under(provision::registry::OPENSSH_KEY).unwrap());
    assert!(
        text.contains("removing DefaultShellArguments") && text.contains("-NoLogo -File"),
        "the removal did not print the value:
{text}"
    );
    let remaining = reg(&["query", OPENSSH_KEY, "/v", "DefaultShellArguments"]);
    assert!(
        !remaining.status.success(),
        "DefaultShellArguments is still set:
{}",
        String::from_utf8_lossy(&remaining.stdout)
    );

    // Another shell in the registry and a second install: the file stays byte for byte.
    set_sshd_value("DefaultShell", "REG_SZ", &other.to_string_lossy());
    let second = run_install(broker);
    assert!(
        second.status.success(),
        "{}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        std::fs::read(&config).unwrap(),
        written,
        "the second install rewrote the config"
    );

    // A value left behind (a removal that failed, or an administrator putting it back) while sshd
    // already runs ssh-broker: the next `install` removes it again, whatever it carried before.
    let leftover = reg(&["query", OPENSSH_KEY, "/v", "DefaultShellArguments"]);
    assert!(!leftover.status.success(), "the second install left the arguments");
    set_sshd_value("DefaultShellArguments", "REG_SZ", "-NoLogo");
    let third = run_install(broker);
    assert!(
        third.status.success(),
        "{}{}",
        String::from_utf8_lossy(&third.stdout),
        String::from_utf8_lossy(&third.stderr)
    );
    let remaining = reg(&["query", OPENSSH_KEY, "/v", "DefaultShellArguments"]);
    assert!(
        !remaining.status.success(),
        "a later install left DefaultShellArguments set:
{}",
        String::from_utf8_lossy(&remaining.stdout)
    );
    assert_eq!(
        std::fs::read(&config).unwrap(),
        written,
        "the third install rewrote the config"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Elevated (CI only). With no `config.yaml` to hold them (nothing was carried: sshd ran no shell of
/// its own), `install` leaves `DefaultShellArguments` in the registry and says so with the value; once
/// a later `install` carries a shell into the config, that `install` removes them.
#[test]
fn install_keeps_default_shell_arguments_until_a_config_holds_them() {
    let _machine = machine::exclusive();
    let _install = Install::capture();
    let dir = std::env::temp_dir().join(format!("sb-keep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pwsh = dir.join("pwsh.exe");
    std::fs::write(&pwsh, b"MZ").unwrap();
    let broker = Path::new(env!("CARGO_BIN_EXE_ssh-broker"));
    let config = Path::new(provision::BASE_DIR).join("config.yaml");
    let arguments = || {
        reg(&["query", OPENSSH_KEY, "/v", "DefaultShellArguments"])
            .status
            .success()
    };

    // Arguments and no shell: nothing to carry, so no config.
    let _ = reg(&["delete", OPENSSH_KEY, "/v", "DefaultShell", "/f"]);
    set_sshd_value("DefaultShellArguments", "REG_SZ", "-NoLogo");
    let first = run_install(broker);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        first.status.success(),
        "the install failed:
{text}"
    );
    assert!(
        !config.exists(),
        "control: nothing should have been carried:
{text}"
    );
    assert!(
        arguments(),
        "the arguments were removed with no config to hold them:
{text}"
    );
    assert!(
        text.contains("left DefaultShellArguments") && text.contains("-NoLogo"),
        "install did not say it left the arguments:
{text}"
    );

    // Another install with nothing to carry: still left, and said again.
    let again = run_install(broker);
    assert!(again.status.success());
    assert!(arguments(), "a second install removed the arguments with no config");

    // A shell to carry: the config is written, and the same install removes the arguments.
    set_sshd_value("DefaultShell", "REG_SZ", &pwsh.to_string_lossy());
    let carrying = run_install(broker);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&carrying.stdout),
        String::from_utf8_lossy(&carrying.stderr)
    );
    assert!(
        carrying.status.success(),
        "the install failed:
{text}"
    );
    assert!(
        config.is_file(),
        "no config after carrying a shell:
{text}"
    );
    assert!(
        !arguments(),
        "the arguments are still set though a config holds them:
{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `<installed> doctor` run through the agent of `admin` at `location`, as a session that asks for
/// `elevation`.
fn doctor_through(
    installed: &Path,
    admin: &Account,
    location: &ssh_broker::socket_loc::SocketLocation,
    elevation: ssh_broker::protocol::ElevationPolicy,
) -> agent_conn::Finished {
    let mut conn = agent_conn::AgentConn::connect(location, &admin.sid);
    conn.start_exec_as(&format!("\"{}\" doctor", installed.display()), elevation);
    conn.end_stdin();
    conn.read_to_end()
}

/// What `doctor` shows through an administrator's elevated agent: it exits 0, a login at the default level (`prompt`) gets
/// an unelevated session, one that asks for `always` gets an elevated one, and the junction was followed, not
/// skipped.
fn assert_doctor_passes_for_an_elevated_agent(finished: &agent_conn::Finished) {
    assert_eq!(
        finished.exit,
        Some(0),
        "doctor:\n{}{}",
        finished.stdout,
        finished.stderr
    );
    agent_conn::assert_doctor_session_rows(&finished.stdout);
}

/// Elevated (CI only). `doctor`, run in an administrator's session through the account's elevated agent,
/// passes after `install`: a login at the default level (`prompt`) gets an unelevated session, one that asks for `always`
/// gets an elevated one, and the junction that a token below High made is followed. The same `doctor` run in an
/// unelevated session of the account is told the ways to check, and runs no probe.
#[test]
fn install_then_doctor_for_an_administrator_shows_a_session_and_an_elevated_session_on_request() {
    use ssh_broker::offer::text::CHECK_BELOW_HIGH_CLAUSE;
    use ssh_broker::protocol::ElevationPolicy;

    let _machine = machine::exclusive();
    let _install = Install::capture();
    let broker = Path::new(env!("CARGO_BIN_EXE_ssh-broker"));
    let installed = provision::canonical_exe();
    let output = run_install(broker);
    assert!(
        output.status.success(),
        "install failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // An administrator whose task starts the agent: a batch logon, which gives the full token.
    let admin = Account::create("vf1", true);
    admin.make_administrator();
    let _end = session_end::LogOutOnDrop::new(&installed, &admin, ServiceLogon::TaskScheduler);
    autologin::on(
        &mut WindowsEnv::new(PasswordSource::Given(Some(password::password(&admin.password)))),
        &local_account(&admin),
    )
    .unwrap();
    let _off = AutoLoginOff(local_account(&admin));
    let location = admin.socket_location();
    stand_in::wait_for_serving_marker_of_a_task(&location, TASK_START_BOUND);

    let doctor = |elevation: ElevationPolicy| doctor_through(&installed, &admin, &location, elevation);

    assert_doctor_passes_for_an_elevated_agent(&doctor(ElevationPolicy::Always));

    let unelevated = doctor(ElevationPolicy::Prompt);
    assert_eq!(
        unelevated.exit,
        Some(1),
        "doctor:\n{}{}",
        unelevated.stdout,
        unelevated.stderr
    );
    assert!(
        unelevated.stdout.contains(CHECK_BELOW_HIGH_CLAUSE),
        "the ways to check are missing from:\n{}",
        unelevated.stdout
    );
    assert!(
        !unelevated.stdout.contains("(via agent)") && !unelevated.stdout.contains("parity probe"),
        "an unelevated session ran a probe:\n{}",
        unelevated.stdout
    );
}
