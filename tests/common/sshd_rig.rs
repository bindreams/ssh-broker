//! What a test through the runner's real `sshd` needs: a throwaway account sshd admits, its key, an
//! interactive `ssh` driven by typed lines, and the DefaultShell registry values. **CI only.**
//!
//! Shared by `real_sshd_windows` (the prompt path) and `shell_sshd_windows` (what the shell does with a
//! command), so there is one copy of the account and key code.
#![allow(dead_code)]

use std::io::Write as _;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use ssh_broker::provision::handover::Handover;
use ssh_broker::provision::registry::SshdShell;
use ssh_broker::socket_loc::{self, Integrity, SocketLocation};

use crate::account_fixture::Account;
use crate::stand_in::Kit;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The group `sshd_config` of the runner image allows besides Administrators (`AllowGroups
/// administrators "openssh users"`).
pub const SSH_GROUP: &str = "OpenSSH Users";

/// What the prompt says first, and the start of a PowerShell prompt (both as in `prompt_path_windows`).
pub const PROMPT: &str = "Enter your Windows password to start one.";
pub const SHELL_PROMPT: &str = "PS C:\\";

/// How long the session may stay silent while the test waits for it: an external event that may
/// never come. Generous: a first logon makes the profile's session.
pub const SILENCE_BOUND: Duration = Duration::from_secs(240);

pub fn run(program: &str, args: &[&str]) -> (bool, String) {
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .unwrap_or_else(|e| panic!("{program} did not run: {e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

/// Make `path` readable by SYSTEM, Administrators and the account only. A file takes plain `F`:
/// `(OI)(CI)` on a file leaves it with an empty DACL, which sshd's `authorized_keys` check refuses.
pub fn icacls(path: &Path, account_sid: &str) {
    let inherit = if path.is_dir() { "(OI)(CI)" } else { "" };
    let grants = [
        "/inheritance:r".to_owned(),
        "/grant:r".to_owned(),
        format!("*S-1-5-18:{inherit}F"),
        format!("*S-1-5-32-544:{inherit}F"),
        format!("*{account_sid}:{inherit}F"),
    ];
    let mut args: Vec<&str> = vec![path.to_str().unwrap()];
    args.extend(grants.iter().map(String::as_str));
    let (ok, text) = run("icacls", &args);
    assert!(ok, "icacls {path:?}: {text}");
}

/// Everything that would explain a refused login, for a failure message.
pub fn diagnostics(ssh_stderr: &Path, authorized_keys: &Path) -> String {
    let mut report = String::new();
    report += &format!(
        "--- ssh -v ---\n{}\n",
        std::fs::read_to_string(ssh_stderr).unwrap_or_default()
    );
    report += &format!("--- sshd -T ---\n{}\n", run("sshd", &["-T"]).1);
    report += &format!(
        "--- net localgroup \"{SSH_GROUP}\" ---\n{}\n",
        run("net", &["localgroup", SSH_GROUP]).1
    );
    report += &format!(
        "--- icacls authorized_keys ---\n{}\n",
        run("icacls", &[authorized_keys.to_str().unwrap()]).1
    );
    // Why sshd refused a key (bad ownership or modes, an AllowGroups miss) is in its own log, not in the event log.
    let sshd_log = sshd_log_path();
    let sshd_log_text =
        std::fs::read_to_string(&sshd_log).unwrap_or_else(|e| format!("(no {}: {e})", sshd_log.display()));
    let tail: Vec<&str> = sshd_log_text.lines().rev().take(80).collect();
    report += &format!(
        "--- {} (last {} lines) ---\n{}\n",
        sshd_log.display(),
        tail.len(),
        tail.into_iter().rev().collect::<Vec<_>>().join("\n")
    );
    report += &sshd_event_logs(60);
    report
}

/// The newest `count` entries of each of sshd's own event logs, newest first, headed by the log's name. A plain
/// program reads them: PowerShell's `Get-WinEvent` does not load in the tests' environment.
pub fn sshd_event_logs(count: u32) -> String {
    let count = format!("/c:{count}");
    ["OpenSSH/Operational", "OpenSSH/Admin"]
        .into_iter()
        .map(|log| {
            let (_, entries) = run("wevtutil.exe", &["qe", log, &count, "/rd:true", "/f:text"]);
            format!("--- {log} ---\n{entries}\n")
        })
        .collect()
}

/// sshd's own log, which it writes under `SyslogFacility LOCAL0` (every Windows CI runner's `sshd_config` sets it).
pub fn sshd_log_path() -> PathBuf {
    Path::new(&std::env::var("ProgramData").expect("ProgramData is set"))
        .join("ssh")
        .join("logs")
        .join("sshd.log")
}

/// The local ports of the TCP connections to port 22 that the processes `pids` hold, as `netstat -ano` lists them.
fn ports_to_sshd(pids: &[u32]) -> Vec<u16> {
    let (_, table) = run("netstat", &["-ano"]);
    table
        .lines()
        .filter_map(|line| {
            let [proto, local, foreign, _state, pid] = line.split_whitespace().collect::<Vec<_>>()[..] else {
                return None;
            };
            let pid: u32 = pid.parse().ok()?;
            (proto == "TCP" && foreign.rsplit_once(':')?.1 == "22" && pids.contains(&pid))
                .then(|| local.rsplit_once(':')?.1.parse().ok())
                .flatten()
        })
        .collect()
}

/// What sshd's log says about the connections the client processes `pids` hold, found by their local ports: the
/// lines from the last `Connection from` of a port on, of the processes that named the port and of every process
/// those name by `pid`. Win32-OpenSSH starts each line with the id of the process that wrote it.
pub fn sshd_log_of_clients(pids: &[u32]) -> String {
    let path = sshd_log_path();
    let ports = ports_to_sshd(pids);
    if ports.is_empty() {
        return format!(
            "--- the processes {pids:?} hold no connection to sshd; its log is {} ---\n",
            path.display()
        );
    }
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => return format!("--- no {}: {e} ---\n", path.display()),
    };
    let lines: Vec<&str> = text.lines().collect();
    ports
        .into_iter()
        .map(|port| {
            let (start, pids) = connection_in_log(&lines, port);
            let shown: Vec<&str> = lines[start..]
                .iter()
                .copied()
                .filter(|line| names_port(line, port) || pid_of(line).is_some_and(|pid| pids.contains(&pid)))
                .collect();
            format!(
                "--- {} for the connection from port {port} (processes {pids:?}) ---\n{}\n",
                path.display(),
                shown.join("\n")
            )
        })
        .collect()
}

/// Where the connection from local `port` starts in `lines` (its last `Connection from`, or the start), and the ids
/// of the processes that wrote about it: those that named the port, then every process one of them names by `pid`.
fn connection_in_log(lines: &[&str], port: u16) -> (usize, std::collections::BTreeSet<u32>) {
    let start = lines
        .iter()
        .rposition(|line| line.contains("Connection from") && names_port(line, port))
        .unwrap_or(0);
    let lines = &lines[start..];
    let mut pids: std::collections::BTreeSet<u32> = lines
        .iter()
        .filter(|line| names_port(line, port))
        .filter_map(|line| pid_of(line))
        .collect();
    // Each pass adds the processes named by those already found; the set only grows, within the log's ids.
    loop {
        let named: Vec<u32> = lines
            .iter()
            .filter(|line| pid_of(line).is_some_and(|pid| pids.contains(&pid)))
            .flat_map(|line| pids_named(line))
            .filter(|pid| !pids.contains(pid))
            .collect();
        if named.is_empty() {
            return (start, pids);
        }
        pids.extend(named);
    }
}

/// The id of the process that wrote `line`: its first word.
fn pid_of(line: &str) -> Option<u32> {
    line.split_whitespace().next()?.parse().ok()
}

/// Whether `line` says `port <port>`, and not a longer number that starts with it.
fn names_port(line: &str, port: u16) -> bool {
    let port = port.to_string();
    line.split("port ")
        .skip(1)
        .any(|rest| rest.split(|c: char| !c.is_ascii_digit()).next() == Some(port.as_str()))
}

/// The process ids `line` names as `pid <n>`.
fn pids_named(line: &str) -> Vec<u32> {
    line.split("pid ")
        .skip(1)
        .filter_map(|rest| rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
        .collect()
}

/// DIAGNOSTIC (revert): what each process of `pids` is blocked on, read by cdb attached without stopping it (its
/// PEB's standard handles, every thread's stack and registers, each handle's type), and a full dump of it in
/// `KEPT_LOGS_DIR\dumps`; with procdump in place of cdb, the dump only. CI names the tool (`SB_DIAG_CDB`,
/// `SB_DIAG_PROCDUMP`) and the symbols (`_NT_SYMBOL_PATH`).
pub fn hang_report(pids: &[u32]) -> String {
    use std::os::windows::io::AsRawHandle as _;
    let dumps = Path::new(KEPT_LOGS_DIR).join("dumps");
    if let Err(e) = std::fs::create_dir_all(&dumps) {
        return format!("--- could not make {}: {e} ---\n", dumps.display());
    }
    pids.iter()
        .map(|&pid| {
            let n = next_login_number();
            let dump = dumps.join(format!("{pid}-{n}.dmp"));
            let out = dumps.join(format!("{pid}-{n}.txt"));
            let mut command = if let Ok(cdb) = std::env::var("SB_DIAG_CDB") {
                let mut command = Command::new(cdb);
                command.args(["-pv", "-p", &pid.to_string(), "-c"]).arg(format!(
                    ".echo ==== peb; !peb; .echo ==== stacks; ~*kn 80; .echo ==== registers; ~* r; \
                     .echo ==== handles; !handle 0 3; .dump /ma /o {}; q",
                    dump.display()
                ));
                command
            } else if let Ok(procdump) = std::env::var("SB_DIAG_PROCDUMP") {
                let mut command = Command::new(procdump);
                command.args(["-accepteula", "-ma", &pid.to_string()]).arg(&dump);
                command
            } else {
                return format!("--- no dumper for {pid}: neither SB_DIAG_CDB nor SB_DIAG_PROCDUMP is set ---\n");
            };
            let file = match std::fs::File::create(&out) {
                Ok(file) => file,
                Err(e) => return format!("--- could not make {}: {e} ---\n", out.display()),
            };
            let errors = file.try_clone().expect("clone the dumper's output file");
            let child = command
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::null())
                .stdout(file)
                .stderr(errors)
                .spawn();
            let mut child = match child {
                Ok(child) => child,
                Err(e) => return format!("--- the dumper did not start for {pid}: {e} ---\n"),
            };
            let handle = windows::Win32::Foundation::HANDLE(child.as_raw_handle());
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::bounded_wait::wait_for_exit(handle, child.id(), "the dumper", Duration::from_secs(600), &[])
            }));
            if ended.is_err() {
                let _ = child.kill();
            }
            let _ = child.wait();
            format!(
                "--- the dumper on process {pid} (exit {:?}; dump {}) ---\n{}\n",
                ended.ok(),
                dump.display(),
                std::fs::read_to_string(&out).unwrap_or_else(|e| format!("(no {}: {e})", out.display()))
            )
        })
        .collect()
}

/// DIAGNOSTIC (revert): [`hang_report`] on `pid` and its descendants (the conhost of its console, scp's ssh).
pub fn hang_report_tree(process: windows::Win32::Foundation::HANDLE, pid: u32) -> String {
    let mut pids = vec![pid];
    pids.extend(
        crate::process_list::descendants(process, pid)
            .members
            .iter()
            .map(|member| member.pid),
    );
    hang_report(&pids)
}

/// Where a failed test keeps the logs of an account's shim and agent, which the account's removal would delete. A
/// fixed path: the CI job uploads it with sshd's log when the tests fail.
pub const KEPT_LOGS_DIR: &str = r"C:\ProgramData\sb-sshd-evidence";

/// Copy the files of `location`'s logs folder to `<KEPT_LOGS_DIR>\<account>\<folder>`; what could not be copied,
/// as lines for a failure message. A folder that does not exist has nothing to keep: no shim or agent logged there.
fn keep_logs(account: &str, location: &SocketLocation) -> String {
    let from = location.logs_dir();
    let folder = from.parent().and_then(Path::file_name).unwrap_or_default();
    let to = Path::new(KEPT_LOGS_DIR).join(account).join(folder);
    let entries = match std::fs::read_dir(&from) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return String::new(),
        Err(e) => return format!("(could not read {}: {e})\n", from.display()),
    };
    let copied = std::fs::create_dir_all(&to).and_then(|()| {
        for entry in entries {
            let entry = entry?;
            std::fs::copy(entry.path(), to.join(entry.file_name()))?;
        }
        Ok(())
    });
    match copied {
        Ok(()) => String::new(),
        Err(e) => format!(
            "(could not keep the logs of {} in {}: {e})\n",
            from.display(),
            to.display()
        ),
    }
}

/// A folder removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    /// An empty folder named for `tag` and this process, under the temp directory: what an earlier run with the
    /// same process id left there is removed first.
    pub fn new(tag: &str) -> TempDir {
        let path = std::env::temp_dir().join(format!("sb-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A key pair for the account, the public half installed where sshd reads it.
pub struct Keys {
    pub private: PathBuf,
    pub authorized_keys: PathBuf,
    pub _dir: TempDir,
}

/// Where sshd reads an administrator's keys: one file for all of them, which only SYSTEM and Administrators
/// may hold (`Match Group administrators` in the stock `sshd_config`).
fn administrators_authorized_keys() -> PathBuf {
    Path::new(&std::env::var("ProgramData").expect("ProgramData is set"))
        .join("ssh")
        .join("administrators_authorized_keys")
}

/// The process id of the sshd service.
pub fn sshd_service_pid() -> u32 {
    let (ok, text) = run("sc", &["queryex", "sshd"]);
    assert!(ok, "sc queryex sshd failed:\n{text}");
    text.lines()
        .find_map(|line| {
            let pid = line.trim().strip_prefix("PID")?.trim_start().strip_prefix(':')?;
            pid.trim().parse::<u32>().ok()
        })
        .filter(|pid| *pid != 0)
        .unwrap_or_else(|| panic!("the sshd service has no process id:\n{text}"))
}

/// Make the runner's sshd accept `SSH_BROKER_ELEVATION` from a client, with the step `install` takes (the drop-in
/// and the `Include` line, and the restart of sshd that reads them), and fail loudly when sshd does not then
/// accept the variable from files it has read. Once per test process, and a configuration that accepts the
/// variable already, and has been read, is left as it is. Machine-wide: CI only, where the runner is discarded
/// after the job. A test that reaches it (every [`Login`] constructor does) changes what the other tests depend
/// on, so it holds `machine::exclusive()`.
pub fn accept_elevation_variable() {
    use ssh_broker::provision::sshd_config::configure::ConfigRead;
    use ssh_broker::provision::sshd_config::machine::{configure_this_machine, sshd_reading_this_machine};
    use ssh_broker::provision::sshd_config::{SshdReading, in_force};

    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let mut said = Vec::new();
        configure_this_machine(&mut |kind, text| said.push(ssh_broker::provision::sshd_task::render(kind, text)));
        match sshd_reading_this_machine() {
            Ok(SshdReading::Read {
                listing,
                read: ConfigRead::Read,
            }) if in_force(&listing) => {}
            other => panic!(
                "sshd does not accept SSH_BROKER_ELEVATION from files it has read ({other:?}); install's sshd step \
                 said: {said:#?}"
            ),
        }
    });
}

/// A number no other login of this test process has: what keeps the files of two logins of one account apart.
fn next_login_number() -> u32 {
    static LOGINS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    LOGINS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// A key pair for `account`, the public half installed where sshd reads it: the account's profile, or for an
/// administrator ([`Account::make_administrator`] first) the administrators' file, appended to.
pub fn install_key(account: &Account) -> Keys {
    let n = next_login_number();
    let dir = TempDir::new(&format!("sshkey-{}-{n}", account.name));
    let private = dir.0.join("id");
    let (ok, text) = run(
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", private.to_str().unwrap()],
    );
    assert!(ok, "ssh-keygen: {text}");
    // The ssh client refuses a private key other accounts can read.
    icacls(&dir.0, "S-1-5-18");
    let public = std::fs::read_to_string(dir.0.join("id.pub")).unwrap();
    let line = format!("{}\n", public.trim_end());
    // Each login of an account adds its own key: a second login of the same account keeps the first one's.
    let (authorized_keys, readers) = if account.is_administrator() {
        // Only SYSTEM and Administrators: the account's own entry would make sshd refuse the file.
        (administrators_authorized_keys(), "S-1-5-32-544")
    } else {
        // A standard user's keys are in the profile; only SYSTEM, Administrators and the user may hold them.
        (
            account.profile().join(".ssh").join("authorized_keys"),
            account.sid_text.as_str(),
        )
    };
    let folder = authorized_keys.parent().unwrap();
    std::fs::create_dir_all(folder).unwrap();
    {
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&authorized_keys)
            .and_then(|mut file| file.write_all(line.as_bytes()))
            .unwrap_or_else(|e| panic!("append the key to {}: {e}", authorized_keys.display()));
    }
    if !account.is_administrator() {
        icacls(folder, readers);
    }
    icacls(&authorized_keys, readers);
    Keys {
        private,
        authorized_keys,
        _dir: dir,
    }
}

/// Let sshd's `AllowGroups` admit the account, and make sure sshd runs.
pub fn admit(account: &Account) {
    if !run("net", &["localgroup", SSH_GROUP]).0 {
        let (ok, text) = run("net", &["localgroup", SSH_GROUP, "/add"]);
        assert!(ok, "create the group {SSH_GROUP}: {text}");
    }
    // A second login of the same account finds it a member already (system error 1378), which is what
    // this step is for.
    let (ok, text) = run("net", &["localgroup", SSH_GROUP, &account.name, "/add"]);
    assert!(
        ok || text.contains("System error 1378"),
        "add {} to {SSH_GROUP}: {text}",
        account.name
    );
    // "already been started" (2182) is fine; whether it runs is what `sc query` says.
    let _ = run("net", &["start", "sshd"]);
    let (_, state) = run("sc", &["query", "sshd"]);
    assert!(state.contains("RUNNING"), "the sshd service is not running:\n{state}");
}

pub fn ssh_command(keys: &Keys, account: &Account, stderr: std::fs::File) -> Command {
    let mut command = Command::new("ssh");
    command
        .args(["-v", "-i"])
        .arg(&keys.private)
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=NUL",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "PasswordAuthentication=no",
        ])
        .arg(format!("{}@localhost", account.name))
        .creation_flags(CREATE_NO_WINDOW)
        .stderr(stderr);
    command
}

/// An interactive login through sshd, driven by typed lines and read as text.
pub struct SshSession {
    pub child: Child,
    pub stdin: ChildStdin,
    pub output: Receiver<Vec<u8>>,
    pub transcript: Vec<u8>,
    pub diagnostics: Box<dyn Fn() -> String>,
}

impl SshSession {
    pub fn start(mut command: Command, diagnostics: impl Fn() -> String + 'static) -> SshSession {
        command.arg("-tt");
        SshSession::start_as_given(command, diagnostics)
    }

    /// [`SshSession::start`] for a command that already has its terminal and its remote command (`-tt -- command`
    /// after the host).
    pub fn start_as_given(mut command: Command, diagnostics: impl Fn() -> String + 'static) -> SshSession {
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.spawn().expect("run ssh");
        let stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (chunks, output) = channel();
        std::thread::Builder::new()
            .name("ssh-reader".into())
            .spawn(move || {
                use std::io::Read as _;
                let mut buf = [0u8; 4096];
                loop {
                    match stdout.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if chunks.send(buf[..n].to_vec()).is_err() {
                                return;
                            }
                        }
                    }
                }
            })
            .expect("start the reader");
        SshSession {
            child,
            stdin,
            output,
            transcript: Vec::new(),
            diagnostics: Box::new(diagnostics),
        }
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.transcript).into_owned()
    }

    /// Fail with `what`, what the session showed, what sshd logged for its connection (read while the client
    /// still holds it), and the login's diagnostics.
    pub fn fail(&self, what: &str) -> ! {
        use std::os::windows::io::AsRawHandle as _;
        let hang = hang_report_tree(
            windows::Win32::Foundation::HANDLE(self.child.as_raw_handle()),
            self.child.id(),
        );
        panic!(
            "{what}; the session showed:\n{}\n{}{}{}",
            self.text(),
            sshd_log_of_clients(&[self.child.id()]),
            hang,
            (self.diagnostics)()
        )
    }

    pub fn type_line(&mut self, line: &str) {
        if self
            .stdin
            .write_all(format!("{line}\r").as_bytes())
            .and_then(|()| self.stdin.flush())
            .is_err()
        {
            self.fail("could not write to ssh");
        }
    }

    pub fn read_until(&mut self, needle: &str) {
        self.read_until_shown(&format!("{needle:?}"), |text| text.contains(needle));
    }

    /// Read until the session has shown `needle` after the last `after` it has shown: something new, where
    /// `needle` alone was on the screen before (the shell's next prompt after a command's output).
    pub fn read_until_after(&mut self, after: &str, needle: &str) {
        self.read_until_shown(&format!("{needle:?} after {after:?}"), |text| {
            text.rfind(after)
                .is_some_and(|at| text[at + after.len()..].contains(needle))
        });
    }

    /// Read until `shown` accepts what the session has shown; `what` names it for the failure.
    fn read_until_shown(&mut self, what: &str, shown: impl Fn(&str) -> bool) {
        loop {
            if shown(&self.text()) {
                return;
            }
            let received = self.output.recv_timeout(SILENCE_BOUND); // sleep-ok: failure bound on the session's output, an external event that may never come; expiry fails the test and is not read as state
            match received {
                Ok(chunk) => self.transcript.extend_from_slice(&chunk),
                Err(RecvTimeoutError::Disconnected) => {
                    self.fail(&format!("ssh ended before the session showed {what}"))
                }
                Err(RecvTimeoutError::Timeout) => self.fail(&format!(
                    "the session was silent for {SILENCE_BOUND:?} while the test waited for {what}"
                )),
            }
        }
    }

    /// Read until the session has shown one of `needles`; the index of the first one found.
    pub fn read_until_any(&mut self, needles: &[&str]) -> usize {
        loop {
            let text = self.text();
            if let Some(found) = needles.iter().position(|needle| text.contains(needle)) {
                return found;
            }
            let received = self.output.recv_timeout(SILENCE_BOUND); // sleep-ok: failure bound on the session's output, an external event that may never come; expiry fails the test and is not read as state
            match received {
                Ok(chunk) => self.transcript.extend_from_slice(&chunk),
                Err(RecvTimeoutError::Disconnected) => {
                    self.fail(&format!("ssh ended before the session showed one of {needles:?}"))
                }
                Err(RecvTimeoutError::Timeout) => self.fail(&format!(
                    "the session was silent for {SILENCE_BOUND:?} while the test waited for one of {needles:?}"
                )),
            }
        }
    }

    /// Read until ssh closes its output, then wait for it to end.
    pub fn finish(mut self) -> i32 {
        loop {
            let received = self.output.recv_timeout(SILENCE_BOUND); // sleep-ok: failure bound on the session's end, an external event that may never come; expiry fails the test and is not read as state
            match received {
                Ok(chunk) => self.transcript.extend_from_slice(&chunk),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    self.fail(&format!("the session did not end within {SILENCE_BOUND:?}"))
                }
            }
        }
        self.child.wait().expect("wait for ssh").code().unwrap_or(-1)
    }
}

impl Drop for SshSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// A throwaway account sshd admits, with its key and the diagnostics a failed login needs.
pub struct Login<'a> {
    pub account: &'a Account,
    pub keys: Keys,
    pub stderr_path: PathBuf,
}

impl<'a> Login<'a> {
    pub fn new(kit: &Kit, account: &'a Account) -> Login<'a> {
        accept_elevation_variable();
        admit(account);
        Login {
            account,
            keys: install_key(account),
            stderr_path: kit.path(&format!("ssh-stderr-{}-{}.txt", account.name, next_login_number())),
        }
    }

    pub fn command(&self) -> Command {
        ssh_command(
            &self.keys,
            self.account,
            std::fs::File::create(&self.stderr_path).unwrap(),
        )
    }

    /// [`Login::command`] with the client's `SetEnv` of `SSH_BROKER_ELEVATION` set to `value` as it stands: the
    /// way a login asks for a level. The option follows the destination, where `ssh` reads options again until the
    /// remote command starts, as the callers add `-tt` and `--` after it.
    pub fn command_asking(&self, value: &str) -> Command {
        let mut command = self.command();
        command.arg("-o").arg(format!(
            "SetEnv={}={value}",
            ssh_broker::protocol::ElevationPolicy::VARIABLE
        ));
        command
    }

    /// [`Login::command_asking`] with `value`, or [`Login::command`] with none.
    pub fn command_with(&self, asking: Option<&str>) -> Command {
        match asking {
            Some(value) => self.command_asking(value),
            None => self.command(),
        }
    }

    /// What explains a failure: what the account's agent and shim logged, in both of its folders, first (the
    /// login's own evidence is long), then [`diagnostics`]. The logs are also copied to [`KEPT_LOGS_DIR`].
    pub fn diagnostics(&self) -> impl Fn() -> String + 'static {
        let (stderr_path, authorized_keys) = (self.stderr_path.clone(), self.keys.authorized_keys.clone());
        let name = self.account.name.clone();
        let logs: Vec<SocketLocation> = [Integrity::High, Integrity::Medium]
            .into_iter()
            .filter_map(|integrity| socket_loc::for_profile(self.account.try_profile()?, integrity).ok())
            .collect();
        move || {
            let mut report = String::new();
            for location in &logs {
                report += &format!(
                    "--- the logs in {} ---\n{}\n{}",
                    location.logs_dir().display(),
                    crate::stand_in::read_logs(location),
                    keep_logs(&name, location)
                );
            }
            report + &diagnostics(&stderr_path, &authorized_keys)
        }
    }

    /// An interactive login through sshd.
    pub fn start(&self) -> SshSession {
        SshSession::start(self.command(), self.diagnostics())
    }

    /// A login that ends in a shell without a prompt: the account's session was already running.
    pub fn start_into_running_session(&self) -> SshSession {
        let mut session = self.start();
        if session.read_until_any(&[PROMPT, SHELL_PROMPT]) == 0 {
            session.fail("the login asked for the password: no session was running")
        }
        session
    }
}

impl SshSession {
    /// Type the password at the prompt and wait for the shell.
    pub fn log_in(&mut self, password: &str) {
        self.read_until(PROMPT);
        self.type_line(password);
        self.read_until(SHELL_PROMPT);
    }

    /// The shell is the background session's and can make a named kernel object, which PSReadLine's
    /// history needs: DPAPI and a mutex work. Returns the pid of the shell's parent, the agent.
    pub fn check_relayed_shell(&mut self) -> u32 {
        self.type_line(
            "try { [void][Security.Cryptography.ProtectedData]::Protect([byte[]](1,2,3), $null, 'CurrentUser'); \
             Write-Output ('dpapi' + '-ok') } catch { Write-Output ('dpapi' + '-failed ' + $_) }",
        );
        if self.read_until_any(&["dpapi-ok", "dpapi-failed"]) != 0 {
            self.fail("the shell is not the session's (DPAPI failed)");
        }
        self.type_line(
            "try { [void][Threading.Mutex]::new($false, 'sbprobe' + $PID); Write-Output ('mutex' + '-ok') } \
             catch { Write-Output ('mutex' + '-failed ' + $_.Exception.GetType().Name) }",
        );
        if self.read_until_any(&["mutex-ok", "mutex-failed"]) != 0 {
            self.fail("a named mutex cannot be made in the relayed shell");
        }
        self.type_line("Write-Output ('parent-' + 'pid=' + (Get-Process -Id $PID).Parent.Id + ';do' + 'ne')");
        self.read_until(";done");
        let text = self.text();
        let after = text.rsplit("parent-pid=").next().unwrap_or_default();
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        digits
            .parse()
            .unwrap_or_else(|_| self.fail("the shell did not report its parent"))
    }

    /// PSReadLine crashes at every prompt when it cannot make its named mutex, and prints it on the
    /// console. Call after the last command, so every prompt of the session has been shown.
    pub fn assert_no_psreadline_crash(&self) {
        let text = self.text();
        if text.contains("Oops, something went wrong") || text.contains("PSReadLine") {
            self.fail("PSReadLine crashed in the relayed shell");
        }
    }

    /// A marker the shell prints but does not echo back as typed.
    pub fn say(&mut self, marker: &str) {
        let (head, tail) = marker.split_at(marker.len() / 2);
        self.type_line(&format!("Write-Output ('{head}' + '{tail}')"));
        self.read_until(marker);
    }

    pub fn leave(mut self) {
        self.assert_no_psreadline_crash();
        self.type_line("exit");
        let code = self.finish();
        assert_eq!(code, 0, "ssh exited with {code}");
    }
}

// What a terminal shows =====

/// The screen a terminal would show after `stream`, the bytes a client received for a session with a terminal:
/// what the user sees once every clear and cursor move is applied. Wrapped lines are joined and line ends removed,
/// so a sentence is found whole. The terminal is 120x30, the size sshd gives a session whose client has none to send.
pub fn screen_text(stream: &[u8]) -> String {
    let (rows, cols) = (
        std::num::NonZeroU16::new(30).unwrap(),
        std::num::NonZeroU16::new(120).unwrap(),
    );
    let mut terminal = vt100::Parser::new(rows, cols, 0);
    terminal.process(stream);
    terminal.screen().contents().replace(['\r', '\n'], "")
}

/// What a terminal shows after a stream, with scrollback: the rows of the live screen, and the history above them.
/// Rows are kept and not joined, because a test asserts that no row of an elevated command is left on the screen.
pub struct Rendered {
    visible: Vec<String>,
    history: Vec<String>,
}

impl Rendered {
    /// The rows of the live screen, trailing blanks trimmed.
    pub fn rows(&self) -> &[String] {
        &self.visible
    }

    /// The live screen as rows joined by `\n`.
    pub fn visible(&self) -> String {
        self.visible.join("\n")
    }

    /// The scrollback, oldest row first, and then the live screen, as rows joined by `\n`.
    pub fn history(&self) -> String {
        self.history.join("\n")
    }
}

/// [`rendered_at`] on the 120x30 terminal [`screen_text`] uses.
pub fn rendered(stream: &[u8], scrollback: usize) -> Rendered {
    rendered_at(stream, 30, 120, scrollback)
}

/// The terminal of `rows`x`cols` with `scrollback` rows of history, after `stream`, which a client received for a
/// session with a terminal. The history is read by stepping the viewport from the oldest row to the live screen.
pub fn rendered_at(stream: &[u8], rows: u16, cols: u16, scrollback: usize) -> Rendered {
    let (rows_nz, cols_nz) = (
        std::num::NonZeroU16::new(rows).expect("a terminal has rows"),
        std::num::NonZeroU16::new(cols).expect("a terminal has columns"),
    );
    let mut terminal = vt100::Parser::new(rows_nz, cols_nz, scrollback);
    terminal.process(stream);
    let screen = terminal.screen_mut();
    let rows_of =
        |screen: &vt100::Screen| -> Vec<String> { screen.rows(0, cols).map(|row| row.trim_end().to_owned()).collect() };
    let held = screen.scrollback_len();
    // The line at the top of the viewport scrolled back by `back` is line `held - back` of the whole: history
    // first, then the live screen.
    let mut history = Vec::new();
    for back in (0..=held).rev() {
        screen.set_scrollback(back);
        history.push(rows_of(screen).swap_remove(0));
    }
    screen.set_scrollback(0);
    let visible = rows_of(screen);
    history.extend(visible.iter().skip(1).cloned());
    Rendered { visible, history }
}

// A client on a console of its own =====

/// A client run on a pseudoconsole of the test's own, so that it sees a console it can be resized on.
/// Read as text; the test never types, so nothing is sent to it.
pub struct ConsoleClient {
    console: ssh_broker::conpty::PtySession,
    output: Receiver<Vec<u8>>,
    transcript: Vec<u8>,
    reader: Option<std::thread::JoinHandle<()>>,
    diagnostics: Box<dyn Fn() -> String>,
}

impl ConsoleClient {
    /// Start `command` (its program and arguments only) on a `cols`x`rows` console.
    pub fn start(command: &Command, cols: u16, rows: u16, diagnostics: impl Fn() -> String + 'static) -> ConsoleClient {
        let program = command.get_program().to_string_lossy().into_owned();
        let args: Vec<String> = std::iter::once(program)
            .chain(command.get_args().map(|arg| arg.to_string_lossy().into_owned()))
            .collect();
        let console = ssh_broker::conpty::PtySession::spawn(
            &ssh_broker::cmdline::join_args(&args),
            cols,
            rows,
            None,
            None,
            None,
            &[],
        )
        .expect("start the client on a pseudoconsole");
        let out_read = console.out_read_raw();
        let (chunks, output) = channel();
        let reader = std::thread::Builder::new()
            .name("console-reader".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    let n = ssh_broker::conpty::read_handle(out_read, &mut buf);
                    if n == 0 || chunks.send(buf[..n].to_vec()).is_err() {
                        return;
                    }
                }
            })
            .expect("start the console reader");
        ConsoleClient {
            console,
            output,
            transcript: Vec::new(),
            reader: Some(reader),
            diagnostics: Box::new(diagnostics),
        }
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.transcript).into_owned()
    }

    fn fail(&self, what: &str) -> ! {
        panic!("{what}; the console showed:\n{}\n{}", self.text(), (self.diagnostics)())
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        self.console.resize(cols, rows).expect("resize the client's console");
    }

    /// Read until the console has shown `needle`. The wait is on the client producing output, bounded by
    /// [`SILENCE_BOUND`] of silence.
    pub fn read_until(&mut self, needle: &str) {
        while !self.text().contains(needle) {
            let received = self.output.recv_timeout(SILENCE_BOUND); // sleep-ok: failure bound on the client's output, an external event that may never come; expiry fails the test and is not read as state
            match received {
                Ok(chunk) => self.transcript.extend_from_slice(&chunk),
                Err(RecvTimeoutError::Disconnected) => {
                    self.fail(&format!("the client ended before the console showed {needle:?}"))
                }
                Err(RecvTimeoutError::Timeout) => self.fail(&format!(
                    "the console was silent for {SILENCE_BOUND:?} while the test waited for {needle:?}"
                )),
            }
        }
    }

    /// Wait for the client to end and return its exit code.
    pub fn finish(self) -> i32 {
        self.console.wait().expect("wait for the client")
    }
}

impl Drop for ConsoleClient {
    fn drop(&mut self) {
        // The client and what it started end with the test, also when it failed. Closing the
        // pseudoconsole then ends the output, and the reader is joined before the handle it reads
        // is closed with the session.
        let _ = self.console.job().kill_tree();
        self.console.close_pty();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

// Running a client to its end =====

/// What a client left: its exit code (`None`: it did not end within the bound and was ended), and what it
/// wrote to stdout and stderr.
pub struct Outcome {
    pub code: Option<u32>,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

static RUNS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Run `command` with its output in files under `scratch`; stdin is null, or an open pipe dropped when the
/// client has ended (`hold_stdin`: a PTY session needs one). The wait is bounded by `CHILD_EXIT_BOUND`:
/// the client is an external process that may never end, and expiry is recorded, not read as state.
pub fn run_client(mut command: Command, hold_stdin: bool, scratch: &Path) -> Outcome {
    use std::os::windows::io::AsRawHandle as _;
    let n = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out_path = scratch.join(format!("client-{}-{n}.out", std::process::id()));
    let err_path = scratch.join(format!("client-{}-{n}.err", std::process::id()));
    command
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::fs::File::create(&out_path).unwrap())
        .stderr(std::fs::File::create(&err_path).unwrap())
        .stdin(if hold_stdin { Stdio::piped() } else { Stdio::null() });
    let mut child = command.spawn().expect("the client did not start");
    let handle = windows::Win32::Foundation::HANDLE(child.as_raw_handle());
    let pid = child.id();
    // A client that does not end is asked, before it is ended, what sshd logged for the connections it and its
    // children (scp's ssh) hold.
    let sshd_said = || {
        let mut pids = vec![pid];
        pids.extend(
            crate::process_list::descendants(handle, pid)
                .members
                .iter()
                .map(|member| member.pid),
        );
        sshd_log_of_clients(&pids) + &hang_report(&pids)
    };
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::bounded_wait::wait_for_exit_reporting(
            handle,
            pid,
            "the client",
            crate::bounded_wait::CHILD_EXIT_BOUND,
            &[],
            &sshd_said,
        )
    }));
    let code = ended.ok();
    if code.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    drop(child.stdin.take());
    let stdout = std::fs::read(&out_path).unwrap_or_default();
    let stderr = String::from_utf8_lossy(&std::fs::read(&err_path).unwrap_or_default()).into_owned();
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(&err_path);
    Outcome { code, stdout, stderr }
}

/// The proof `set_default_shell_under` takes, for a rig that replaces a shell it set up itself: there is no previous
/// shell to carry.
pub fn no_shell_to_carry() -> Handover {
    Handover::nothing_to_carry(&SshdShell::none()).expect("no shell has nothing to carry")
}

/// Make `shell` sshd's `DefaultShell` the way stock sshd has it: no command option, no arguments, no escape
/// flag (sshd then escapes). Machine-wide registry: CI only.
pub fn set_stock_shell(shell: &Path) {
    const KEY: &str = r"HKLM\SOFTWARE\OpenSSH";
    let (ok, text) = run(
        "reg",
        &[
            "add",
            KEY,
            "/v",
            "DefaultShell",
            "/t",
            "REG_SZ",
            "/d",
            shell.to_str().unwrap(),
            "/f",
        ],
    );
    assert!(ok, "reg add DefaultShell: {text}");
    for name in [
        "DefaultShellCommandOption",
        "DefaultShellArguments",
        "DefaultShellEscapeArguments",
    ] {
        let _ = run("reg", &["delete", KEY, "/v", name, "/f"]);
    }
}
