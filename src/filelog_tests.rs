//! Tests for the file log sink.
use super::*;
use crate::acl::{self, DirHandle, Sid};
use crate::socket_loc::SocketLocation;
use crate::test_support::TempProfile;
use std::os::windows::process::CommandExt;

/// The log of `user` in the folder `loc`, made if it is missing: the walk the shim and the agent make,
/// then the log in its `logs` folder.
fn open_for_location(loc: &SocketLocation, user: &Sid, prefix: &str) -> anyhow::Result<impl std::io::Write + use<>> {
    let folders = crate::userdir::open_socket_dir(loc, user)?;
    open_in(&folders.logs?, prefix)
}

/// `CREATE_NO_WINDOW`: a child console process gets no console window.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// `dir` (made if it is missing) as the folder a log is opened in.
fn folder(dir: &std::path::Path) -> DirHandle {
    std::fs::create_dir_all(dir).unwrap();
    acl::open_root(dir).unwrap()
}

/// A directory that refuses new files, removed (deny ACE lifted first) when dropped.
struct WriteDeniedDir(std::path::PathBuf);

impl WriteDeniedDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sb-logdeny-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // DENY beats the runner's admin ALLOW, so this holds for an elevated test process too.
        let status = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/deny", "*S-1-1-0:(OI)(CI)(WD)"])
            .status()
            .expect("run icacls");
        assert!(status.success(), "icacls /deny should succeed");
        Self(dir)
    }
}

impl Drop for WriteDeniedDir {
    fn drop(&mut self) {
        let _ = std::process::Command::new("icacls")
            .arg(&self.0)
            .args(["/remove:d", "*S-1-1-0"])
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A log directory the user cannot write must disable logging, not abort the shim (a panic exits
/// 101 before the fail-open path runs), and the error must name the folder.
#[test]
fn file_logging_is_disabled_not_fatal_when_the_log_directory_is_unwritable() {
    let dir = WriteDeniedDir::new("unwritable");
    let err = open_in(&folder(&dir.0), "shim.log")
        .err()
        .expect("an unwritable folder yields no sink");
    assert!(format!("{err:#}").contains(&dir.0.display().to_string()), "{err:#}");
}

#[test]
fn file_logging_is_enabled_for_a_writable_log_directory() {
    let dir = std::env::temp_dir().join(format!("sb-logok-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let sink = open_in(&folder(&dir), "shim.log");

    assert!(sink.is_ok(), "a writable log directory must yield a sink");
    drop(sink);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_logging_names_the_prefix() {
    let dir = std::env::temp_dir().join(format!("sb-logprefix-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let sink = open_in(&folder(&dir), "agent.log");

    assert!(sink.is_ok());
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().any(|n| n.starts_with("agent.log")) && !names.iter().any(|n| n.starts_with("shim.log")),
        "the agent and the shim must not share a file: {names:?}"
    );
    drop(sink);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_subscriber_that_is_already_installed_is_reported_not_ignored() {
    // Whoever got there first owns the process's logging; ours would go nowhere, so the caller
    // must be told. Install one here so the outcome does not depend on which test ran first.
    let _ = tracing_subscriber::fmt().with_writer(std::io::sink).try_init();
    let dir = std::env::temp_dir().join(format!("sb-logtwice-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let err = init_in(&folder(&dir), "shim.log").expect_err("a second subscriber cannot be installed");

    assert!(format!("{err:#}").contains("already"), "{err:#}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn logging_for_a_user_goes_into_a_folder_that_is_exactly_theirs() {
    let profile = TempProfile::new("log-acl");
    let loc = profile.location();
    let me = Sid::current_user().unwrap();

    let sink = open_for_location(&loc, &me, "shim.log");

    assert!(sink.is_ok());
    assert!(loc.logs_dir().is_dir());
    assert!(acl::verify_file_acl(&loc.logs_dir(), &me, crate::socket_loc::Integrity::Medium).unwrap());
    assert!(
        std::fs::read_dir(loc.logs_dir()).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("shim.log")),
        "the log file is in the user's own folder"
    );
    // The files made there carry exactly the same three grantees, so the shim's log is private
    // to the user instead of being readable by whoever the profile's parent grants.
    let file = std::fs::read_dir(loc.logs_dir())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(acl::verify_file_acl(&file, &me, crate::socket_loc::Integrity::Medium).unwrap());
    drop(sink);
}

#[test]
fn logging_is_off_not_fatal_when_there_is_no_profile_and_the_error_says_why() {
    let profile = TempProfile::new("log-noprofile");
    std::fs::remove_dir_all(profile.0.join("AppData")).unwrap();
    let me = Sid::current_user().unwrap();

    let err = open_for_location(&profile.location(), &me, "shim.log")
        .err()
        .expect("no profile, no log");

    assert!(format!("{err:#}").contains("ssh-broker"), "names the folder: {err:#}");
}

#[test]
fn a_private_folder_that_is_not_the_users_is_the_reason_logging_is_off() {
    // A folder that is a link cannot be adopted; the cause reaches the caller instead of None.
    let profile = TempProfile::new("log-link");
    let loc = profile.location();
    let elsewhere = profile.0.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(loc.dir())
        .arg(&elsewhere)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .unwrap();
    assert!(status.success(), "control: the junction was made");
    let me = Sid::current_user().unwrap();

    let err = open_for_location(&loc, &me, "shim.log")
        .err()
        .expect("a junction is refused");

    assert!(
        format!("{err:#}").contains("cannot be used as the private folder"),
        "{err:#}"
    );
}

/// The private folder (or its `logs`) of a stand-in profile, made and then given to Everyone too.
fn widened(tag: &str, logs_only: bool) -> (TempProfile, SocketLocation) {
    let profile = TempProfile::new(tag);
    let loc = profile.location();
    crate::userdir::ensure_socket_dir(&loc, &Sid::current_user().unwrap()).unwrap();
    let folder = if logs_only {
        loc.logs_dir()
    } else {
        loc.dir().to_path_buf()
    };
    crate::test_support::widen(&folder);
    (profile, loc)
}

#[test]
fn a_refused_private_folder_is_said_to_be_the_reason_there_is_no_log() {
    let (_profile, loc) = widened("log-wide-dir", false);

    let no_log = open_for_location(&loc, &Sid::current_user().unwrap(), "shim.log")
        .err()
        .expect("a widened folder");

    assert!(no_log.root_cause().is::<acl::Refused>(), "{no_log:#}");
    assert!(
        format!("{no_log:#}").contains(&loc.dir().display().to_string()),
        "{no_log:#}"
    );
}

#[test]
fn a_refused_logs_folder_alone_costs_the_log() {
    let (_profile, loc) = widened("log-wide-logs", true);

    let no_log = open_for_location(&loc, &Sid::current_user().unwrap(), "shim.log")
        .err()
        .expect("a widened logs folder");

    assert!(no_log.root_cause().is::<acl::Refused>(), "{no_log:#}");
    assert!(
        format!("{no_log:#}").contains(&loc.logs_dir().display().to_string()),
        "{no_log:#}"
    );
}

// A link above the log -----------------------------------------------------------------------

use crate::test_support::{junction, tree_state};
use std::io::Write;

/// Reproduces the by-path creation of the log: the folder outside is a correct private folder, so
/// every check passes, and the log is created and written there. Fails until the log is opened
/// under the folder's handle.
#[test]
fn the_log_is_not_created_outside_the_profile_when_a_directory_above_the_folder_is_a_junction() {
    let me = Sid::current_user().unwrap();
    let profile = TempProfile::new("lg");
    let outside = TempProfile::new("lg-out");
    crate::userdir::ensure_socket_dir(&outside.location(), &me).unwrap();
    let before = tree_state(&outside.0);
    let local = profile.0.join(r"AppData\Local");
    std::fs::remove_dir_all(&local).unwrap();
    junction(&local, &outside.0.join(r"AppData\Local"));

    let result = open_for_location(&profile.location(), &me, "shim.log");

    let refused = result.is_err();
    if let Ok(mut log) = result {
        log.write_all(b"a line\n").unwrap();
    }
    assert_eq!(
        tree_state(&outside.0),
        before,
        "a log file was made outside the profile"
    );
    assert!(refused, "a junction above the folder must be refused");
}

/// Reproduces the append through a link in the logs folder: the folder is the user's own and right,
/// and the log file's name is a symlink to a file elsewhere. Fails until the log file is opened
/// without following a link.
#[test]
fn the_log_does_not_append_to_a_file_that_a_symlink_in_the_logs_folder_points_to() {
    let me = Sid::current_user().unwrap();
    let profile = TempProfile::new("lg-sym");
    let loc = profile.location();
    // The first open makes the file; its name is today's, so the link can take exactly that name.
    drop(open_for_location(&loc, &me, "shim.log").unwrap());
    let name = std::fs::read_dir(loc.logs_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("shim.log"))
        .expect("the first open made the log file");
    let victim = profile.0.join("victim.txt");
    std::fs::write(&victim, "keep").unwrap();
    std::fs::remove_file(&name).unwrap();
    std::os::windows::fs::symlink_file(&victim, &name)
        .unwrap_or_else(|e| panic!("file symlink: {e} (needs Developer Mode or the symlink privilege)"));

    let result = open_for_location(&loc, &me, "shim.log");

    if let Ok(mut log) = result {
        log.write_all(b"a line\n").unwrap();
    }
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
}

// The process's log, in a child process -----------------------------------------------------

// Installing a log is once per process, so each test runs its child half in a process of its own. A
// child half is not a test of its own: it is `ignore`d, runs only when its parent asks for it by name,
// and ends by `std::process::exit` with [`CHILD_EXIT_CODE`].

/// Set by [`run_child`], so a child half run by hand says what it is instead of exiting the harness.
const CHILD: &str = "SSH_BROKER_FILELOG_CHILD";
/// Distinct from the test harness's exit codes, so the parent knows the child reached its own exit.
const CHILD_EXIT_CODE: i32 = 42;

/// Run the child half `name` of this module with `env`, and return what it printed once it has
/// reached its own exit.
fn run_child(name: &str, env: &[(&str, &std::ffi::OsStr)]) -> std::process::Output {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("filelog::filelog_tests::{name}"),
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .envs(env.iter().copied())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(CHILD_EXIT_CODE),
        "the child did not reach its exit: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Refuse to run unless [`run_child`] started this process.
fn as_child() {
    assert!(
        std::env::var_os(CHILD).is_some(),
        "this is a child half; a test of this module starts it"
    );
}

/// The folder the child half of [`a_line_logged_just_before_the_process_exits_is_in_the_file`] logs into.
const EXIT_CHILD_DIR: &str = "SSH_BROKER_FILELOG_EXIT_TEST_DIR";
const LAST_LINE: &str = "the last line before the exit";

#[test]
#[ignore = "child half of a_line_logged_just_before_the_process_exits_is_in_the_file"]
fn child_logs_a_line_and_exits() {
    as_child();
    let dir = std::env::var_os(EXIT_CHILD_DIR).unwrap();
    init_in(&folder(std::path::Path::new(&dir)), "exit.log").unwrap();
    tracing::info!("{LAST_LINE}");
    std::process::exit(CHILD_EXIT_CODE)
}

/// The agent and the shim end by `std::process::exit` from wherever they are, so the line logged just
/// before it, often the reason for the exit, must already be in the file.
#[test]
fn a_line_logged_just_before_the_process_exits_is_in_the_file() {
    let dir = crate::test_support::Scratch::new();

    run_child("child_logs_a_line_and_exits", &[(EXIT_CHILD_DIR, dir.0.as_os_str())]);

    let logged: String = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("exit.log"))
        .map(|p| std::fs::read_to_string(p).unwrap())
        .collect();
    assert!(logged.contains(LAST_LINE), "the file holds: {logged:?}");
}

thread_local! {
    /// Whether [`ThreadMark`] was written to on this thread.
    static WRITTEN_HERE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A log that marks the thread it is written on.
struct ThreadMark;

impl Write for ThreadMark {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        WRITTEN_HERE.set(true);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
#[ignore = "child half of a_line_is_written_on_the_logging_thread_before_the_logging_call_returns"]
fn child_logs_into_a_log_that_marks_its_thread() {
    as_child();
    install(ThreadMark).unwrap();
    tracing::info!("a line");
    assert!(
        WRITTEN_HERE.get(),
        "the line was not written on this thread by the time info! returned"
    );
    std::process::exit(CHILD_EXIT_CODE)
}

/// What makes a line logged just before an exit safe: it is written on the logging thread, before
/// the call returns, so no queue is left for the exit to lose.
#[test]
fn a_line_is_written_on_the_logging_thread_before_the_logging_call_returns() {
    run_child("child_logs_into_a_log_that_marks_its_thread", &[]);
}

/// A log whose every write fails.
struct Failing;

impl Write for Failing {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("the disk is full"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("the disk is full"))
    }
}

#[test]
#[ignore = "child half of a_failed_write_to_the_log_puts_nothing_on_stderr"]
fn child_logs_into_a_failing_log() {
    as_child();
    install(Failing).unwrap();
    tracing::info!("a line");
    std::process::exit(CHILD_EXIT_CODE)
}

/// The shim's stderr is the user's PTY, so a log that cannot be written must not say so there.
#[test]
fn a_failed_write_to_the_log_puts_nothing_on_stderr() {
    let out = run_child("child_logs_into_a_failing_log", &[]);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("[tracing-subscriber]"), "stderr: {stderr:?}");
}

/// A log whose first write panics; later writes are counted.
struct PanicsOnce(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Write for PanicsOnce {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            panic!("the first write panics");
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
#[ignore = "child half of a_panic_inside_a_write_leaves_the_log_working"]
fn child_logs_after_a_write_panicked() {
    as_child();
    let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    install(PanicsOnce(std::sync::Arc::clone(&writes))).unwrap();
    let first = std::thread::spawn(|| tracing::info!("the line whose write panics")).join();
    assert!(first.is_err(), "control: the first write panicked");

    tracing::info!("the next line");

    assert_eq!(
        writes.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the next line was written"
    );
    std::process::exit(CHILD_EXIT_CODE)
}

/// A panic inside one write must not take logging, and with it every thread that logs, down for
/// the rest of the process.
#[test]
fn a_panic_inside_a_write_leaves_the_log_working() {
    run_child("child_logs_after_a_write_panicked", &[]);
}
