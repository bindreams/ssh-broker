use super::*;
use crate::acl;
use crate::test_support::{FILE_READ_EXECUTE, Said, aces, recording, silent};
use std::sync::atomic::{AtomicUsize, Ordering};

/// A not-yet-created base directory under the temp dir that is removed on drop.
struct TempBase(PathBuf);

impl TempBase {
    fn new(tag: &str) -> TempBase {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        TempBase(std::env::temp_dir().join(format!("ssh-broker-layout-{tag}-{}-{n}", std::process::id())))
    }
    fn layout(&self) -> Layout {
        Layout { base: self.0.clone() }
    }
    /// An existing plain directory, which `ensure_base` would refuse.
    fn existing(tag: &str) -> TempBase {
        let base = TempBase::new(tag);
        std::fs::create_dir_all(&base.0).unwrap();
        base
    }
}

#[test]
fn the_sshd_step_s_report_is_in_the_install_directory() {
    let layout = Layout::production();
    assert_eq!(
        layout.install_sshd_report_path(),
        Path::new(super::super::BASE_DIR).join("install-sshd.log")
    );
}

/// [`ensure_base`], then [`prepare_in`]: what `install` does.
fn prepare(
    layout: &Layout,
    current_exe: &Path,
    stop_agents: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<PathBuf> {
    let base = ensure_base(layout)?;
    prepare_in(&base, current_exe, &mut silent, stop_agents)
}

/// What `prepare_in` says over `layout`, `source` and a stop that does nothing.
fn said_by_prepare_in(layout: &Layout, source: &Path) -> Said {
    let said = std::cell::RefCell::new(Vec::new());
    prepare_in(&forged(layout), source, &mut recording(&said), || Ok(())).unwrap();
    said.into_inner()
}

impl Drop for TempBase {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A witness for a directory that was never checked, so the code behind it can run without
/// elevation. Only these tests can build one: the field is private to `layout`.
fn forged(layout: &Layout) -> TrustedBase<'_> {
    TrustedBase { layout }
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// The trust gate ------------------------------------------------------------------------

#[test]
fn ensure_base_writes_nothing_into_a_hostile_preexisting_base() {
    let base = TempBase::existing("hostile");
    std::fs::write(base.0.join("planted.txt"), "x").unwrap();

    let err = format!("{:#}", ensure_base(&base.layout()).expect_err("hostile base"));

    assert!(err.contains(&base.0.display().to_string()), "{err}");
    assert_eq!(names_in(&base.0), ["planted.txt"], "ensure_base must not write into it");
}

#[test]
fn check_base_gives_the_reason_for_an_untrusted_directory() {
    let base = TempBase::existing("check");

    let layout = base.layout();

    let reason = check_base(&layout).expect_err("a default directory is untrusted");

    // A directory under the temp dir inherits its ACL, whoever owns it (the user, or
    // Administrators for an elevated one), so the ACL clause is the reason in either case. Every
    // reason mentions an owner, so that word alone would prove nothing.
    assert!(reason.contains("its ACL is not the hardened one"), "{reason}");
    assert!(names_in(&base.0).is_empty(), "check_base only reads");
}

#[test]
fn check_base_reports_a_missing_directory_as_a_reason_not_a_panic() {
    let base = TempBase::new("check-missing");

    let reason = check_base(&base.layout()).expect_err("a missing directory is untrusted");

    assert!(reason.contains(&base.0.display().to_string()), "{reason}");
    assert!(!base.0.exists(), "check_base must not create it");
}

#[test]
fn trusted_base_gate_does_not_run_the_action_on_an_untrusted_base() {
    let layout = TempBase::new("gate").layout();
    let ran = std::cell::Cell::new(false);
    let run = |base: &TrustedBase<'_>| {
        ran.set(true);
        Ok(base.layout().base.clone())
    };

    let untrusted: BaseCheck<'_> = Err("planted by someone".into());
    let err = format!("{:#}", run_if_trusted_base(&untrusted, run).unwrap_err());
    assert!(err.contains("install dir untrusted"), "{err}");
    assert!(err.contains("planted by someone"), "the reason must survive: {err}");
    assert!(!ran.get(), "the action must not run");

    assert_eq!(run_if_trusted_base(&Ok(forged(&layout)), run).unwrap(), layout.base);
    assert!(ran.get());
}

// The install sequence ----------------------------------------------------------------------

/// A stand-in for the running exe: any file, since `prepare` only copies it.
fn new_exe(base: &TempBase, bytes: &str) -> PathBuf {
    let path = base.0.join("new-build.exe");
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn prepare_refuses_a_hostile_base_before_it_reads_or_stops_anything() {
    let base = TempBase::existing("prepare-hostile");
    std::fs::write(base.0.join("planted.txt"), "x").unwrap();
    let stopped = std::cell::Cell::new(false);

    let err = format!(
        "{:#}",
        prepare(&base.layout(), &std::env::current_exe().unwrap(), || {
            stopped.set(true);
            Ok(())
        })
        .expect_err("hostile base")
    );

    assert!(err.contains("cannot be trusted"), "{err}");
    assert_eq!(names_in(&base.0), ["planted.txt"], "nothing may be written into it");
    assert!(!stopped.get(), "no agent is stopped on the word of an untrusted base");
}

#[test]
fn prepare_in_stops_the_agents_before_it_replaces_a_changed_exe() {
    // A newer build over an installed one. Every running agent holds the old exe open, so without
    // the stop the copy fails and the old exe stays under the new task.
    let base = TempBase::existing("prepare-update");
    std::fs::write(base.0.join("ssh-broker.exe"), "old build").unwrap();
    let source = new_exe(&base, "new build");
    let layout = base.layout();
    let seen = std::cell::RefCell::new(None);

    let exe = prepare_in(&forged(&layout), &source, &mut silent, || {
        *seen.borrow_mut() = Some(std::fs::read_to_string(layout.canonical_exe()).unwrap());
        Ok(())
    })
    .unwrap();

    assert_eq!(
        seen.borrow().as_deref(),
        Some("old build"),
        "agents were stopped while the old exe was still in place"
    );
    assert_eq!(std::fs::read_to_string(exe).unwrap(), "new build");
}

#[test]
fn prepare_in_does_not_stop_agents_when_the_exe_is_unchanged() {
    // Re-running `install` with the build that is installed.
    let base = TempBase::existing("prepare-same");
    std::fs::write(base.0.join("ssh-broker.exe"), "same build").unwrap();
    let source = new_exe(&base, "same build");
    let layout = base.layout();

    prepare_in(&forged(&layout), &source, &mut silent, || {
        panic!("the exe is not replaced, so no agent needs to leave")
    })
    .unwrap();
}

#[test]
fn prepare_in_says_the_agents_are_stopped_before_it_stops_them_and_only_when_it_replaces_an_exe() {
    let base = TempBase::existing("prepare-says-stop");
    std::fs::write(base.0.join("ssh-broker.exe"), "old build").unwrap();
    let source = new_exe(&base, "new build");
    let layout = base.layout();
    let said = std::cell::RefCell::new(Vec::new());

    prepare_in(&forged(&layout), &source, &mut recording(&said), || {
        assert_eq!(said.borrow().len(), 1, "the line comes before the stop");
        Ok(())
    })
    .unwrap();

    let said = said.into_inner();
    assert_eq!(
        said,
        [(
            Stream::Out,
            "Stopping the running agents; their SSH sessions end...".to_owned()
        )]
    );
}

#[test]
fn a_step_that_does_not_happen_says_nothing_when_the_exe_is_unchanged_or_new() {
    let same = TempBase::existing("prepare-says-same");
    std::fs::write(same.0.join("ssh-broker.exe"), "same build").unwrap();
    let source = new_exe(&same, "same build");
    assert_eq!(said_by_prepare_in(&same.layout(), &source), []);

    // A first install: no exe is installed, so no agent holds it.
    let first = TempBase::existing("prepare-says-first");
    let source = new_exe(&first, "new build");
    assert_eq!(said_by_prepare_in(&first.layout(), &source), []);
}

#[test]
fn prepare_in_changes_nothing_when_agents_cannot_be_stopped_for_an_update() {
    let base = TempBase::existing("prepare-update-stuck");
    std::fs::write(base.0.join("ssh-broker.exe"), "old build").unwrap();
    let source = new_exe(&base, "new build");
    let layout = base.layout();

    let err = format!(
        "{:#}",
        prepare_in(&forged(&layout), &source, &mut silent, || anyhow::bail!(
            "access denied"
        ))
        .unwrap_err()
    );

    assert!(err.contains("access denied"), "{err}");
    assert_eq!(std::fs::read_to_string(layout.canonical_exe()).unwrap(), "old build");
}

#[test]
fn prepare_in_fails_when_the_exe_is_still_in_use_after_the_stop() {
    // An agent started by hand (`ssh-broker agent`) is not a task instance, so the stop misses it
    // and it keeps the exe open. `install` must not report `ok` with the old exe under the new tasks.
    use std::os::windows::fs::OpenOptionsExt;
    let base = TempBase::existing("prepare-held");
    std::fs::write(base.0.join("ssh-broker.exe"), "old build").unwrap();
    let source = new_exe(&base, "new build");
    let layout = base.layout();
    // Exclusive: no sharing, so the copy over it fails as it does over a running exe.
    let _held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(layout.canonical_exe())
        .unwrap();

    let err = format!(
        "{:#}",
        prepare_in(&forged(&layout), &source, &mut silent, || Ok(())).unwrap_err()
    );

    assert!(err.contains("in use"), "{err}");
    assert!(err.contains("started by hand"), "{err}");
    assert!(err.contains("ssh-broker.exe"), "{err}");
}

#[test]
fn an_exe_in_use_is_blamed_on_every_possible_holder_and_the_message_says_how_to_find_them() {
    // The exe is sshd's DefaultShell, so the shim of any open SSH session holds it as well as a
    // hand-started agent does, and so does a run of the sshd step's task that began after this
    // install's wait for an earlier step (one that began before it, it waited for); naming only the
    // agent sends the administrator looking for a process that may not exist.
    let msg = copy_failure(
        Path::new(r"C:\x\ssh-broker.exe"),
        &std::io::Error::from_raw_os_error(32),
    );
    assert!(msg.contains("started by hand"), "{msg}");
    assert!(msg.contains("SSH session"), "{msg}");
    assert!(msg.contains("a run of the task ssh-broker-install-sshd"), "{msg}");
    // A late run of this version changes nothing; a step an earlier version left running may be restarting sshd.
    assert!(
        msg.contains("began after this install waited for an earlier sshd step changes nothing and ends by itself"),
        "{msg}"
    );
    assert!(
        msg.contains(
            "a sshd step that an earlier version left running may still be restarting sshd: wait for it to end as \
             the README's Upgrading section says"
        ),
        "{msg}"
    );
    assert!(msg.contains("tasklist"), "how to find the holders: {msg}");
    assert!(msg.contains("run install again"), "{msg}");
}

#[test]
fn a_copy_stopped_by_a_sharing_violation_is_called_in_use() {
    for code in [32, 1224] {
        let msg = copy_failure(
            Path::new(r"C:\x\ssh-broker.exe"),
            &std::io::Error::from_raw_os_error(code),
        );
        assert!(msg.contains("in use"), "{msg}");
        assert!(msg.contains("started by hand"), "{msg}");
        assert!(msg.contains(&format!("os error {code}")), "{msg}");
    }
}

#[test]
fn a_copy_that_failed_for_another_reason_is_reported_by_its_error_not_as_in_use() {
    // 5: access denied; 112: disk full.
    for code in [5, 112] {
        let msg = copy_failure(
            Path::new(r"C:\x\ssh-broker.exe"),
            &std::io::Error::from_raw_os_error(code),
        );
        assert!(!msg.contains("in use"), "{msg}");
        assert!(!msg.contains("started by hand"), "{msg}");
        assert!(!msg.contains("SSH session"), "{msg}");
        assert!(msg.contains(&format!("os error {code}")), "{msg}");
        assert!(msg.contains("ssh-broker.exe"), "{msg}");
    }
}

#[test]
fn prepare_in_reports_a_failed_copy_by_its_cause() {
    // The destination is a directory: the copy fails, but not because anything holds it open.
    let base = TempBase::existing("prepare-copy-fails");
    let source = new_exe(&base, "new build");
    let layout = base.layout();
    std::fs::create_dir(layout.canonical_exe()).unwrap();

    let err = format!(
        "{:#}",
        prepare_in(&forged(&layout), &source, &mut silent, || Ok(())).unwrap_err()
    );

    assert!(err.contains("ssh-broker.exe"), "{err}");
    assert!(err.contains("os error"), "{err}");
    assert!(!err.contains("in use"), "{err}");
}

#[test]
fn prepare_in_does_not_stop_agents_when_no_exe_is_installed() {
    let base = TempBase::existing("prepare-clean");
    let source = new_exe(&base, "new build");
    let layout = base.layout();

    prepare_in(&forged(&layout), &source, &mut silent, || {
        panic!("there is no installed exe, so no agent holds it")
    })
    .unwrap();
}

/// Elevated (CI only): `prepare` creates the base.
#[test]
fn populate_builds_a_verified_layout() {
    let base = TempBase::new("populate");
    let layout = base.layout();

    let exe = prepare(&layout, &std::env::current_exe().unwrap(), || Ok(())).unwrap();

    assert_eq!(exe, layout.canonical_exe());
    assert!(exe.is_file());
    assert!(acl::verify_install_dir_acl(&layout.base).unwrap());
    assert_eq!(
        names_in(&layout.base),
        ["ssh-broker.exe"],
        "nothing else lives in the install dir"
    );
}

// Rows of the doctor report ---------------------------------------------------------------

#[test]
fn install_dir_row_carries_the_reason_the_directory_is_untrusted() {
    let base = TempBase::new("row");
    let layout = base.layout();

    let bad = install_dir_row(&Err("its owner is X, not the Administrators group".into()));
    assert!(!bad.pass);
    assert_eq!(bad.detail, "its owner is X, not the Administrators group");

    let good = install_dir_row(&Ok(forged(&layout)));
    assert!(good.pass);
    assert_eq!(good.detail, layout.base.display().to_string());
}

// Reading a DACL by SID -------------------------------------------------------------------

#[test]
fn aces_reads_an_sddl_dacl() {
    assert_eq!(
        aces("D:AI(A;OICIID;FA;;;SY)(A;OICIID;FRFX;;;BA)(A;;0x1200a9;;;BU)"),
        [
            ("A", "OICIID", crate::test_support::FILE_ALL, "SY"),
            ("A", "OICIID", FILE_READ_EXECUTE, "BA"),
            ("A", "", FILE_READ_EXECUTE, "BU"),
        ]
    );
}

/// `canonical_exe` is the path the cfg-free pins (`sshd_reads_the_flag_for_the_path_install_registers`)
/// assert on, so it must be the one `install` installs to and registers.
#[test]
fn the_production_layout_installs_the_exe_that_the_cfg_free_pins_assert_on() {
    assert_eq!(Layout::production().canonical_exe(), crate::provision::canonical_exe());
}

/// The lock file is the one 0.1.0 takes, so that a 0.1.0 `apply` or `auto-login` and this build's `install` exclude
/// each other on a machine that is being upgraded.
#[test]
fn the_lock_file_keeps_the_name_the_released_build_takes() {
    let path = Layout::production().install_lock_path();
    assert_eq!(path.file_name().and_then(|name| name.to_str()), Some("apply.lock"));
    assert_eq!(path.parent(), Layout::production().canonical_exe().parent());
}
