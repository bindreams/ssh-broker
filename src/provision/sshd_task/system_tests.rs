//! Host tests for the step file read and written through the handle that holds its lock, on a file in a temp
//! directory. Making it private to SYSTEM and Administrators needs an elevated administrator, and is reached by
//! `tests/sshd_config_windows.rs`, which CI runs.
use super::*;
use crate::provision::sshd_task::KeptError;
use crate::test_support::{NamedCopy, TempProfile};
use std::time::UNIX_EPOCH;

const OURS: Generation = Generation::from_u128(0xaa);

fn full() -> StepFile {
    StepFile {
        ticket: Some(Generation::from_u128(0xaa)),
        record: Some(StepProcess::new(4242, UNIX_EPOCH).unwrap()),
    }
}

/// As `install` first makes it, the file is empty; each write replaces the whole text in place (every state has the
/// same length), and the next holder reads what the last one wrote.
#[test]
fn the_step_file_is_read_back_through_its_lock_as_it_was_last_written() {
    let dir = TempProfile::new("step-file");
    let (_, path, error) = task_in(&dir.0);
    std::fs::write(&path, "").unwrap();

    let mut held = LockedStepFile::existing(&path, &error)
        .unwrap()
        .expect("the file is there");
    assert_eq!(held.read().unwrap(), StepFile::default());
    held.write(&full()).unwrap();
    assert_eq!(held.read().unwrap(), full());
    held.write(&StepFile::default()).unwrap();
    drop(held);

    let mut next = LockedStepFile::existing(&path, &error)
        .unwrap()
        .expect("the file is there");
    assert_eq!(next.read().unwrap(), StepFile::default());
    drop(next);
    assert_eq!(
        std::fs::read(&path).unwrap().len(),
        crate::provision::sshd_task::step_file::LEN
    );
}

/// Only `install`'s side, where every later `install` reads the file first, says how to remove a file that does not
/// parse; the verb's says what the file holds.
#[test]
fn only_install_s_side_says_how_to_remove_a_step_file_that_does_not_parse() {
    let dir = TempProfile::new("step-file-bad");
    let (_, path, error) = task_in(&dir.0);
    std::fs::write(&path, "x").unwrap();

    let mut verb = LockedStepFile::existing(&path, &error)
        .unwrap()
        .expect("the file is there");
    let verb_err = format!("{:#}", verb.read().unwrap_err());
    drop(verb);
    assert!(verb_err.contains("which is not what the step file holds"), "{verb_err}");
    assert!(!verb_err.contains("Remove it"), "{verb_err}");

    let mut install = LockedStepFile::for_install(&path, &error, &mut || {}).unwrap();
    let install_err = format!("{:#}", install.read().unwrap_err());
    assert!(install_err.starts_with(&verb_err), "{install_err}");
    assert!(
        install_err.contains("Remove it once no `install-sshd` process runs"),
        "{install_err}"
    );
}

/// The verb never makes the file: without it there is no ticket to take.
#[test]
fn the_verb_finds_no_step_file_where_there_is_none_and_makes_none() {
    let dir = TempProfile::new("step-file-absent");
    let (_, path, error) = task_in(&dir.0);
    assert!(LockedStepFile::existing(&path, &error).unwrap().is_none());
    assert!(!path.exists());
}

/// The task in `dir`, whose exe is never run here.
fn task_in(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let layout = Layout { base: dir.to_owned() };
    (
        layout.install_sshd_report_path(),
        layout.install_sshd_step_path(),
        layout.install_sshd_error_path(),
    )
}

/// Once `install` wrote its ticket, the file must be there: its withdrawal and its wait never make a new one, which
/// would read as a ticket a run took.
#[test]
fn install_s_withdrawal_and_wait_find_a_step_file_that_is_gone_an_error_and_make_none() {
    let dir = TempProfile::new("step-file-gone");
    let (report, step, error) = task_in(&dir.0);
    let mut task = SystemTask {
        exe: Path::new("never-run.exe"),
        report: &report,
        step: &step,
        error: &error,
    };
    let no_lock = |e: WaitError| match e {
        WaitError::Lock(e) => e,
        held => panic!("nothing held the lock: {held:?}"),
    };
    let withdrawn = task
        .withdraw(OURS, &mut || panic!("nothing holds the lock"))
        .map(drop)
        .map_err(no_lock);
    let waited = task.wait(OURS).map(drop).map_err(no_lock);
    for result in [withdrawn, waited] {
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains(&format!("{} is not there", step.display())), "{err}");
    }
    assert!(!step.exists());
}

/// The process the wait is handed is said to run, and the wait returns only once it has exited.
#[test]
fn the_wait_for_a_recorded_process_says_it_runs_and_returns_once_it_has_exited() {
    let copy = NamedCopy::new("step-recorded");
    let mut child = copy.spawn(&[]);
    let started = Process::open(child.id()).unwrap().unwrap().started().unwrap();
    let recorded = StepProcess::new(child.id(), started).unwrap();
    // The child exits only once the wait's call that says it runs has closed its stdin.
    let mut stdin = child.stdin.take();
    let mut said = false;
    wait_until_gone(&recorded, &mut || {
        said = true;
        drop(stdin.take());
    })
    .unwrap();
    assert!(said, "the process was said to run");
    assert!(
        child.try_wait().unwrap().is_some(),
        "the process had exited when the wait returned"
    );
}

/// The record the verb writes of itself names this process to the wait, through the file's text.
#[test]
fn the_verb_s_record_of_itself_reads_back_as_this_process() {
    let text = StepFile {
        ticket: None,
        record: Some(this_process().unwrap()),
    }
    .render();
    let read = StepFile::parse(Path::new("install-sshd.step"), text.as_bytes())
        .unwrap()
        .record
        .expect("a record");
    let pid = std::process::id();
    assert_eq!(read.pid(), pid);
    assert_eq!(read.started(), Process::open(pid).unwrap().unwrap().started().unwrap());
}

/// The verb's error goes to nobody but the error file `install` made, which `install` quotes for its own generation:
/// each failure replaces what the file held, a shorter text after a longer one included.
#[test]
fn a_run_that_fails_keeps_its_error_whole_with_its_generation_and_the_next_failure_replaces_it() {
    let dir = TempProfile::new("step-error");
    let layout = Layout { base: dir.0.clone() };
    let (report, step, error) = task_in(&dir.0);
    std::fs::write(&error, "").unwrap();
    let fail = || run_sshd_step_in(&layout, OURS, |_| panic!("no step")).unwrap_err();

    std::fs::write(&step, "x").unwrap();
    let parse = fail();
    assert!(
        format!("{parse:#}").contains("which is not what the step file holds"),
        "{parse:#}"
    );
    assert_eq!(std::fs::read_to_string(&error).unwrap(), format!("{OURS} {parse:#}"));

    // The run takes the ticket, and cannot create its report where a folder is.
    let ticket = StepFile {
        ticket: Some(OURS),
        record: None,
    };
    std::fs::write(&step, ticket.render()).unwrap();
    std::fs::create_dir(&report).unwrap();
    let no_report = fail();
    assert!(format!("{no_report:#}").contains("empty the report"), "{no_report:#}");
    assert!(format!("{no_report:#}").len() < format!("{parse:#}").len());
    assert_eq!(
        std::fs::read_to_string(&error).unwrap(),
        format!("{OURS} {no_report:#}")
    );
}

/// The verb never makes the error file: a run that fails where there is none says both errors, and leaves none.
#[test]
fn a_run_that_fails_with_no_error_file_says_so_and_makes_none() {
    let dir = TempProfile::new("step-error-absent");
    let layout = Layout { base: dir.0.clone() };
    let (_, step, error) = task_in(&dir.0);
    std::fs::write(&step, "x").unwrap();
    let failed = format!(
        "{:#}",
        run_sshd_step_in(&layout, OURS, |_| panic!("no step")).unwrap_err()
    );
    assert!(failed.starts_with("keep the step's error ("), "{failed}");
    assert!(
        failed.ends_with(&format!("{} is not there", error.display())),
        "{failed}"
    );
    assert!(!error.exists());
}

#[test]
fn a_run_with_nothing_to_do_keeps_no_error() {
    let dir = TempProfile::new("step-no-error");
    let layout = Layout { base: dir.0.clone() };
    run_sshd_step_in(&layout, OURS, |_| panic!("no step")).unwrap();
    assert!(!layout.install_sshd_error_path().exists());
}

/// `install`'s wait reads the error file through the hold that ends it: a run of its generation that took the
/// ticket, whose process has exited, and that left no report, ends the wait with the error it kept.
#[test]
fn install_s_wait_ends_with_the_error_its_run_kept() {
    let dir = TempProfile::new("step-error-read");
    let (report, step, error) = task_in(&dir.0);
    let copy = NamedCopy::new("step-error-read");
    let mut child = copy.spawn(&[]);
    let started = Process::open(child.id()).unwrap().unwrap().started().unwrap();
    let recorded = StepProcess::new(child.id(), started).unwrap();
    drop(child.stdin.take());
    child.wait().unwrap();
    let taken = StepFile {
        ticket: None,
        record: Some(recorded),
    };
    std::fs::write(&step, taken.render()).unwrap();
    std::fs::write(&error, format!("{OURS} empty the report: access denied")).unwrap();

    let mut task = SystemTask {
        exe: Path::new("never-run.exe"),
        report: &report,
        step: &step,
        error: &error,
    };
    let outcome = task.wait(OURS).unwrap();
    let WaitOutcome::EndedWithoutReport {
        error: KeptError::Kept(kept),
    } = outcome
    else {
        panic!("{outcome:?}");
    };
    assert_eq!(kept, "empty the report: access denied");
}
