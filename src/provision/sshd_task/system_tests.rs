//! Host tests for the step file read and written through the handle that holds its lock, on a file in a temp
//! directory. Making it private to SYSTEM and Administrators needs an elevated administrator, and is reached by
//! `tests/sshd_config_windows.rs`, which CI runs.
use super::*;
use crate::test_support::TempProfile;
use std::time::UNIX_EPOCH;

fn full() -> StepFile {
    StepFile {
        ticket: Some(Generation::from_u128(0xaa)),
        record: Some(StepProcess::new(4242, UNIX_EPOCH).unwrap()),
    }
}

/// As `install` first makes it, the file is empty; each write replaces the whole text in place, a shorter state
/// after a longer one included, and the next holder reads what the last one wrote.
#[test]
fn the_step_file_is_read_back_through_its_lock_as_it_was_last_written() {
    let dir = TempProfile::new("step-file");
    let path = dir.0.join("install-sshd.step");
    std::fs::write(&path, "").unwrap();

    let mut held = LockedStepFile::existing(&path).unwrap().expect("the file is there");
    assert_eq!(held.read().unwrap(), StepFile::default());
    held.write(&full()).unwrap();
    assert_eq!(held.read().unwrap(), full());
    held.write(&StepFile::default()).unwrap();
    drop(held);

    let mut next = LockedStepFile::existing(&path).unwrap().expect("the file is there");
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
    let path = dir.0.join("install-sshd.step");
    std::fs::write(&path, "x").unwrap();

    let mut verb = LockedStepFile::existing(&path).unwrap().expect("the file is there");
    let verb_err = format!("{:#}", verb.read().unwrap_err());
    drop(verb);
    assert!(verb_err.contains("which is not what the step file holds"), "{verb_err}");
    assert!(!verb_err.contains("Remove it"), "{verb_err}");

    let file = open_existing(&path).unwrap().expect("the file is there");
    let mut install = LockedStepFile::lock(file, &path, Holder::Install, &mut || {}).unwrap();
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
    let path = dir.0.join("install-sshd.step");
    assert!(LockedStepFile::existing(&path).unwrap().is_none());
    assert!(!path.exists());
}
