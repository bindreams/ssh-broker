//! Host tests for the record of the sshd step's process: its text, and the file it is written to and read from.
use super::*;
use std::time::{Duration, UNIX_EPOCH};

/// A record whose time has the 100 ns resolution of a process's creation time on Windows.
fn a_step() -> StepProcess {
    StepProcess {
        pid: 4242,
        started: UNIX_EPOCH + Duration::new(1_795_000_000, 123_456_700),
    }
}

/// A directory of its own for one test, removed when it is dropped.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!("sb-step-record-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_record_is_read_back_as_it_was_written() {
    let dir = TempDir::new("round");
    let path = dir.0.join("install-sshd.pid");
    write(&path, &a_step()).unwrap();
    assert_eq!(read(&path).unwrap(), Some(a_step()));
}

#[test]
fn no_record_file_is_no_record_and_not_an_error() {
    let dir = TempDir::new("absent");
    assert_eq!(read(&dir.0.join("install-sshd.pid")).unwrap(), None);
}

/// The record of an earlier run is replaced whole, and the file it was written in beside the record is gone: a
/// reader finds one record or the other, never a mix.
#[test]
fn a_record_replaces_an_earlier_one_whole_and_leaves_nothing_beside_it() {
    let dir = TempDir::new("replace");
    let path = dir.0.join("install-sshd.pid");
    std::fs::write(&path, "4294967295 18446744073709551615").unwrap();
    write(&path, &a_step()).unwrap();
    assert_eq!(read(&path).unwrap(), Some(a_step()));
    let names: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["install-sshd.pid"]);
}

#[test]
fn the_record_is_the_pid_and_the_creation_time_in_nanoseconds_since_1970() {
    let dir = TempDir::new("text");
    let path = dir.0.join("install-sshd.pid");
    write(&path, &a_step()).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "4242 1795000000123456700");
}

/// Only the verb writes the record, and it renames it into place whole: any other text is an error, never a
/// process to wait for or a record that is not there.
#[test]
fn a_record_that_is_not_a_pid_and_a_time_is_an_error() {
    let dir = TempDir::new("malformed");
    let path = dir.0.join("install-sshd.pid");
    for text in [
        "",
        "4242",
        "4242 ",
        " 4242 1795000000123456700",
        "4242 1795000000123456700 1",
        "4242  1795000000123456700",
        "x 1795000000123456700",
        "4242 x",
        "-1 1795000000123456700",
        "4294967296 1795000000123456700",
        "4242 1795000000123456700\r\n",
    ] {
        std::fs::write(&path, text).unwrap();
        let err = read(&path).expect_err(text);
        assert!(
            format!("{err:#}").contains(&format!("{text:?}")),
            "the error names the text: {err:#}"
        );
    }
}
