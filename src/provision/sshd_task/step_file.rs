//! provision::sshd_task::step_file — the step file: the lock of the sshd step, the ticket of the run that may do it,
//! and the record of the process of the last run that took the lock.
//!
//! `install` writes a fresh ticket before it starts the task, which runs `install-sshd <generation>`; every run
//! records itself, the verb that finds its generation in the ticket clears it and does the step, and any other run
//! does nothing else. Every read and write is made under the file's lock ([`HeldStepFile`]); the verb keeps the lock
//! while it runs.
//!
//! The file is one line of [`LEN`] bytes, with no line break: the ticket (32 hex digits), the pid (10 digits) and
//! the creation time in nanoseconds since 1970 (20 digits), separated by a space. A missing field is filled with `-`
//! to its width. An empty file, as it is first made, holds neither.

use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;

use crate::route::INSTALL_SSHD_VERB;

/// The length of the file's text. Every write is this long, so it replaces the whole text in place.
pub const LEN: usize = TICKET_LEN + 1 + PID_LEN + 1 + STARTED_LEN;

const TICKET_LEN: usize = 32;
const PID_LEN: usize = 10;
const STARTED_LEN: usize = 20;

/// The generation of one run of `install`'s sshd step: the ticket `install` writes and the argument of the verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generation(u128);

impl Generation {
    pub const fn from_u128(value: u128) -> Generation {
        Generation(value)
    }
}

impl std::fmt::Display for Generation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl FromStr for Generation {
    type Err = anyhow::Error;

    /// Exactly 32 lowercase hex digits, as [`Display`](std::fmt::Display) writes it.
    fn from_str(text: &str) -> anyhow::Result<Generation> {
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        anyhow::ensure!(
            text.len() == TICKET_LEN && text.bytes().all(hex),
            "{text:?} is not a generation (32 lowercase hex digits)"
        );
        Ok(Generation(u128::from_str_radix(text, 16)?))
    }
}

/// A process of the step: its pid, and when it was created, which tells it from a later process given the same pid.
/// The time is one the file can hold: from 1970 on, in fewer than 21 digits of nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepProcess {
    pid: u32,
    started: SystemTime,
}

impl StepProcess {
    pub fn new(pid: u32, started: SystemTime) -> anyhow::Result<StepProcess> {
        let since = started
            .duration_since(UNIX_EPOCH)
            .with_context(|| format!("process {pid} was created before 1970"))?;
        anyhow::ensure!(
            since.as_nanos() < 10u128.pow(STARTED_LEN as u32),
            "process {pid} was created too late for the step file ({} s after 1970)",
            since.as_secs()
        );
        Ok(StepProcess { pid, started })
    }

    /// Nanoseconds since 1970, which [`new`](StepProcess::new) checked.
    fn nanos(&self) -> u128 {
        self.started
            .duration_since(UNIX_EPOCH)
            .expect("StepProcess::new checked the time is after 1970")
            .as_nanos()
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn started(&self) -> SystemTime {
        self.started
    }
}

/// What the step file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StepFile {
    /// The generation that may run the step; `None` once a run took it, or `install` withdrew it.
    pub ticket: Option<Generation>,
    /// The process of the last run that took the lock, ticket or not: the last process that may hold the exe.
    pub record: Option<StepProcess>,
}

impl StepFile {
    /// The text of the file, [`LEN`] bytes.
    pub fn render(&self) -> String {
        let ticket = match self.ticket {
            Some(generation) => generation.to_string(),
            None => "-".repeat(TICKET_LEN),
        };
        let record = match self.record {
            Some(process) => format!("{:0PID_LEN$} {:0STARTED_LEN$}", process.pid, process.nanos()),
            None => format!("{} {}", "-".repeat(PID_LEN), "-".repeat(STARTED_LEN)),
        };
        let text = format!("{ticket} {record}");
        debug_assert_eq!(text.len(), LEN, "{text:?}");
        text
    }

    /// The `text` of the file at `path`: empty, or what [`render`](StepFile::render) writes. Anything else is an
    /// error naming the file, the text and why; `install` adds [`with_removal_advice`].
    pub fn parse(path: &Path, text: &[u8]) -> anyhow::Result<StepFile> {
        if text.is_empty() {
            return Ok(StepFile::default());
        }
        let shown = String::from_utf8_lossy(text);
        StepFile::parse_fields(&shown).map_err(|cause| {
            anyhow::anyhow!(
                "{} holds {shown:?}, which is not what the step file holds ({cause:#})",
                path.display()
            )
        })
    }

    fn parse_fields(text: &str) -> anyhow::Result<StepFile> {
        anyhow::ensure!(text.len() == LEN && text.is_ascii(), "it is not {LEN} characters");
        let fields: Vec<&str> = text.split(' ').collect();
        let [ticket, pid, started] = fields[..] else {
            anyhow::bail!("it is not three fields");
        };
        let absent = |field: &str, len| field.len() == len && field.bytes().all(|b| b == b'-');
        let ticket = if absent(ticket, TICKET_LEN) {
            None
        } else {
            Some(ticket.parse()?)
        };
        let record = match (absent(pid, PID_LEN), absent(started, STARTED_LEN)) {
            (true, true) => None,
            (false, false) => {
                let digits = |field: &str, len| field.len() == len && field.bytes().all(|b| b.is_ascii_digit());
                anyhow::ensure!(
                    digits(pid, PID_LEN) && digits(started, STARTED_LEN),
                    "the record is not a pid and a time"
                );
                let nanos: u128 = started.parse()?;
                let since = Duration::new(u64::try_from(nanos / 1_000_000_000)?, (nanos % 1_000_000_000) as u32);
                Some(StepProcess::new(pid.parse()?, UNIX_EPOCH + since)?)
            }
            _ => anyhow::bail!("the record has a pid or a time, not both"),
        };
        Ok(StepFile { ticket, record })
    }
}

/// `install`'s error `e` of a step file that does not parse ([`StepFile::parse`]), followed by how to remove the file
/// without cutting a run of the step short: every later `install` reads it first, so it would stop them all.
pub fn with_removal_advice(e: anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "{e:#}. Remove it once no `{INSTALL_SSHD_VERB}` process runs: {} in an elevated PowerShell lists none whose \
         command line has `{INSTALL_SSHD_VERB}`. Then run `install` again",
        find_step_processes()
    )
}

/// The PowerShell command that lists the processes of the exe with their command lines, as README's Upgrading gives
/// it: a run of the step is the one whose command line has [`INSTALL_SSHD_VERB`].
fn find_step_processes() -> String {
    format!(
        "`Get-CimInstance Win32_Process -Filter \"Name = '{}'\" | Select-Object ProcessId, CommandLine`",
        crate::provision::EXE_NAME
    )
}

/// The step file, held under its lock: the lock is let go of when this is dropped. The error file beside it, which has
/// no lock of its own, is read and written only through this hold.
pub trait HeldStepFile {
    fn read(&mut self) -> anyhow::Result<StepFile>;
    /// Replace what the file holds, in one write.
    fn write(&mut self, file: &StepFile) -> anyhow::Result<()>;
    /// Replace what the error file holds with `text`: the file emptied, then one write, so a write cut short leaves
    /// a beginning of `text` and nothing of what was there. The file is never made here: `install` made it.
    fn keep_error(&mut self, text: &str) -> anyhow::Result<()>;
    /// What the error file holds; `None` if there is no such file.
    fn kept_error(&mut self) -> anyhow::Result<Option<String>>;
}

#[cfg(test)]
#[path = "step_file_tests.rs"]
mod step_file_tests;
