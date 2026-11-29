//! provision::sshd_task::record — the record of the sshd step's process, which the verb writes and `install` waits by.
//!
//! The record is one line, `<pid> <creation time>`, the time in nanoseconds since 1970, with no line break.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;

/// The step's process: its pid, and when it was created, which tells it from a later process given the same pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepProcess {
    pub pid: u32,
    pub started: SystemTime,
}

impl StepProcess {
    fn render(&self) -> anyhow::Result<String> {
        let since = self
            .started
            .duration_since(UNIX_EPOCH)
            .context("a creation time before 1970")?;
        Ok(format!("{} {}", self.pid, since.as_nanos()))
    }

    fn parse(text: &str) -> anyhow::Result<StepProcess> {
        let fields = (|| {
            let (pid, nanos) = text.split_once(' ')?;
            let digits = |field: &str| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit());
            if !digits(pid) || !digits(nanos) {
                return None;
            }
            Some((pid.parse::<u32>().ok()?, nanos.parse::<u64>().ok()?))
        })();
        let (pid, nanos) = fields.with_context(|| format!("{text:?} is not a pid and a creation time"))?;
        Ok(StepProcess {
            pid,
            started: UNIX_EPOCH + Duration::from_nanos(nanos),
        })
    }
}

/// Write `process` to the record at `path`, replacing an earlier one whole: it is written to a file beside `path`,
/// flushed to disk, and renamed into place, so a reader finds a whole record or none.
pub fn write(path: &Path, process: &StepProcess) -> anyhow::Result<()> {
    let beside = beside(path);
    let text = process.render()?;
    (|| {
        let mut file = std::fs::File::create(&beside)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()
    })()
    .with_context(|| format!("write {}", beside.display()))?;
    std::fs::rename(&beside, path).with_context(|| format!("rename {} to {}", beside.display(), path.display()))
}

/// The record at `path`; `None` if there is none. A file that holds anything but a record is an error.
pub fn read(path: &Path) -> anyhow::Result<Option<StepProcess>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    StepProcess::parse(&text)
        .map(Some)
        .with_context(|| format!("read {}", path.display()))
}

/// The file a record is written to before it is renamed to `path`.
fn beside(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".new");
    PathBuf::from(name)
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod record_tests;
