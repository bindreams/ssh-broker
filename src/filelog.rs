//! filelog: the daily log file the shim and the agent write into the user's own folder.
//!
//! The folder is `logs` inside the socket's private directory ([`socket_loc`]), so a log is readable and
//! writable by exactly the account that produced it (and SYSTEM and Administrators).
//!
//! Setting the log up can fail (no profile, a link or a foreign owner where the folder should be,
//! a full disk). Every setup function returns the cause; whether the caller can say it, and where,
//! is the caller's to decide, because a PTY stream must not be written to.

use std::io::Write;
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::Context;

use crate::acl::DirHandle;

mod daily;

/// Open the daily file log in `dir`, named `<prefix>.<date>`, without installing it. The folder
/// is the handle's: the files are opened under it and never by a path.
fn open_in(dir: &DirHandle, prefix: &str) -> anyhow::Result<impl Write + Send + use<>> {
    daily::daily(dir.try_clone()?, prefix)
        .with_context(|| format!("create the log file {prefix} in {}", dir.path().display()))
}

/// Make `log` the process's log, written on the logging thread by [`SharedLog`].
fn install(log: impl Write + Send + 'static) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(SharedLog(Mutex::new(log)))
        .with_ansi(false)
        .try_init()
        .map_err(|e| anyhow::anyhow!("a log subscriber is already installed in this process: {e}"))
}

/// Initialise a daily file log in `dir`, named `<prefix>.<date>`. NEVER logs to stdout/stderr,
/// which would corrupt a PTY stream. A logged line is in the file when the call returns, so the
/// process may exit at any point. The error says why there is no log; the caller carries on
/// without one.
pub fn init_in(dir: &DirHandle, prefix: &str) -> anyhow::Result<()> {
    install(open_in(dir, prefix)?)
}

/// The process's one log, as fmt's writer: each line is written under the lock on the thread that
/// logs it, so it is in the file when the logging call returns. A failed write is dropped, since fmt
/// would otherwise print it to stderr, which is the shim's PTY. A panic inside a write leaves the
/// lock usable.
struct SharedLog<W>(Mutex<W>);

impl<'a, W: Write + 'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLog<W> {
    type Writer = LockedLog<'a, W>;

    fn make_writer(&'a self) -> LockedLog<'a, W> {
        LockedLog(self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// [`SharedLog`] held by the thread writing one line.
struct LockedLog<'a, W>(MutexGuard<'a, W>);

impl<W: Write> Write for LockedLog<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = self.0.write_all(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = self.0.flush();
        Ok(())
    }
}

#[cfg(test)]
#[path = "filelog_tests.rs"]
mod filelog_tests;
