//! filelog: the daily log file the shim and the agent write into the user's own folder.
//!
//! The folder is `logs` inside the socket's private directory ([`socket_loc`]), so a log is readable and
//! writable by exactly the account that produced it (and SYSTEM and Administrators).
//!
//! Setting the log up can fail (no profile, a link or a foreign owner where the folder should be,
//! a full disk). Every setup function returns the cause; whether the caller can say it, and where,
//! is the caller's to decide, because a PTY stream must not be written to.

use std::sync::Mutex;

use anyhow::Context;

use crate::acl::DirHandle;

mod daily;

/// Open the daily file log in `dir`, named `<prefix>.<date>`, without installing it. The folder
/// is the handle's: the files are opened under it and never by a path.
fn open_in(dir: &DirHandle, prefix: &str) -> anyhow::Result<impl std::io::Write + Send + use<>> {
    daily::daily(dir.try_clone()?, prefix)
        .with_context(|| format!("create the log file {prefix} in {}", dir.path().display()))
}

/// Make `log` the process's log. Each line is written to it on the thread that logs it, under the
/// lock, so it is in the file when the logging call returns. A failed write is dropped: fmt would
/// print it to stderr, which is the shim's PTY.
fn install(log: impl std::io::Write + Send + 'static) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(Mutex::new(log))
        .with_ansi(false)
        .log_internal_errors(false)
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

#[cfg(test)]
#[path = "filelog_tests.rs"]
mod filelog_tests;
