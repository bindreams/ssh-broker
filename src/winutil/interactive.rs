//! The interactive logon an administrator's unelevated sessions run on, and which token a session's program gets.

use std::path::{Path, PathBuf};

use windows::Win32::Foundation::HANDLE;

use super::{OwnedHandle, UnelevatedToken};
use crate::account::{INTEGRITY_MEDIUM, integrity_of};

/// An interactive logon of the account, held by its token alone, never above Medium integrity, and the way to start programs on it.
///
/// This process may not start a program with that token itself (`CreateProcessAsUserW` needs a privilege an
/// administrator does not hold), so each session's program is created by a helper on the logon: see
/// [`crate::session_host`].
pub struct InteractiveLogon {
    token: OwnedHandle,
    broker: PathBuf,
}

// SAFETY: neither field changes once made, and the token's handle is only passed to system calls, which any number of
// threads may do at once with one handle.
unsafe impl Sync for InteractiveLogon {}

impl InteractiveLogon {
    /// `token` is the logon's primary token, with the access `LogonUserW` gives; `broker` is the ssh-broker program,
    /// which the account must be able to run. Where Windows does not split the account's logons (UAC is off, or it is
    /// the built-in Administrator), `token` is elevated, and it is cut down as the agent's own is.
    pub fn new(token: OwnedHandle, broker: PathBuf) -> anyhow::Result<InteractiveLogon> {
        let token = if integrity_of(token.0)? > INTEGRITY_MEDIUM {
            UnelevatedToken::cut_from(&token)?.into_handle()
        } else {
            token
        };
        Ok(InteractiveLogon { token, broker })
    }

    /// The token, for `CreateProcessWithTokenW`.
    pub(crate) fn token(&self) -> HANDLE {
        self.token.0
    }

    /// The program that has the `session-host` verb.
    pub(crate) fn broker(&self) -> &Path {
        &self.broker
    }
}

/// What a session's program runs with.
#[derive(Clone, Copy)]
pub enum SessionToken<'a> {
    /// This process's own token.
    Own,
    /// The token cut down from it.
    Cut(&'a UnelevatedToken),
    /// The interactive logon's.
    Interactive(&'a InteractiveLogon),
}

#[cfg(test)]
#[path = "interactive_tests.rs"]
mod interactive_tests;
