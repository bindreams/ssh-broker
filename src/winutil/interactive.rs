//! The interactive logon an administrator's unelevated sessions run on, and which token a session's program gets.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{TOKEN_ADJUST_DEFAULT, TOKEN_QUERY};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{OwnedHandle, UnelevatedToken};
use crate::account::{INTEGRITY_MEDIUM, StepDown, integrity, integrity_of, step_down};
use crate::acl::{Sid, share_new_objects_with};
use crate::protocol::ElevationPolicy;

/// An interactive logon of the account, held by its token alone, and the way to start programs on it.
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
    /// which the account must be able to run. A token above Medium integrity is refused: unelevated sessions run on it
    /// as it is.
    pub fn new(token: OwnedHandle, broker: PathBuf) -> anyhow::Result<InteractiveLogon> {
        let level = integrity_of(token.0).context("read the integrity level of the interactive logon")?;
        anyhow::ensure!(
            level <= INTEGRITY_MEDIUM,
            "the interactive logon is at integrity level {level:#x}, above that of an unelevated session"
        );
        Ok(InteractiveLogon { token, broker })
    }

    /// Let the unelevated sessions open what this process's elevated sessions make without an access list of its own,
    /// such as the named mutex of PSReadLine, which otherwise fails in an unelevated PowerShell while an elevated one
    /// is open. At the desktop Windows sees to it: UAC's two halves of a logon have one logon SID, and an elevated
    /// token gives that SID read and execute. The agent and this logon have different ones.
    pub fn share_new_objects(&self) -> anyhow::Result<()> {
        let mut own = HANDLE::default();
        // SAFETY: a valid out-pointer; the handle is closed by `OwnedHandle`.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &mut own) }
            .context("open the process token")?;
        share_new_objects_with(OwnedHandle(own).0, &Sid::logon_of_token(self.token.0)?)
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

/// What an unelevated session's program runs with, where the login is stepped down.
pub enum Unelevated {
    Cut(UnelevatedToken),
    Interactive(Arc<InteractiveLogon>),
}

impl Unelevated {
    /// What a login that `asked` for a level (`None`: set nothing) runs its session with:
    /// [`crate::account::step_down`], on the interactive logon `logon` if the agent has one, else on a token cut from
    /// its own.
    pub fn for_policy(
        asked: Option<ElevationPolicy>,
        logon: Option<&Arc<InteractiveLogon>>,
    ) -> anyhow::Result<StepDown<Unelevated>> {
        step_down(asked, integrity, || match logon {
            Some(logon) => Ok(Unelevated::Interactive(Arc::clone(logon))),
            None => UnelevatedToken::of_this_process().map(Unelevated::Cut),
        })
    }

    pub fn session_token(&self) -> SessionToken<'_> {
        match self {
            Unelevated::Cut(token) => SessionToken::Cut(token),
            Unelevated::Interactive(logon) => SessionToken::Interactive(logon),
        }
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
