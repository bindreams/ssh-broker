//! The interactive logon of an administrator who gets a background agent, made here, where the password is. Where UAC
//! splits it, it is for the agent's unelevated sessions and handed to the agent as a token (see
//! [`crate::logon_handover`]); where Windows does not, the agent itself runs on it.

use anyhow::Context;
use windows::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
use windows::Win32::System::Threading::GetCurrentProcess;

use super::{LogonType, log_on};
use crate::account::{INTEGRITY_MEDIUM, LocalAccount, integrity_of};
use crate::handle_value::HandleValue;
use crate::logon_handover::encode;
use crate::password_entry::Password;
use crate::winutil::{Handoff, OwnedHandle, inheritable_nul};

/// What the interactive logon of an administrator is good for.
pub(super) enum InteractiveToken {
    /// The account's full token: UAC is off, or it is the built-in Administrator. The agent runs on it, and its
    /// unelevated sessions on what it cuts from its own token. There is no unelevated half to hand over, and one cut
    /// here would be on another logon than the agent, whose drive letters it would not have.
    Whole(OwnedHandle),
    /// UAC's unelevated half, for the unelevated sessions of an agent on another logon.
    Half(OwnedHandle),
}

impl InteractiveToken {
    /// Sign `account` on. The error's outermost text is for the user: Windows' sentence when it refused the logon.
    pub(super) fn log_on(account: &LocalAccount, password: &Password) -> anyhow::Result<InteractiveToken> {
        let token = log_on(account, password, LogonType::Interactive).map_err(|e| anyhow::anyhow!(e.reason))?;
        InteractiveToken::of(token)
    }

    /// Told by the integrity level, which is what the agent needs of its token and a session at the default level
    /// must not have.
    fn of(token: OwnedHandle) -> anyhow::Result<InteractiveToken> {
        Ok(if integrity_of(token.0)? > INTEGRITY_MEDIUM {
            InteractiveToken::Whole(token)
        } else {
            InteractiveToken::Half(token)
        })
    }
}

/// The logon and the way to an agent that is about to start.
pub(super) struct Handover {
    token: OwnedHandle,
    pipe: Handoff,
    nul: OwnedHandle,
}

impl Handover {
    /// `half` is the token of an [`InteractiveToken::Half`].
    pub(super) fn prepare(half: OwnedHandle) -> anyhow::Result<Handover> {
        Ok(Handover {
            token: half,
            pipe: Handoff::new(0).context("make the pipe for the logon's handle")?,
            nul: inheritable_nul().context("open NUL")?,
        })
    }

    /// The standard input, output and error to start the agent with.
    pub(super) fn std_handles(&self) -> [HANDLE; 3] {
        [self.pipe.read().0, self.nul.0, self.nul.0]
    }

    /// Give the logon to the started `agent`, a handle with every right. On an error the agent reads the end of its
    /// input and serves without the logon.
    pub(super) fn give(self, agent: &OwnedHandle) -> anyhow::Result<()> {
        let mut copy = HANDLE::default();
        // SAFETY: open handles and a valid out-pointer. The copy is the agent's to close.
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.token.0,
                agent.0,
                &mut copy,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .context("give the agent the logon")?;
        self.pipe
            .send(&encode(HandleValue::of(copy)?))
            .context("tell the agent the logon's handle")
    }
}

#[cfg(test)]
#[path = "interactive_tests.rs"]
mod interactive_tests;
