//! The interactive logon an administrator's background agent runs its unelevated sessions on: made here, where the
//! password is, and handed to the agent as a token (see [`crate::logon_handover`]).

use anyhow::Context;
use windows::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
use windows::Win32::System::Threading::GetCurrentProcess;

use super::{LogonType, log_on};
use crate::account::LocalAccount;
use crate::logon_handover::encode;
use crate::password_entry::Password;
use crate::session_host::value_of;
use crate::winutil::{Handoff, OwnedHandle, inheritable_nul};

/// The logon and the way to an agent that is about to start.
pub(super) struct Handover {
    token: OwnedHandle,
    pipe: Handoff,
    nul: OwnedHandle,
}

impl Handover {
    /// Sign `account` on. The error's outermost text is for the user: Windows' sentence when it refused the logon.
    pub(super) fn prepare(account: &LocalAccount, password: &Password) -> anyhow::Result<Handover> {
        let token = log_on(account, password, LogonType::Interactive).map_err(|e| anyhow::anyhow!(e.reason))?;
        Ok(Handover {
            token,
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
            .send(&encode(value_of(copy)?))
            .context("tell the agent the logon's handle")
    }
}
