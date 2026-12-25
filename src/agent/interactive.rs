//! The interactive logon a background agent is started with (`--unelevated-logon`), taken from its standard input.

use std::sync::Arc;

use anyhow::Context;

use crate::logon_handover;
use crate::winutil::{InteractiveLogon, OwnedHandle};

/// The interactive logon, shared by the sessions that run on it.
pub(super) type SharedLogon = Arc<InteractiveLogon>;

/// What an agent has of an interactive logon for its unelevated sessions. Without one they run on a token cut from its
/// own.
#[derive(Clone)]
pub(super) enum SessionsLogon {
    /// The agent was not promised one.
    Unpromised,
    Received(SharedLogon),
    /// The agent was promised one and could not take it. The cause is for the user of each of those sessions.
    Lost {
        cause: String,
    },
}

impl SessionsLogon {
    pub(super) fn shared(&self) -> Option<&SharedLogon> {
        match self {
            SessionsLogon::Received(logon) => Some(logon),
            SessionsLogon::Unpromised | SessionsLogon::Lost { .. } => None,
        }
    }
}

/// Take the logon the shim hands over, which waits until the shim has sent it or is gone.
///
/// Call it once: the handle it reads names a token nothing else owns.
pub(super) fn receive() -> SessionsLogon {
    match try_receive() {
        Ok(logon) => {
            tracing::info!("unelevated sessions run on an interactive logon");
            SessionsLogon::Received(Arc::new(logon))
        }
        Err(e) => {
            tracing::warn!("no interactive logon, so unelevated sessions run on the agent's own: {e:#}");
            SessionsLogon::Lost {
                cause: format!("{e:#}"),
            }
        }
    }
}

fn try_receive() -> anyhow::Result<InteractiveLogon> {
    let value = logon_handover::read(&mut std::io::stdin().lock())?;
    // The shim put the token into this process for it to own.
    let token = OwnedHandle(value.to_handle());
    let broker = super::broker_exe().context("this program was not found")?;
    let logon = InteractiveLogon::new(token, broker.to_path_buf())?;
    // Before any session: a process has the default access list its parent's token had when it started. Best effort:
    // without it the logon serves all the same.
    if let Err(e) = logon.share_new_objects() {
        tracing::warn!("unelevated sessions cannot open what elevated ones make: {e:#}");
    }
    Ok(logon)
}
