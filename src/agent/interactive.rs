//! The interactive logon a background agent is started with (`--unelevated-logon`), taken from its standard input.

use std::sync::Arc;

use anyhow::Context;
use windows::Win32::Foundation::HANDLE;

use crate::logon_handover;
use crate::winutil::{InteractiveLogon, OwnedHandle};

/// Take the logon the shim hands over, which waits until the shim has sent it or is gone. `None`, with the reason in
/// the log, when there is none to use: the agent then serves its unelevated sessions with a token cut from its own.
///
/// Call it once: the handle it reads names a token nothing else owns.
pub(super) fn receive() -> Option<Arc<InteractiveLogon>> {
    match try_receive() {
        Ok(logon) => {
            tracing::info!("unelevated sessions run on an interactive logon");
            Some(Arc::new(logon))
        }
        Err(e) => {
            tracing::warn!("no interactive logon, so unelevated sessions run on the agent's own: {e:#}");
            None
        }
    }
}

fn try_receive() -> anyhow::Result<InteractiveLogon> {
    let value = logon_handover::read(&mut std::io::stdin().lock())?;
    // The shim put the token into this process for it to own.
    let token = OwnedHandle(HANDLE(u32::from(value) as usize as *mut core::ffi::c_void));
    let broker = std::env::current_exe().context("find this program")?;
    let logon = InteractiveLogon::new(token, broker);
    // Before any session: a process has the default access list its parent's token had when it started. Best effort:
    // without it the logon serves all the same.
    if let Err(e) = logon.share_new_objects() {
        tracing::warn!("unelevated sessions cannot open what elevated ones make: {e:#}");
    }
    Ok(logon)
}
