//! How the shim gives the agent it starts the account's interactive logon: it puts the logon's token into the agent's
//! process and sends the handle's value over the agent's standard input, which it then closes. The sender is
//! `logon::start_background_agent`; an agent started with `--unelevated-logon` reads.

use std::io::Read;

use anyhow::Context;

use crate::session_host::wire::HandleValue;

/// What is sent for `value`.
pub fn encode(value: HandleValue) -> [u8; 4] {
    u32::from(value).to_le_bytes()
}

/// The value sent over `pipe`, read to its end. Anything but one whole value is an error.
pub fn read(pipe: &mut impl Read) -> anyhow::Result<HandleValue> {
    let mut sent = Vec::new();
    pipe.read_to_end(&mut sent).context("read the logon's handle")?;
    let value: [u8; 4] = sent
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} bytes were sent for the logon's handle, not 4", sent.len()))?;
    Ok(HandleValue::try_from(u32::from_le_bytes(value))?)
}

#[cfg(test)]
#[path = "logon_handover_tests.rs"]
mod logon_handover_tests;
