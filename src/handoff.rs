//! What the agent writes into the pipe it hands the hidden `console-fallback` verb: what to say, and the session to
//! run.
//!
//! A pseudoconsole clears the screen after anything written ahead of its program, so the agent starts the verb there
//! when it has something to say: the verb says it from inside the console and then runs the session's shell, which it
//! works out itself (`shim_pty::console_fallback`). The command can be as long as `CreateProcessW` takes, which leaves
//! no room for it in the verb's own command line; the verb reads all of it from an inherited pipe until the agent
//! closes its end.

use anyhow::Context;
use serde::{Deserialize, Serialize};

/// A terminal session for the verb to run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRequest {
    /// What to say first, a text a line, without line ends. A warning about the shell is not among them: the verb
    /// finds that itself.
    pub notices: Vec<String>,
    /// The command exactly as the client sent it; `None` for a login.
    pub command: Option<String>,
}

impl SessionRequest {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        postcard::to_stdvec(self).context("encode the session")
    }

    /// The request in `bytes`, everything the pipe held up to its end. A pipe cut short (the agent died while
    /// writing) is an error, never a shorter command, and so are bytes left over.
    pub fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        let (request, rest) = postcard::take_from_bytes(bytes).context("the agent's hand-off is not a session")?;
        anyhow::ensure!(
            rest.is_empty(),
            "the agent's hand-off has {} bytes after the session",
            rest.len()
        );
        Ok(request)
    }
}

#[cfg(test)]
#[path = "handoff_tests.rs"]
mod handoff_tests;
