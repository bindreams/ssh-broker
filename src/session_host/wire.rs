//! What the agent and a session host say to each other: [`Request`]s on the host's standard input, which stays open
//! for the session, and one [`Answer`] on its standard output.
//!
//! A message is its length (a little-endian `u32`) and its postcard bytes. The host runs below the agent, so what it
//! answers is input from a lower level: the length is bounded and a handle's value is a [`HandleValue`].

use std::io::{Read, Write};

use anyhow::Context;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::shell::pack::MAX_LINE_UNITS;

/// The size of the largest message: a [`Start`] with the longest line and directory Windows takes (one unit less than
/// the limit, which counts the terminating NUL). postcard writes a tag below 128 in one byte, a length or a `u16` in
/// at most three (all are below 2^21) and a [`HandleValue`] in at most five. An [`Answer`] is smaller: a cause names at
/// most the directory, beside Windows' sentence.
const MAX_MESSAGE: usize = {
    const UNITS: usize = MAX_LINE_UNITS - 1;
    const TAG: usize = 1;
    const VARINT_16: usize = 3;
    const LENGTH: usize = 3;
    const HANDLE: usize = 5;
    // A UTF-16 unit is at most three bytes of UTF-8, and at most three as a varint.
    let line = LENGTH + 3 * UNITS;
    let cwd = TAG + LENGTH + VARINT_16 * UNITS;
    let terminal = TAG + 2 * VARINT_16 + 2 * HANDLE + (TAG + HANDLE);
    TAG + line + cwd + terminal
};

/// What the agent asks of a host: one [`Start`], then a resize whenever the client's terminal changes. The end of the
/// pipe ends the session's pseudoconsole and the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    Start(Start),
    Resize { cols: u16, rows: u16 },
}

/// The program to create.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Start {
    pub line: String,
    /// The working directory in UTF-16, as Windows has it: a path need not be valid Unicode.
    pub cwd: Option<Vec<u16>>,
    pub ends: Ends,
}

/// The ends of the session's pipes that belong to the program's side, as handles the agent put into the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ends {
    /// The program runs in a pseudoconsole of `cols`x`rows` that reads `input` and writes `output`. It inherits
    /// `handoff`, the read end of a [`crate::handoff`] pipe, when there is one.
    Terminal {
        cols: u16,
        rows: u16,
        input: HandleValue,
        output: HandleValue,
        handoff: Option<HandleValue>,
    },
    /// The program's standard handles.
    Pipes {
        stdin: HandleValue,
        stdout: HandleValue,
        stderr: HandleValue,
    },
}

/// What became of a [`Start`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Answer {
    /// The program is created and suspended. The handles are the host's, for the agent to take out of it.
    Started { process: HandleValue, thread: HandleValue },
    /// Nothing was created: a [`crate::shell::StartError`], `Program` when `program`.
    Failed { program: bool, cause: String },
}

/// The value of an open handle in the host: positive, and no wider than 32 bits, which is what Windows gives out. So
/// it is none of the pseudo-handles, which are negative and would name the process that duplicates them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct HandleValue(u32);

impl TryFrom<u32> for HandleValue {
    type Error = NotAHandle;

    fn try_from(value: u32) -> Result<Self, NotAHandle> {
        if value == 0 || value > i32::MAX as u32 {
            return Err(NotAHandle(value));
        }
        Ok(HandleValue(value))
    }
}

impl From<HandleValue> for u32 {
    fn from(value: HandleValue) -> u32 {
        value.0
    }
}

/// A value that no open handle has.
#[derive(Debug, thiserror::Error)]
#[error("{0:#x} is not the value of a handle")]
pub struct NotAHandle(u32);

/// Write `message` whole.
pub fn write_message(pipe: &mut impl Write, message: &impl Serialize) -> anyhow::Result<()> {
    let payload = postcard::to_stdvec(message).context("encode a session host's message")?;
    check_length(payload.len())?;
    let mut bytes = Vec::with_capacity(4 + payload.len());
    bytes.extend((payload.len() as u32).to_le_bytes());
    bytes.extend(payload);
    pipe.write_all(&bytes)
        .and_then(|()| pipe.flush())
        .context("write a session host's message")
}

/// The next message; `None` when the pipe ended before one began. A message that is cut short, longer than any can
/// be, or not a `T` is an error.
pub fn read_message<T: DeserializeOwned>(pipe: &mut impl Read) -> anyhow::Result<Option<T>> {
    let mut prefix = Vec::with_capacity(4);
    pipe.take(4)
        .read_to_end(&mut prefix)
        .context("read a session host's message")?;
    if prefix.is_empty() {
        return Ok(None);
    }
    let prefix: [u8; 4] = prefix
        .try_into()
        .map_err(|_| anyhow::anyhow!("a session host's message ended in its length"))?;
    let len = u32::from_le_bytes(prefix) as usize;
    check_length(len)?;
    let mut payload = Vec::new();
    pipe.take(len as u64)
        .read_to_end(&mut payload)
        .context("read a session host's message")?;
    anyhow::ensure!(
        payload.len() == len,
        "a session host's message ended after {} of {len} bytes",
        payload.len()
    );
    let (message, rest) = postcard::take_from_bytes(&payload).context("decode a session host's message")?;
    anyhow::ensure!(
        rest.is_empty(),
        "a session host's message has {} bytes after its end",
        rest.len()
    );
    Ok(Some(message))
}

fn check_length(len: usize) -> anyhow::Result<()> {
    anyhow::ensure!(
        len <= MAX_MESSAGE,
        "a session host's message of {len} bytes is over the limit of {MAX_MESSAGE}"
    );
    Ok(())
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod wire_tests;
