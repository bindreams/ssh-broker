//! session-host: the helper process that creates a session's program on the interactive logon.
//!
//! Windows lets the agent start a program with the interactive logon's token only through
//! `CreateProcessWithTokenW`, which takes no pseudoconsole and no command line above 1024 characters. So the agent
//! starts one `ssh-broker session-host` per session that way; the host, which runs on that logon, opens the
//! pseudoconsole and creates the program suspended, and the agent takes the program's handles and does the rest as
//! for any session. The two speak [`wire`] over the host's standard input and output.

#[cfg(windows)]
mod host;
#[cfg(windows)]
pub(crate) mod start;
pub mod wire;

#[cfg(windows)]
pub use host::run;
#[cfg(windows)]
pub(crate) use host::value_of;
