//! What a handshake asks the agent to start: the line, and the warning to show first.
//!
//! Pure over a [`shell::Host`], so it builds and tests on every platform.

use std::cell::Cell;
use std::path::Path;

use crate::handoff::SessionRequest;
use crate::protocol::{Handshake, Launch, Mode, Stream};
use crate::shell::{self, ConfiguredShell, Session, StartError};

/// The line to spawn, and a warning for the user when the configured shell could not be used.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Launched<'a> {
    pub line: String,
    /// The warning for a shell that could not be used, without its line end (see [`notice_frame`]).
    pub notice: Option<String>,
    /// What the login brought for the user to be told ([`Handshake::notices`]).
    pub login_notices: &'a [String],
    /// What [`start`] needs to replace a shell that cannot start; `None` for a direct launch.
    shell: Option<(Session<'a>, shell::Plan)>,
}

/// Why a handshake cannot be carried out.
#[derive(Debug)]
pub(super) enum Refusal {
    /// The request does not make sense (a command is missing).
    BadRequest(anyhow::Error),
    /// The request is fine and the line cannot be made.
    Failed(anyhow::Error),
}

/// The line for `hs`. [`Launch::Direct`] spawns the command as given. [`Launch::Shell`] reads the
/// shell configuration once, now, and packs the session for the shell it names: a terminal with a
/// command appends it as written; a command without a terminal is packed per the shell's
/// `escaping`.
pub(super) fn launch_line<'a>(hs: &'a Handshake, host: &dyn shell::Host) -> Result<Launched<'a>, Refusal> {
    let bad = |what: &str| Refusal::BadRequest(anyhow::anyhow!("{what}"));
    match (hs.launch, hs.mode, hs.command.as_deref()) {
        (Launch::Direct, _, Some(line)) => Ok(Launched {
            line: line.to_owned(),
            notice: None,
            login_notices: &hs.notices,
            shell: None,
        }),
        (Launch::Direct, _, None) => Err(bad("a direct launch needs a command")),
        (Launch::Shell, Mode::Exec, None) => Err(bad("an exec request needs a command")),
        (Launch::Shell, Mode::Logout, _) => Err(bad("a logout request starts nothing")),
        (Launch::Shell, mode, command) => {
            let session = match command {
                Some(text) => Session::Command {
                    text,
                    terminal: mode == Mode::Pty,
                },
                None => Session::Interactive,
            };
            let plan = shell::plan(host, &session).map_err(Refusal::Failed)?;
            let notice = plan.notice();
            notice.iter().for_each(|text| tracing::warn!("{text}"));
            Ok(Launched {
                notice,
                login_notices: &hs.notices,
                line: plan.command_line.clone(),
                shell: Some((session, plan)),
            })
        }
    }
}

/// What [`start`] asks its caller to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Spawn<'a> {
    /// `line`, as it is.
    Line(&'a str),
    /// The hidden `console-fallback` verb of the program at `exe`, handed `request` (see [`crate::handoff`]): it says
    /// the notices on its console and runs the session there, through the shell it works out itself.
    Verb { exe: &'a Path, request: &'a SessionRequest },
}

/// Start `launched` with `spawn`, and tell the user `notices` first: those of the login and what the agent adds to
/// them. A configured shell that resolves but cannot start (a truncated file, the wrong architecture, AppLocker) is
/// replaced by the built-in `cmd.exe` ([`shell::start_or_fall_back`]); any other failure is the error, of the kind
/// `spawn` gave it.
///
/// What there is to say, the notices and the warning for a shell that could not be used, reaches the user one of two
/// ways. With `verb` (the program that has the verb), the session is a pseudoconsole, which clears the screen after
/// anything written ahead of its program: the spawn is [`Spawn::Verb`], which says it from inside the console and
/// finds the shell, or its replacement, itself. The verb is never a way to lose the session: if it cannot be started,
/// or there is no `verb`, `warn` gets each text just before the shell is spawned as a [`Spawn::Line`]. A direct launch
/// always goes that way.
///
/// With what started comes the configured shell it is, so the caller can warn if it ends with the
/// loader's "DLL not found" status (see [`ConfiguredShell`]); `None` for a direct launch, the
/// built-in `cmd.exe`, a replacement for a shell that could not start, and the verb, which gives that warning itself.
pub(super) fn start<T>(
    host: &dyn shell::Host,
    launched: &Launched<'_>,
    notices: &[String],
    mut verb: Option<&Path>,
    mut spawn: impl FnMut(Spawn<'_>) -> Result<T, StartError>,
    mut warn: impl FnMut(&str),
) -> Result<(T, Option<ConfiguredShell>), StartError> {
    let Some((session, plan)) = &launched.shell else {
        notices.iter().for_each(|text| warn(text));
        return spawn(Spawn::Line(&launched.line)).map(|started| (started, None));
    };
    let request = SessionRequest {
        notices: notices.to_vec(),
        command: match session {
            Session::Interactive => None,
            Session::Command { text, .. } => Some((*text).to_owned()),
        },
    };
    // What is to be said ahead of the line `start_or_fall_back` spawns next.
    let pending = Cell::new(notices.iter().chain(&launched.notice).cloned().collect::<Vec<_>>());
    let mut in_verb = false;
    let (started, configured) = shell::start_or_fall_back(
        host,
        session,
        plan,
        |line| {
            let texts = pending.take();
            if !texts.is_empty()
                && let Some(exe) = verb.take()
            {
                match spawn(Spawn::Verb { exe, request: &request }) {
                    Ok(started) => {
                        in_verb = true;
                        return Ok(started);
                    }
                    Err(StartError::Host(cause)) => return Err(StartError::Host(cause)),
                    Err(e) => tracing::warn!(
                        "could not start the console-fallback verb, so what it was to say goes out ahead of the \
                         shell: {e}"
                    ),
                }
            }
            texts.iter().for_each(|text| warn(text));
            spawn(Spawn::Line(line))
        },
        |replacement| {
            let notice = replacement.notice();
            notice.iter().for_each(|text| tracing::warn!("{text}"));
            pending.set(notice.into_iter().collect());
        },
    )?;
    Ok((started, configured.filter(|_| !in_verb)))
}

/// The data frame that shows `text` in a session: where it goes and what it carries. A terminal needs the carriage return; stderr is plain.
pub(super) fn notice_frame(mode: Mode, text: &str) -> (Stream, Vec<u8>) {
    match mode {
        Mode::Pty => (Stream::Pty, format!("{text}\r\n").into_bytes()),
        _ => (Stream::Stderr, format!("{text}\n").into_bytes()),
    }
}

#[cfg(test)]
#[path = "launch_tests.rs"]
mod launch_tests;
