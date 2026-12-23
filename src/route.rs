//! argv dispatch.
//!
//! The **shim** (the SSH `DefaultShell`) is the default action; `agent`/`install`/
//! `doctor` are explicit verbs (and `install-sshd`, `doctor-probe`, `session-host` and `session-shell` hidden
//! ones: the last two run a session's program for the agent).
//! `DefaultShell` is a bare path and cannot carry a subcommand argument, which is exactly why the shim is the
//! default: a known verb in first position selects a subcommand, anything else (bare, or sshd's `-c "cmd"`) is
//! the shim.

use crate::cmdline::{self, RawExec};
use crate::provision::sshd_task::step_file::Generation;

/// The hidden verb of the task `install` hands the sshd step to. The route, the task's `<Arguments>`
/// (`provision::schtasks`) and `install`'s advice on removing a step file that does not parse
/// (`provision::sshd_task::step_file`) all read this one name. The step's process is told by the step file's
/// record, not by this name.
pub const INSTALL_SSHD_VERB: &str = "install-sshd";

/// The hidden verb of a session host, which the agent names in the command line it starts one with
/// (see `session_host`).
pub const SESSION_HOST_VERB: &str = "session-host";

/// The hidden verb that runs a terminal session with something to say first, which the agent names in the command line
/// it starts one with (see `handoff`).
pub const SESSION_SHELL_VERB: &str = "session-shell";

/// The flag of [`BackgroundArgs::unelevated_logon`], which the shim passes and the route reads.
pub const UNELEVATED_LOGON_FLAG: &str = "--unelevated-logon";

#[derive(Debug, PartialEq, Eq)]
pub enum Route {
    /// The SSH DefaultShell. `exec` is `Some(command)` for `-c "cmd"`, `None` for
    /// an interactive (PTY) session.
    Shim {
        exec: Option<RawExec>,
    },
    /// The per-user agent: in the user's desktop session, or with `--background`.
    Agent(AgentArgs),
    /// A known verb with arguments it does not take: print its usage and stop. The verb is
    /// known, so this never falls through to the shim.
    Usage(Verb),
    /// End the invoking user's background session.
    Logout,
    /// `auto-login on|off [<account>]`; `None` when the arguments are not that: print the usage.
    AutoLogin(Option<AutoLoginArgs>),
    Install,
    /// Hidden: the verb of `install`'s sshd task, with the generation of its run:
    /// `provision::install_sshd`.
    InstallSshd(Generation),
    Doctor,
    /// `elevate [--terminal] <command> [arguments]`: run the command elevated. `command` is the text after the verb
    /// (and the flag, if it is first) as it was typed, not argv joined again, which has lost the quotes; it is not
    /// blank. `--terminal` gives the command a screen of its own.
    Elevate {
        terminal: bool,
        command: String,
    },
    /// Hidden: the parity-probe child the agent spawns in session 1 (used by `doctor`).
    DoctorProbe(ProbeLink),
    /// Hidden: the program of a terminal session through the agent that has something to say first. `handle` is the
    /// value of an inherited pipe that holds the notices and the session's command (see `handoff`); the verb prints
    /// the notices on its console, runs the session there and exits with its code. `login`: the session has no
    /// command, for a verb that cannot read the pipe.
    SessionShell {
        handle: usize,
        login: bool,
    },
    /// Hidden: the agent's helper on the interactive logon, which creates a session's program there (see
    /// `session_host`). What it is asked comes on its standard input.
    SessionHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Agent,
    Logout,
    Elevate,
    SessionShell,
    SessionHost,
    DoctorProbe,
    InstallSshd,
}

/// What a `doctor-probe` does with the junction its link check reads through (`provision::probe::link`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeLink {
    /// Make no junction and read none: the probe reports no link outcome. What `doctor` runs when it cannot
    /// name a directory.
    NoJunction,
    /// Make this directory, which must not exist yet, with a junction in it, read through it, and leave
    /// it for `doctor` to remove: the one probe of an agent below High, and the unelevated probe of an
    /// administrator's agent, whose junction the elevated probe then follows.
    Make(String),
    /// Read through the junction in this directory, which another probe made.
    Follow(String),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AgentArgs {
    /// `Some` for `agent --background`.
    pub background: Option<BackgroundArgs>,
}

/// The flags of `agent --background`, which the shim passes when it starts the agent through a
/// logon. Each is optional here; `agent_background::check_start` decides what a start needs.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BackgroundArgs {
    /// SID text the agent's own token must have.
    pub expect_user: Option<String>,
    /// The token of an interactive logon comes on the agent's standard input (see `logon_handover`).
    pub unelevated_logon: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Toggle {
    On,
    Off,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AutoLoginArgs {
    pub toggle: Toggle,
    /// The account to act on; the invoking user when absent.
    pub account: Option<String>,
}

/// Dispatch `args` (the arguments after the program name). A known verb in first position
/// wins; otherwise it is the shim.
///
/// For `-c` the exec command is the text after `-c` in `command_line`, the process's raw command
/// line, not `args`: sshd does not always quote the command, and `args` has lost the quotes and
/// spaces it carried. The tail is kept as written; `cmdline::resolve_exec` decodes it once the
/// shim knows how sshd wrote it. Both come from the same command line, so it shows the `-c` that
/// `args` reports; if it does not, the command is `args[1..]` joined with spaces.
pub fn route(args: &[String], command_line: &str) -> Route {
    match args.first().map(String::as_str) {
        Some("agent") => agent_args(&args[1..]).map_or(Route::Usage(Verb::Agent), Route::Agent),
        Some("logout") if args.len() == 1 => Route::Logout,
        Some("logout") => Route::Usage(Verb::Logout),
        Some("elevate") => elevate_args(&args[1..], command_line),
        Some("auto-login") => Route::AutoLogin(auto_login_args(&args[1..])),
        Some("install") => Route::Install,
        Some(INSTALL_SSHD_VERB) => match &args[1..] {
            [generation] => generation
                .parse()
                .map_or(Route::Usage(Verb::InstallSshd), Route::InstallSshd),
            _ => Route::Usage(Verb::InstallSshd),
        },
        Some("doctor") => Route::Doctor,
        Some("doctor-probe") => probe_link(&args[1..]).map_or(Route::Usage(Verb::DoctorProbe), Route::DoctorProbe),
        Some(SESSION_SHELL_VERB) => session_shell_args(&args[1..])
            .map_or(Route::Usage(Verb::SessionShell), |(handle, login)| {
                Route::SessionShell { handle, login }
            }),
        Some(SESSION_HOST_VERB) if args.len() == 1 => Route::SessionHost,
        Some(SESSION_HOST_VERB) => Route::Usage(Verb::SessionHost),
        Some("-c") => {
            // `-c` was given, so this is an exec request even when the command is empty.
            let exec = match cmdline::dash_c_tail(command_line) {
                Some(tail) => RawExec::Tail(tail.to_string()),
                None => {
                    debug_assert!(
                        false,
                        "argv starts with -c but the raw command line has no `-c`: {command_line:?}"
                    );
                    RawExec::Argv(args[1..].join(" "))
                }
            };
            Route::Shim { exec: Some(exec) }
        }
        _ => Route::Shim { exec: None },
    }
}

/// `[]`, `--make-junction <directory>` or `--follow <directory>`.
fn probe_link(rest: &[String]) -> Option<ProbeLink> {
    match rest {
        [] => Some(ProbeLink::NoJunction),
        [flag, dir] if flag == "--make-junction" && !dir.starts_with("--") => Some(ProbeLink::Make(dir.clone())),
        [flag, dir] if flag == "--follow" && !dir.starts_with("--") => Some(ProbeLink::Follow(dir.clone())),
        _ => None,
    }
}

/// `[--login] <handle>`: the value of the inherited pipe handle, and whether the session is a login.
fn session_shell_args(rest: &[String]) -> Option<(usize, bool)> {
    let (login, handle) = match rest {
        [handle] => (false, handle),
        [flag, handle] if flag == "--login" => (true, handle),
        _ => return None,
    };
    // Digits only (`parse` also takes a leading `+`), and not zero: a NULL handle is never valid.
    if !handle.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    handle
        .parse()
        .ok()
        .filter(|&handle| handle != 0)
        .map(|handle| (handle, login))
}

/// What follows `elevate`: `--terminal` counts only as the first argument, and a command must follow it. argv
/// decides whether there is one; the command is the text of `command_line` after them, as written.
fn elevate_args(rest: &[String], command_line: &str) -> Route {
    let (terminal, command) = match rest.split_first() {
        Some((flag, command)) if flag == "--terminal" => (true, command),
        _ => (false, rest),
    };
    if command.is_empty() {
        return Route::Usage(Verb::Elevate);
    }
    let command = cmdline::after_args(command_line, 1 + usize::from(terminal));
    debug_assert!(
        !command.trim().is_empty(),
        "argv has a command but the raw command line has none: {command_line:?}"
    );
    Route::Elevate {
        terminal,
        command: command.to_owned(),
    }
}

/// `[]` or `--background [--expect-user <sid>] [--unelevated-logon]`, each flag at most once and in any order. A
/// flag is accepted only after `--background`.
fn agent_args(rest: &[String]) -> Option<AgentArgs> {
    let Some((first, flags)) = rest.split_first() else {
        return Some(AgentArgs::default());
    };
    if first != "--background" {
        return None;
    }
    let mut background = BackgroundArgs::default();
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        let repeated = match flag.as_str() {
            "--expect-user" => {
                let value = flags.next().filter(|value| !value.starts_with("--"))?;
                background.expect_user.replace(value.clone()).is_some()
            }
            UNELEVATED_LOGON_FLAG => std::mem::replace(&mut background.unelevated_logon, true),
            _ => return None,
        };
        if repeated {
            return None;
        }
    }
    Some(AgentArgs {
        background: Some(background),
    })
}

/// `on|off [<account>]`.
fn auto_login_args(rest: &[String]) -> Option<AutoLoginArgs> {
    let (toggle, account) = match rest {
        [toggle] => (toggle, None),
        [toggle, account] => (toggle, Some(account.clone())),
        _ => return None,
    };
    let toggle = match toggle.as_str() {
        "on" => Toggle::On,
        "off" => Toggle::Off,
        _ => return None,
    };
    Some(AutoLoginArgs { toggle, account })
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod route_tests;
