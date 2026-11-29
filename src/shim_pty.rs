//! shim_pty: the Windows interactive PTY path of the shim + the `run()` wiring.
//!
//! Windows-only: it drives the real ssh-shellhost console. `run_on` connects to the agent,
//! decides fail-open, and dispatches; `run_pty` puts the console into raw VT mode (RAII
//! restore), pumps the agent's filtered output to stdout on the main thread, and, once the agent
//! answers `Serving`, starts ONE `ReadConsoleInputW` worker that re-encodes keys/mouse/resize
//! toward the agent. A hand-back starts no worker: the session is run here, by the fail-open.
//!
//! Teardown model (mirrors `agent::handle_pty`'s discipline, inverted): MAIN owns `rx`, the
//! `ConsoleModes` RAII guard, and (through the sink's `Input`) the worker's `JoinHandle`, or the
//! write half while no worker runs; it runs `pump_decode` (the deterministic completion signal)
//! and coordinates teardown. The worker owns `tx` (the sole frame producer post-handshake) and
//! runs the un-cancellable `ReadConsoleInputW` loop. On EXIT, MAIN sets a `stopping` flag, wakes
//! the parked read by injecting a benign console record (`WriteConsoleInputW` — reliable for
//! console reads where `CancelSynchronousIo` is not), JOINS the worker (only if it was started),
//! then the guard restores modes AFTER the join — so the worker can never read with a
//! half-restored mode (the use-after-close hazard).

use crate::cmdline::{Encoding, Login, RawExec, resolve_exec};
use crate::console_modes::ConsoleModes;
use crate::console_prompt::{ConsoleInput, InputQueue, ask_consent, write_console};
use crate::offer::text;
use crate::protocol::{
    ConsentAnswer, ConsentReply, ConsentRequest, ConsentWithdrawal, ElevationPolicy, FrameKind, FrameReader, Handshake,
    Launch, Stream, write_frame,
};
use crate::relay::{FrameSink, write_data};
use crate::shell::{self, Session, StartError};
use crate::shim::{
    Fallback, MouseModeSniffer, PROTOCOL_VIOLATION_CODE, Pumped, Started, XtwinopsFilter, closed_twice_message,
    decide_fallback, fail_open, is_blank_command, make_handshake, peer_gone, pump_exec, pump_heard, size_to_resize,
    start_exec_input,
};
use crate::shim_offer::{Absent, Folder, Prompting, Rescue, Rescued, Stance, blank_command_ends_run, stance};
use crate::socket_loc::SocketLocation;
use crate::winutil::{ChildConsole, UnelevatedToken, contain_and_resume, spawn_suspended};
use crate::{afunix, conpty, vtinput};
use socket2::Socket;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Console::{
    CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo, GetStdHandle, INPUT_RECORD, INPUT_RECORD_0,
    MENU_EVENT_RECORD, ReadConsoleInputW, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, WriteConsoleInputW,
};

// INPUT_RECORD.EventType values (processthreadsapi/consoleapi). windows-rs 0.62 does not
// export them as usable typed consts, so name them with their documented `u16` values.
const EVT_KEY: u16 = 0x0001;
const EVT_MOUSE: u16 = 0x0002;
const EVT_WINDOW_BUFFER_SIZE: u16 = 0x0004;
const EVT_MENU: u16 = 0x0008;
const EVT_FOCUS: u16 = 0x0010;

// ── run() wiring + fail-open ───────────────────────────────────────────────────────

/// Windows shim entrypoint. Connect to the agent; on a completed relay exit with the child's
/// code. On agent-unreachable, no-console, or ANY pre-spawn setup error, fail open to a local
/// shell — never let an error reach `main()` (which would exit 1 and print to the terminal,
/// corrupting an interactive PTY). The log guard is flushed before every `process::exit`,
/// since `process::exit` runs no destructors and the log is the only PTY-mode diagnostic.
///
/// A refusal by [`stance`] comes before a blank command ends the run, so a login that asked for `always` and
/// cannot have it is refused even with a blank command. A value of the variable that is not one of the four
/// words ends the run first, exit 255.
pub fn run_on(exec: Option<RawExec>, detect: impl FnOnce() -> Encoding) -> anyhow::Result<()> {
    // Walk first and keep the result: the folders it holds cannot be swapped, so the log and connect reach
    // them and no others.
    let folder = Folder::of_current_user();
    // A log that cannot be set up never stops the shim. The cause is kept, to be said where the
    // shim already explains a fallback to the user.
    let (log, log_failure) = match folder.logs().and_then(|logs| crate::filelog::init_in(logs, "shim.log")) {
        Ok(guard) => (Some(guard), None),
        Err(e) => (None, Some(format!("{e:#}"))),
    };
    let asked = match std::env::var_os(ElevationPolicy::VARIABLE)
        .map(|value| ElevationPolicy::parse(&value))
        .transpose()
    {
        Ok(asked) => asked,
        Err(unknown) => {
            tracing::error!("{unknown}");
            let _ = writeln!(std::io::stderr(), "{}", text::unknown_elevation(&unknown.value));
            drop(log); // flush: `process::exit` runs no destructors
            std::process::exit(255)
        }
    };
    let login = Login {
        exec: exec.map(|exec| resolve_exec(exec, detect)),
        elevation: asked,
    };

    // EVERY command relays. There is deliberately no local route for file transfers.
    //
    // Routing them locally required deciding, from a string the CLIENT chose, whether a command
    // was a transfer — and that decision is not reliably derivable: sshd rewrites commands before
    // `DefaultShell` sees them, and its config serialisation differs from Windows' own quoting.
    // The justification for routing was that relaying would corrupt a binary stream; that turned
    // out to be untrue — `exec_relay_is_byte_clean_*` covers the framing in both directions, and
    // `doctor`'s probe covers a real child, real pipes and a real socket in both directions too.
    // What remains is a throughput difference, which does not earn a classifier.
    // What this login's own token allows is decided once, before anything connects.
    // The level is read once: the stance and the fail-open shell's rule below are given this one result.
    let level = crate::account::integrity();
    let decided = stance(login.elevation, crate::account::elevation(), &level);
    let blank = login.exec.as_ref().is_some_and(|exec| is_blank_command(&exec.command));
    if blank_command_ends_run(&decided, blank) {
        drop(log); // flush: `process::exit` runs no destructors
        std::process::exit(0)
    }
    let relayed = match decided {
        Stance::Refused(refusal) => {
            tracing::error!("refused a login that asked for SSH_BROKER_ELEVATION=always: {refusal:?}");
            let _ = std::io::stderr().write_all(refusal.message().as_bytes());
            drop(log); // flush: `process::exit` runs no destructors
            std::process::exit(255)
        }
        Stance::PlainShell => {
            tracing::info!("the token is an administrator's with elevation removed; running the plain shell");
            let _ = writeln!(std::io::stderr(), "{}", text::FILTERED_SHIM_NOTICE);
            None
        }
        Stance::Relay { logon } => Some(Prompting::new(Ok(logon))),
        Stance::RelayWithoutOffer { cause } => Some(Prompting::new(Err(cause))),
    };
    if let Some(mut prompting) = relayed {
        match try_relay(
            &login,
            &folder,
            log_failure.as_deref(),
            std::io::stdin(),
            &mut prompting,
        ) {
            Ok(Some(code)) => {
                drop(log); // flush the appender before process::exit
                // Bypass main()'s Result→0/1 collapse; the i32→u32 cast is bit-preserving.
                std::process::exit(code)
            }
            Ok(None) => {} // fail-open reason (unreachable / no console) already logged
            Err(e) => {
                // A pre-spawn setup failure: the agent ran nothing, so re-running locally is
                // safe and far better than dying with an error to the user's terminal.
                tracing::warn!("shim relay setup failed: {e:?}; falling back to a local shell");
            }
        }
    }
    // Fail open: the session runs here, through the shell the agent would have started and with the command
    // packed the same way (`shim::fail_open`), in a job so the child dies with the session
    // (`start_local`). The log guard stays alive until the exit: dropping it stops the
    // `tracing-appender` worker, whose lossy writer then discards every later line.
    ignore_ctrl_c();
    let code = fail_open(
        &crate::shell::WindowsHost,
        &login,
        &mut std::io::stderr(),
        |asked| crate::account::step_down(asked, || level, UnelevatedToken::of_this_process),
        start_local,
        LocalChild::finish,
    );
    drop(log); // flush: `process::exit` runs no destructors
    // Bypass main()'s Result→0/1 collapse; the i32→u32 cast is bit-preserving.
    std::process::exit(code)
}

/// Attempt the relay. `Ok(Some(code))` = a relay completed (PTY or EXEC). `Ok(None)` = the
/// shim should fail open (agent unreachable, or no interactive console). Any `Err` is a
/// pre-spawn setup failure (connect/split/handshake/console) — the agent spawned nothing, so
/// the caller can safely fail open without a double-execution or an orphaned shell.
///
/// `folder` is where the socket is and the folders held on the way to it. `run_on` passes the
/// folder of the account this process runs as and no other; it is a parameter so a test can pin that
/// this function connects only through what it is given. `log_failure` is why the shim has no log, if
/// it has none (see [`try_relay_at`]). `stdin` is what an EXEC session forwards to the child (the
/// process's own stdin in `run_on`).
fn try_relay(
    login: &Login,
    folder: &Folder,
    log_failure: Option<&str>,
    stdin: impl std::io::Read + Send + 'static,
    rescue: &mut dyn Rescue,
) -> anyhow::Result<Option<i32>> {
    try_relay_at(folder, login, &mut std::io::stderr(), log_failure, stdin, rescue)
}

/// The phrase `tests/fail_open_windows.rs` greps for; every fail-open message begins with it. It is public
/// so that a test can tell a session the shim ran itself from one the agent served.
/// `reason` is why the agent cannot be reached, when the shim knows and the user can act on it.
pub fn unavailable_message(reason: Option<&dyn std::fmt::Display>) -> String {
    match reason {
        Some(reason) => format!("ssh-broker: agent unavailable — falling back to a local shell ({reason})"),
        None => "ssh-broker: agent unavailable — falling back to a local shell".to_string(),
    }
}

/// [`try_relay`] writing a user message to `stderr` where one is safe.
///
/// `log_failure`, why there is no log, is added to the message of a fallback for a command: the
/// log is where that fallback's reason would otherwise go, and it is gone. Nothing is written for
/// it on the relay path, where stderr belongs to the command, nor in PTY mode, where a write
/// could corrupt the stream. A location that cannot be resolved already prints its own cause,
/// which is the cause of the missing log too.
fn try_relay_at(
    folder: &Folder,
    login: &Login,
    stderr: &mut dyn std::io::Write,
    log_failure: Option<&str>,
    stdin: impl std::io::Read + Send + 'static,
    rescue: &mut dyn Rescue,
) -> anyhow::Result<Option<i32>> {
    try_relay_with(
        folder,
        login,
        stderr,
        log_failure,
        stdin,
        rescue,
        &mut relay_interactive,
    )
}

/// What an interactive attempt came to.
enum Interactive {
    /// The relay ran; see [`Pumped`].
    Pumped(Pumped),
    /// The relay ran, and its input worker failed on its own ([`InputEnd::Failed`]) and shut the connection down, so
    /// a close, a failed read or a cut frame at the pump's end says nothing of the agent.
    InputFailed(Pumped, anyhow::Error),
    /// There is no console to relay: fail open.
    NoConsole,
}

/// The interactive relay ([`relay_interactive`]): the connection, a console a rescue left raw, and the login,
/// whose command, if any, is that of a session that has a terminal.
type InteractiveRelay<'a> = dyn FnMut(Socket, Option<ConsoleModes>, &Login) -> anyhow::Result<Interactive> + 'a;

/// [`try_relay_at`] with the interactive relay as a parameter, so that a test can stand in for the
/// console. `interactive` gets the login, whose command is that of a session that has a terminal
/// (`ssh -t host cmd`) and which it sends in the handshake with what the login asked of elevation.
fn try_relay_with(
    folder: &Folder,
    login: &Login,
    stderr: &mut dyn std::io::Write,
    log_failure: Option<&str>,
    stdin: impl std::io::Read + Send + 'static,
    rescue: &mut dyn Rescue,
    interactive: &mut InteractiveRelay<'_>,
) -> anyhow::Result<Option<i32>> {
    if let Some(exec) = login.exec.as_ref().filter(|exec| !exec.terminal) {
        return match connect_or_rescue(folder, true, stderr, log_failure, rescue)? {
            Connected::Agent { socket, .. } => relay_exec(socket, &exec.command, login.elevation, stdin, stderr),
            Connected::Done(code) => Ok(code),
        };
    }
    // A command with a terminal goes round the same loop as a login, except that it is never sent
    // again: the agent may have started it before it ended the connection.
    let command = login.exec.as_ref().map(|exec| exec.command.as_str());
    // An interactive session whose connection the agent ends before it says anything goes round again:
    // the agent is ending, because an agent that follows the protocol closes a connection without a
    // byte only while its listener closes. The next connect then finds no listener or an agent that
    // answers. A second close without a byte from a connect that succeeded, right after the first,
    // breaks the protocol, and the session ends there. A connect that fails in between (and the rescue
    // that follows it) starts the count again: that agent is gone.
    let mut closed_before = false;
    loop {
        let (conn, rescued_modes) = match connect_or_rescue(folder, command.is_some(), stderr, log_failure, rescue)? {
            Connected::Agent { socket, modes, rescued } => {
                closed_before &= !rescued;
                (socket, modes)
            }
            Connected::Done(code) => return Ok(code),
        };
        match interactive(conn, rescued_modes, login)? {
            Interactive::Pumped(pumped) if pumped.no_answer() && command.is_none() => {
                if closed_before {
                    let path = folder.location().as_ref().ok().map(|location| location.path());
                    let message = closed_twice_message(path);
                    tracing::error!("{message}");
                    let _ = writeln!(stderr, "{message}");
                    return Ok(Some(PROTOCOL_VIOLATION_CODE));
                }
                closed_before = true;
                tracing::warn!("the agent ended the connection before it answered; connecting again");
            }
            Interactive::Pumped(pumped) => {
                if let Some(cause) = pumped.handed_back() {
                    // The console is restored (`run_pty` returned), so stderr is safe. Nothing connects
                    // again: the agent answered, and started nothing.
                    hand_back_to_fail_open(cause, stderr);
                    return Ok(None);
                }
                // The console is restored, so stderr is safe.
                return Ok(Some(pumped.finish(stderr, None)));
            }
            // The console is restored here too.
            Interactive::InputFailed(pumped, failure) => return Ok(Some(pumped.finish(stderr, Some(&failure)))),
            Interactive::NoConsole => return Ok(None),
        }
    }
}

/// What [`connect_or_rescue`] came to.
enum Connected {
    /// A connection to the agent, with the console a rescue left raw. `rescued`: the connect found no
    /// agent and the rescue made this connection.
    Agent {
        socket: Socket,
        modes: Option<ConsoleModes>,
        rescued: bool,
    },
    /// There is none: what [`try_relay_with`] returns instead.
    Done(Option<i32>),
}

/// A connection to the agent, or what [`try_relay_with`] returns instead when there is none.
///
/// A user with no agent may be offered a session (or told how to get one). What the rescue does not
/// use, the fail-open handles exactly as it did before.
fn connect_or_rescue(
    folder: &Folder,
    is_command: bool,
    stderr: &mut dyn std::io::Write,
    log_failure: Option<&str>,
    rescue: &mut dyn Rescue,
) -> anyhow::Result<Connected> {
    let location = folder.location();
    let connection: anyhow::Result<Socket> = match folder.connect() {
        Ok(socket) => {
            return Ok(Connected::Agent {
                socket,
                modes: None,
                rescued: false,
            });
        }
        Err(e) => Err(e),
    };
    let absent = Absent {
        exec: is_command,
        folder,
        connect: &connection,
    };
    Ok(match rescue.rescue(&absent, stderr) {
        Rescued::Connected { socket, modes } => Connected::Agent {
            socket,
            modes,
            rescued: true,
        },
        Rescued::Gone => Connected::Done(Some(255)),
        Rescued::Plain => {
            // The latest refusal, not the log's failure, which predates the connect's look.
            let refusal = folder.refusal();
            Connected::Done(fail_open_reason(
                location,
                &connection,
                is_command,
                stderr,
                refusal.as_deref().or(log_failure),
            )?)
        }
    })
}

/// Relay an EXEC session over `conn`, once. The agent may have started the command before it ended a
/// connection without a byte, and an agent that answers next could run it again, so the command is
/// neither sent again nor run anywhere else. The one exception is an agent that says, in its first frame,
/// that it started nothing (`HandBack`): `Ok(None)`, and the caller runs the command, with `stdin` unread.
pub(crate) fn relay_exec(
    conn: Socket,
    cmd: &str,
    elevation: Option<ElevationPolicy>,
    stdin: impl std::io::Read + Send + 'static,
    stderr: &mut dyn std::io::Write,
) -> anyhow::Result<Option<i32>> {
    let (rx, tx) = afunix::split(conn)?;
    // EXEC ignores cols/rows
    let hs = make_handshake(&Some(cmd.to_owned()), false, Launch::Shell, term(), 80, 24, elevation);
    // Held until the session is over: the agent takes a close for a disconnect.
    let pumped = match start_exec_input(tx, &hs)? {
        Started::Ready(keep_open) => pump_exec(rx, std::io::stdout(), &mut *stderr, keep_open.forwarding(stdin)),
        Started::Closed(e) => Pumped::closed(e),
    };
    if let Some(cause) = pumped.handed_back() {
        hand_back_to_fail_open(cause, stderr);
        return Ok(None);
    }
    Ok(Some(pumped.finish(stderr, None)))
}

/// Say, before the shim runs a session itself, that the agent handed it back and why. Both modes: the console
/// of a terminal session is restored by now, and a command's stderr is the shim's own while it runs nothing.
fn hand_back_to_fail_open(cause: &str, stderr: &mut dyn std::io::Write) {
    let message = unavailable_message(Some(&format!(
        "the agent could not prepare an unelevated session: {cause}"
    )));
    tracing::warn!("{message}");
    let _ = writeln!(stderr, "{message}");
}

/// Relay an interactive session over `conn`. A real console is required to capture input. No
/// handshake has been sent yet, so a missing console fails open without orphaning an agent shell. A
/// prompt that signed the user on hands over the raw console it was using. The login's command is that of a
/// session that has a terminal: the agent runs it in the pseudoconsole, as OpenSSH runs it under a pty.
fn relay_interactive(conn: Socket, rescued_modes: Option<ConsoleModes>, login: &Login) -> anyhow::Result<Interactive> {
    let (rx, tx) = afunix::split(conn)?;
    let modes = match rescued_modes {
        Some(modes) => modes,
        None => ConsoleModes::enter()?,
    };
    if !modes.is_console {
        drop(modes); // restore is a no-op when !is_console
        tracing::warn!("no interactive console (redirected stdio) — local shell");
        return Ok(Interactive::NoConsole);
    }
    let (cols, rows) = console_size(modes.stdout);
    let command = login.exec.as_ref().map(|exec| exec.command.clone());
    let hs = make_handshake(&command, true, Launch::Shell, term(), cols, rows, login.elevation);
    run_pty(modes, rx, FrameReader::new(), tx, &hs)
}

/// The message of a fail-open, for a location that cannot be used or a connect that failed.
/// Always `Ok(None)`: the caller falls back to a local shell.
fn fail_open_reason(
    location: &anyhow::Result<SocketLocation>,
    connection: &anyhow::Result<socket2::Socket>,
    is_command: bool,
    stderr: &mut dyn std::io::Write,
    log_failure: Option<&str>,
) -> anyhow::Result<Option<i32>> {
    let location = match location {
        Ok(location) => location,
        Err(e) => {
            // No profile, or a profile path too long for a socket: the cause is the user's own
            // setup and nothing but this line will tell them. Nothing is relayed and the console
            // is untouched, so a line on stderr is safe even for an interactive session.
            let reason = format!("{e:#}");
            tracing::warn!("{}", unavailable_message(Some(&reason)));
            let _ = writeln!(stderr, "{}", unavailable_message(Some(&reason)));
            return Ok(None);
        }
    };
    let path = &location.path();
    if decide_fallback(connection.is_err()) == Fallback::LocalShellWithWarning {
        let msg = unavailable_message(None);
        tracing::warn!("{msg} (path={path:?}, err={:?})", connection.as_ref().err());
        // EXEC has a clean stderr channel; in PTY mode a stderr write would corrupt the
        // terminal stream, so there the warning goes only to the log file.
        if is_command {
            match log_failure {
                Some(why) => {
                    let _ = writeln!(stderr, "{msg} (the shim has no log: {why})");
                }
                None => {
                    let _ = writeln!(stderr, "{msg}");
                }
            }
        }
    }
    Ok(None)
}

/// `$TERM` from the SSH environment, defaulting to a sane 256-colour terminal.
fn term() -> String {
    std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into())
}

/// A shell started locally (in the session sshd launched us in) and contained in a job, whose exit
/// code [`LocalChild::finish`] waits for.
///
/// `_job` must outlive the wait: `cosca::Job` sets KILL_ON_JOB_CLOSE, so dropping it early would
/// terminate the very child we are waiting on.
pub struct LocalChild {
    process: crate::winutil::OwnedHandle,
    _job: cosca::Job,
}

/// Start `command_line` locally on our console, with our standard handles and nothing else inherited, in a
/// job so the child dies with the session. With `as_user` the child has that token, not ours. Callers
/// [`ignore_ctrl_c`] first: the child shares the console.
///
/// This is the fail-open path for every session. The line is already the shell's: `shim::fail_open`
/// built it with the same planner the agent uses, so the command reaches the shell packed as it
/// would have been under the agent. The child writes raw to sshd's pipes, exactly as the original
/// DefaultShell did.
///
/// A standard handle this process does not have, or that the system does not accept as a handle of this
/// process, is not inherited and does not stop the start: the child gets null in its place, the reason is
/// logged, and the shell runs. A broken broker must not cost the user their SSH access. A stale number that
/// this process has since reused for another handle cannot be told from the handle it was given, and that
/// object goes to the shell.
///
/// It returns when the shell is running, and [`LocalChild::finish`] waits for it: a failure of the
/// wait is not a failure to start, and must not run the command again.
fn start_local(command_line: &str, as_user: Option<&UnelevatedToken>) -> Result<LocalChild, StartError> {
    use windows::Win32::System::Console::STD_ERROR_HANDLE;
    // SAFETY: no pointers. A failure is a handle this process does not have: null.
    let std_handles = unsafe {
        [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|which| {
            GetStdHandle(which).unwrap_or_else(|e| {
                tracing::warn!("this process has no standard handle ({e}), so the shell gets none");
                HANDLE::default()
            })
        })
    };
    start_with_std_handles(command_line, std_handles, as_user)
}

/// [`start_local`] with the standard handles it is given instead of this process's.
fn start_with_std_handles(
    command_line: &str,
    std_handles: [HANDLE; 3],
    as_user: Option<&UnelevatedToken>,
) -> Result<LocalChild, StartError> {
    let (std_handles, inheritable) = inheritable_std_handles(std_handles);
    // SAFETY: every handle in `std_handles` and `inheritable` is an inheritable one of this process or null.
    let (process, thread) = unsafe {
        spawn_suspended(
            crate::shim::spawn_line(command_line),
            None,
            ChildConsole::Parent,
            std_handles,
            &inheritable,
            as_user,
            &[],
        )
    }?;
    // SAFETY: the live handles from the successful start above.
    let job = unsafe { contain_and_resume(process.0, thread.0, "shim fail-open") }?;
    Ok(LocalChild { process, _job: job })
}

/// The standard handles the child gets and the handles it inherits, from the standard handles of this
/// process (input, output, error). One that is null or invalid, or that the system does not accept as a
/// handle of this process (`SetHandleInformation` fails), is not inherited, and the child gets null in its
/// place: a value off the inherit list would name nothing in the child, and later whatever the child opens
/// under that number. Each is logged with the reason. A stale number that this process has reused for
/// another handle also passes the check, and cannot be told from the handle it was given.
fn inheritable_std_handles(std_handles: [HANDLE; 3]) -> ([HANDLE; 3], Vec<HANDLE>) {
    use windows::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    let mut passed = [HANDLE::default(); 3];
    let mut inheritable = Vec::with_capacity(3);
    for ((name, handle), slot) in ["input", "output", "error"]
        .into_iter()
        .zip(std_handles)
        .zip(&mut passed)
    {
        if handle.is_invalid() {
            tracing::warn!("this process has no standard {name} handle, so the shell gets none");
            continue;
        }
        // SAFETY: no pointers; a handle that is not one fails the call.
        match unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) } {
            Ok(()) => {
                *slot = handle;
                inheritable.push(handle);
            }
            Err(e) => tracing::warn!("the standard {name} handle cannot be inherited ({e}), so the shell gets none"),
        }
    }
    (passed, inheritable)
}

impl LocalChild {
    /// Wait for the shell to end and return its exit code.
    fn finish(self) -> anyhow::Result<i32> {
        use windows::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
        unsafe {
            WaitForSingleObject(self.process.0, INFINITE);
            let mut code = 0u32;
            if GetExitCodeProcess(self.process.0, &mut code).is_err() {
                // A failed query must not read as SUCCESS. `code` is still 0 here, so returning it
                // would be indistinguishable from the command having succeeded — the exact confusion
                // `shim::map_outcome` exists to prevent. Reporting it as an error routes it to the
                // caller's 255, this crate's "the broker failed" code, which is what the relay reports
                // for the same class of failure. Erroring rather than exiting here lets the caller
                // log it.
                anyhow::bail!("GetExitCodeProcess failed for the fail-open child");
            }
            Ok(code as i32)
        }
    }
}

/// While this process starts a shell on the console it shares with it, a Ctrl+C or Ctrl+Break is
/// the shell's: a program running in it ends, and cmd.exe clears its line. This process, which has
/// only to wait, would otherwise end with the default handler, and with it the job that holds the
/// shell. The handler is this process's own; the shell, started later, does not inherit it (unlike
/// `SetConsoleCtrlHandler(NULL, TRUE)`, which a child inherits and which would stop Ctrl+C reaching
/// the programs in the shell). `ssh-broker elevate` keeps through it the same way while its child runs in place.
pub(crate) fn ignore_ctrl_c() {
    use windows::Win32::System::Console::SetConsoleCtrlHandler;
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: `ctrl_handler` has the signature the call needs and lives as long as the process.
        if let Err(e) = unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), true) } {
            // The user can end the session with Ctrl+C from here on, so they are told, as well as the log.
            tracing::warn!("could not keep this process through Ctrl+C: {e}");
            // `eprintln!` panics on a broken stderr; the log has the failure either way.
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "ssh-broker: could not keep this process through Ctrl+C ({e})"
            );
        }
    });
}

/// Handled (`TRUE`) for Ctrl+C and Ctrl+Break; the others (close, logoff, shutdown) go to the default
/// handler, which ends the process.
extern "system" fn ctrl_handler(event: u32) -> windows::core::BOOL {
    use windows::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};
    (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT).into()
}

/// `console-fallback`: read the notice and the line from the pipe handle `handle` (see
/// [`crate::handoff`]), print the notice on this console, then start the line on it, in a job like
/// every local child ([`start_local`]). Returns the exit code of the line, or 255, this crate's code
/// for a broker-side failure, when the line cannot be started.
///
/// The agent starts this verb as the fallback shell of a terminal session instead of the shell, so
/// that the notice is written inside the pseudoconsole, after the clear that opens it. The verb
/// stays in the agent's job, so the shell is a descendant of the agent that dies with the session.
/// It is the root process of the console, so it keeps through Ctrl+C for the shell ([`ignore_ctrl_c`]).
///
/// When the pipe cannot be read, the error is printed on the console. A login (`login`) still gets
/// a shell, the built-in `cmd.exe`, because a broken hand-off must not become a lockout; a command
/// exits 255.
pub fn console_fallback(handle: usize, login: bool) -> i32 {
    // First, so that no Ctrl+C ends this process, and with it the session's job, while the hand-off
    // is read.
    ignore_ctrl_c();
    let (notice, command_line) = match read_handoff(handle) {
        Ok(handed) => handed,
        Err(error) => {
            eprintln!("ssh-broker: could not read the fallback shell from the agent: {error:#}");
            if !login {
                return 255;
            }
            match shell::built_in_plan(&shell::WindowsHost, &Session::Interactive, None) {
                Ok(plan) => (String::new(), plan.command_line),
                Err(error) => {
                    eprintln!("ssh-broker: could not find the built-in shell either: {error:#}");
                    return 255;
                }
            }
        }
    };
    show_notice(&mut std::io::stdout(), &mut std::io::stderr(), &notice);
    match start_local(&command_line, None)
        .map_err(StartError::into_cause)
        .and_then(LocalChild::finish)
    {
        Ok(code) => code,
        Err(error) => {
            eprintln!("ssh-broker: could not start the shell: {error:#}");
            255
        }
    }
}

/// Print `notice` on the console the verb shares with the shell, ahead of it. A notice that cannot be
/// written is said on `err`: it is what the user was meant to see, and the shell starts all the same.
fn show_notice(out: &mut dyn std::io::Write, err: &mut dyn std::io::Write, notice: &str) {
    if notice.is_empty() {
        return;
    }
    if let Err(e) = out
        .write_all(format!("{notice}\r\n").as_bytes())
        .and_then(|()| out.flush())
    {
        let _ = writeln!(err, "ssh-broker: could not show the notice ({e}): {notice}");
    }
}

/// The notice and the line the agent wrote into the pipe `handle`, read to its end. The handle is
/// closed, so the shell started next does not inherit it.
fn read_handoff(handle: usize) -> anyhow::Result<(String, String)> {
    use anyhow::Context;
    use std::io::Read;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    // SAFETY: the agent started this process with exactly this handle inherited and named it; nothing
    // else here owns it.
    let mut pipe = unsafe { std::fs::File::from_raw_handle(handle as RawHandle) };
    let mut bytes = Vec::new();
    pipe.read_to_end(&mut bytes).context("read the pipe")?;
    drop(pipe);
    crate::handoff::decode(&bytes)
}

// ── PTY relay ──────────────────────────────────────────────────────────────────────

/// Relay an interactive PTY session. Owns `modes` so the console is restored (the guard's
/// Drop) BEFORE this returns — `run_on` then `process::exit`s, which would skip Drop, so the
/// restore must happen here on the normal return path.
fn run_pty(
    modes: ConsoleModes,
    mut rx: afunix::ConnRx,
    mut fr: FrameReader,
    mut tx: afunix::ConnTx,
    hs: &Handshake,
) -> anyhow::Result<Interactive> {
    let stdin_raw = modes.stdin.0 as isize;
    let stdout_raw = modes.stdout.0 as isize;

    // Handshake first (MAIN owns tx until the agent's `Serving` hands it to the input worker): the
    // worker, which sends the first keystroke and resize frame, starts only after the agent has started
    // and sized the shell.
    if let Err(e) = write_frame(&mut tx, FrameKind::Handshake, &hs.encode()?) {
        return if peer_gone(&e).is_some() {
            Ok(Interactive::Pumped(Pumped::closed(e)))
        } else {
            Err(e)
        };
    }

    let gate = Arc::new(MouseGate::default());
    let consent = Arc::new(ConsentSlot::default());
    let stopping = Arc::new(AtomicBool::new(false));

    // MAIN: pump agent output → sniff/filter → console stdout. Capture the result WITHOUT `?`
    // so teardown always runs (mirrors agent.rs's deferred wait_result handling). The input worker
    // is not started here: the sink starts it when the agent answers `Serving`, so a key typed
    // before that stays in the console's own buffer, for the agent's shell or, after a hand-back,
    // for the shell this process runs.
    let mut sink = StdoutSink {
        out: stdout_raw,
        filter: XtwinopsFilter::new(),
        sniffer: MouseModeSniffer::new(),
        gate,
        consent,
        input: Input::Waiting(tx),
        stdin_raw,
        stopping: Arc::clone(&stopping),
    };
    let pumped = pump_heard(&mut rx, &mut fr, &mut sink);

    // Ordered teardown: a started worker is stopped, woken and joined; an unstarted one has nothing parked, so no
    // console record is injected and the write half is closed. Console modes are restored by `modes` dropping at
    // scope end — AFTER the join, so the worker is provably done before the restore.
    let input = sink.input.end(
        || {
            stopping.store(true, Ordering::Relaxed);
            wake_console_input(stdin_raw);
        },
        |tx| {
            let _ = tx.shutdown_both();
        },
    );

    drop(modes); // explicit: restore console modes before we return into run_on's process::exit
    Ok(match input {
        Some(InputEnd::Failed(failure)) => Interactive::InputFailed(pumped, failure),
        Some(InputEnd::Ended) | None => Interactive::Pumped(pumped),
    })
}

/// The input worker of a terminal session, which the agent's answer starts. `T` is the connection's write
/// half, which the worker owns once it runs.
///
/// Until then the write half is held here, in `Waiting`. The half or the worker's handle is held, never both. `R` is
/// what the worker returns.
enum Input<T, R> {
    /// Not started: nothing was answered yet, or the answer was not `Serving`.
    Waiting(T),
    Running(std::thread::JoinHandle<R>),
    /// Over: stopped or closed.
    Ended,
}

impl<T, R> Input<T, R> {
    /// Start the worker with `spawn`, which is given the write half. An error if already started or over
    /// (the pump takes `Serving` once, so it does not reach this).
    fn start(&mut self, spawn: impl FnOnce(T) -> std::thread::JoinHandle<R>) -> anyhow::Result<()> {
        match std::mem::replace(self, Input::Ended) {
            Input::Waiting(tx) => {
                *self = Input::Running(spawn(tx));
                Ok(())
            }
            other => {
                *self = other;
                anyhow::bail!("the input worker was started twice")
            }
        }
    }

    /// Whether the worker has been started and not yet ended.
    fn is_running(&self) -> bool {
        matches!(self, Input::Running(_))
    }

    /// Tear down. A started worker is stopped with `stop`, then joined, and what it returned is returned (`None` if
    /// it panicked); one that never started is closed with `unstarted`, which gets the write half, and there is
    /// nothing to stop or join. Nothing at all happens the second time.
    fn end(&mut self, stop: impl FnOnce(), unstarted: impl FnOnce(T)) -> Option<R> {
        match std::mem::replace(self, Input::Ended) {
            Input::Waiting(tx) => {
                unstarted(tx);
                None
            }
            Input::Running(worker) => {
                stop();
                worker.join().ok()
            }
            Input::Ended => None,
        }
    }
}

/// The consent question the agent asked, on its way from the main pump (which reads it) to the input worker (which
/// owns the console's input and the connection's write half, and so is the one that can ask and answer), and the
/// agent's withdrawal of it.
#[derive(Default)]
struct ConsentSlot {
    questions: Mutex<Questions>,
    /// Notified when the worker leaves a question ([`ConsentSlot::finish`], or its [`InQuestion`] dropped).
    ended: Condvar,
}

#[derive(Default)]
struct Questions {
    /// Handed over and not yet taken.
    waiting: Option<ConsentRequest>,
    /// The question the worker is asking the person.
    asking: Asking,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Asking {
    #[default]
    No,
    /// The question numbered so ([`ConsentRequest::id`]).
    Yes(u32),
    /// The agent withdrew it: the worker leaves it without an answer.
    Withdrawn,
}

impl ConsentSlot {
    fn state(&self) -> std::sync::MutexGuard<'_, Questions> {
        self.questions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hand over the question. The agent asks one at a time, so one that is still waiting is a protocol violation.
    fn put(&self, request: ConsentRequest) -> anyhow::Result<()> {
        let mut state = self.state();
        anyhow::ensure!(
            state.waiting.is_none(),
            "a consent question while one was already waiting"
        );
        state.waiting = Some(request);
        Ok(())
    }

    /// The worker takes the question that waits, to ask it, and is in it from now on ([`ConsentSlot::in_question`])
    /// until [`ConsentSlot::finish`].
    fn take(&self) -> Option<ConsentRequest> {
        let mut state = self.state();
        let request = state.waiting.take();
        if let Some(request) = &request {
            state.asking = Asking::Yes(request.id);
        }
        request
    }

    /// The agent withdraws the question numbered `id`: the one that waits if it is that one, else the one being asked
    /// if it is. With that one not open, a withdrawal is ignored: it is for one that ended. `true` when the worker is
    /// in the question, which must then be woken ([`ConsentSlot::withdraw_and_wait`]).
    fn withdraw(&self, id: u32) -> bool {
        let mut state = self.state();
        if state.waiting.as_ref().is_some_and(|request| request.id == id) {
            state.waiting = None;
            return false;
        }
        if state.asking == Asking::Yes(id) {
            state.asking = Asking::Withdrawn;
            return true;
        }
        false
    }

    /// Whether the question being asked was withdrawn: the worker's `stop`.
    fn withdrawn(&self) -> bool {
        self.state().asking == Asking::Withdrawn
    }

    /// The question numbered `id` being asked has ended with `answer`. That is the reply to send, unless the agent
    /// withdrew the question: it asks nothing any more and is sent none.
    fn finish(&self, id: u32, answer: ConsentAnswer) -> Option<ConsentReply> {
        let was = std::mem::take(&mut self.state().asking);
        self.ended.notify_all();
        (was != Asking::Withdrawn).then_some(ConsentReply { id, answer })
    }

    /// The worker is in the question it took until the guard drops, unwinding included: a question it leaves without
    /// [`ConsentSlot::finish`] has ended all the same, and a withdrawal's wait for it ends.
    fn in_question(&self) -> InQuestion<'_> {
        InQuestion(self)
    }

    /// [`ConsentSlot::withdraw`], and when the worker is in the question: `wake` it, then wait until it has left the
    /// question ([`ConsentSlot::finish`], or its [`InQuestion`] dropped). From then on it writes nothing to the
    /// console.
    fn withdraw_and_wait(&self, id: u32, wake: impl FnOnce()) {
        self.withdraw_and_wait_observed(id, wake, || {});
    }

    /// As [`ConsentSlot::withdraw_and_wait`], calling `waiting` before each wait, with the state locked, so a test
    /// can tell it is waiting.
    fn withdraw_and_wait_observed(&self, id: u32, wake: impl FnOnce(), mut waiting: impl FnMut()) {
        if !self.withdraw(id) {
            return;
        }
        wake();
        let mut state = self.state();
        while state.asking == Asking::Withdrawn {
            waiting();
            state = self.ended.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// The worker's stay in a question ([`ConsentSlot::in_question`]).
struct InQuestion<'a>(&'a ConsentSlot);

impl Drop for InQuestion<'_> {
    fn drop(&mut self) {
        self.0.state().asking = Asking::No;
        self.0.ended.notify_all();
    }
}

/// Routes the agent's output to the real console: observe mouse-mode changes (publishing the
/// gate), strip XTWINOPS, then write the raw VT bytes straight to the console handle (the
/// proven short-write loop, not buffered Rust stdout). The agent's answer `Serving` starts the input
/// worker, and a consent question is handed to it.
struct StdoutSink {
    out: isize,
    filter: XtwinopsFilter,
    sniffer: MouseModeSniffer,
    gate: Arc<MouseGate>,
    consent: Arc<ConsentSlot>,
    input: Input<afunix::ConnTx, InputEnd>,
    stdin_raw: isize,
    stopping: Arc<AtomicBool>,
}

impl FrameSink for StdoutSink {
    fn on_serving(&mut self) -> anyhow::Result<()> {
        let (stdin_raw, out) = (self.stdin_raw, self.out);
        let (gate, stopping) = (Arc::clone(&self.gate), Arc::clone(&self.stopping));
        let consent = Arc::clone(&self.consent);
        self.input
            .start(|tx| std::thread::spawn(move || input_worker(stdin_raw, out, tx, gate, consent, stopping)))
    }

    /// The agent holds the session's output while it asks, so no frame comes between the question and its answer:
    /// the worker writes the question to a console that nothing else writes to (until a withdrawal, which waits for
    /// the worker to leave it).
    fn on_consent(&mut self, request: ConsentRequest) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.input.is_running(),
            "a consent question before the agent had answered `Serving`"
        );
        self.consent.put(request)?;
        // The worker is parked in a read: it looks at the slot when this record wakes it.
        wake_console_input(self.stdin_raw);
        Ok(())
    }

    /// The agent asks no longer. A question that is being asked ends (as a stop) and the worker sends no answer; the
    /// worker, parked in the question's read, is woken to see it, and this returns only when the worker has left the
    /// question, so that no later frame is written to the console while the worker can still write to it. The wait
    /// ends without this pump: the worker sees the stop at its next record (the wake record) or after its drain,
    /// writes nothing more to the console, and leaves the question ([`ConsentSlot::finish`]; a worker that unwinds
    /// leaves it too). A question not yet taken is dropped, and with none open nothing happens.
    fn on_consent_withdrawn(&mut self, withdrawal: ConsentWithdrawal) -> anyhow::Result<()> {
        let stdin_raw = self.stdin_raw;
        self.consent
            .withdraw_and_wait(withdrawal.id, || wake_console_input(stdin_raw));
        Ok(())
    }

    fn on_data(&mut self, _stream: Stream, bytes: &[u8]) -> anyhow::Result<()> {
        self.sniffer.observe(bytes);
        // The AND (tracking && SGR) is computed here on the single writer, so the worker
        // reads one self-consistent flag rather than two it would have to combine.
        self.gate.forward.store(self.sniffer.forward_mouse(), Ordering::Relaxed);
        self.gate.focus.store(self.sniffer.focus_on(), Ordering::Relaxed);
        let filtered = self.filter.filter(bytes);
        anyhow::ensure!(
            conpty::write_all_handle(self.out, &filtered),
            "failed to write relayed output to the console"
        );
        Ok(())
    }
    // on_resize: no-op — RESIZE flows shim→agent only.
}

/// Shared input gate: MAIN (the output sink) publishes whether the brokered shell wants SGR
/// mouse events (`forward`) and focus in/out reports (`focus`); the input worker reads them.
/// Each is an independent scalar, so atomics (not a mutex) suffice with no compound invariant
/// to tear.
#[derive(Default)]
struct MouseGate {
    forward: AtomicBool,
    focus: AtomicBool,
}

/// Why the input worker ended.
enum InputEnd {
    /// It was told to stop, or a write found the agent's side of the connection gone, which the main pump sees too.
    Ended,
    /// A failure of its own: the console's input could not be read, or a write to the agent failed other than by the
    /// agent's side being gone. The worker's shutdown of the connection then ends the main pump.
    Failed(anyhow::Error),
}

/// How the worker ends on a write to the agent that failed with `e` ([`InputEnd`]).
fn send_failed(e: anyhow::Error) -> InputEnd {
    if peer_gone(&e).is_some() {
        tracing::debug!("the input could not be sent, as the agent's side of the connection is gone: {e:#}");
        return InputEnd::Ended;
    }
    InputEnd::Failed(e.context("the input could not be sent to the agent"))
}

/// The single input thread: owns `tx`, reads `ReadConsoleInputW`, re-encodes keys/mouse and
/// re-queries the window size on resize. On any exit it FINs the socket so the agent (and the
/// MAIN pump) observe the disconnect, and returns why it ended.
fn input_worker(
    stdin_raw: isize,
    stdout_raw: isize,
    mut tx: afunix::ConnTx,
    gate: Arc<MouseGate>,
    consent: Arc<ConsentSlot>,
    stopping: Arc<AtomicBool>,
) -> InputEnd {
    let end = unsafe { input_loop(stdin_raw, stdout_raw, &mut tx, &gate, &consent, &stopping) };
    if let InputEnd::Failed(e) = &end {
        tracing::warn!("the session's input failed, so the connection is shut down: {e:#}");
    }
    // FIN: in the disconnect-first case this makes the agent kill the brokered shell and
    // unblocks MAIN's pump; in the EXIT case it ends the agent's drain, which keeps reading
    // until the client closes.
    let _ = tx.shutdown_both();
    end
}

/// # Safety
/// `stdin_raw`/`stdout_raw` must be the live console handles set up by `ConsoleModes::enter`,
/// valid for the duration of the call (guaranteed: MAIN joins this thread before the guard
/// drops).
unsafe fn input_loop(
    stdin_raw: isize,
    stdout_raw: isize,
    tx: &mut afunix::ConnTx,
    gate: &MouseGate,
    consent: &ConsentSlot,
    stopping: &AtomicBool,
) -> InputEnd {
    let stdin = HANDLE(stdin_raw as *mut core::ffi::c_void);
    let stdout = HANDLE(stdout_raw as *mut core::ffi::c_void);
    let mut relay = RecordRelay {
        stdout,
        gate,
        tx,
        enc: vtinput::MouseEncoder::default(),
    };
    let mut recs: [INPUT_RECORD; 64] = unsafe { std::mem::zeroed() };
    loop {
        if stopping.load(Ordering::Relaxed) {
            return InputEnd::Ended;
        }
        let mut n = 0u32;
        // Fails when the console input is closed (the SSH side is gone), among others.
        if let Err(e) = unsafe { ReadConsoleInputW(stdin, &mut recs, &mut n) } {
            return InputEnd::Failed(anyhow::Error::new(e).context("the console's input could not be read"));
        }
        // The wake record (or a real one) returns the read; re-check before processing so the
        // teardown signal is honored without forwarding the synthetic record.
        if stopping.load(Ordering::Relaxed) {
            return InputEnd::Ended;
        }
        // What the read returned is the session's, whether or not a question is waiting, and goes first: a question
        // wakes the read (`on_consent` always injects a wake record), and what was typed before it reached here was
        // typed before it was asked.
        if let Err(e) = relay.relay(&recs[..n as usize]) {
            return send_failed(e);
        }
        // A question handed over while the last one's answer was being sent is asked at once (its wake record is
        // then read as a record that says nothing). The mouse's state is dropped after each, as the question took
        // its records.
        while let Some(request) = consent.take() {
            let sent = ask_person(stdin, stdout, &request, consent, stopping, &mut relay);
            relay.enc.reset();
            if let Err(e) = sent {
                return send_failed(e);
            }
        }
    }
}

/// The console's records on their way to the agent, re-encoded as the session needs them: the one path every record
/// the shim relays takes, those the worker reads and those a question takes from the queue before it is asked.
struct RecordRelay<'a> {
    stdout: HANDLE,
    gate: &'a MouseGate,
    tx: &'a mut afunix::ConnTx,
    enc: vtinput::MouseEncoder,
}

impl RecordRelay<'_> {
    /// Send `records` in order. An error when the connection can no longer be written to.
    fn relay(&mut self, records: &[INPUT_RECORD]) -> anyhow::Result<()> {
        let (stdout, gate, tx, enc) = (self.stdout, self.gate, &mut *self.tx, &mut self.enc);
        for rec in records {
            match rec.EventType {
                EVT_KEY => {
                    let k = unsafe { rec.Event.KeyEvent };
                    let ke = vtinput::KeyEvent {
                        virtual_key_code: k.wVirtualKeyCode,
                        virtual_scan_code: k.wVirtualScanCode,
                        unicode_char: unsafe { k.uChar.UnicodeChar },
                        key_down: k.bKeyDown.as_bool(),
                        control_key_state: k.dwControlKeyState,
                        repeat_count: k.wRepeatCount,
                    };
                    write_data(tx, Stream::Pty, &vtinput::encode_key_event(&ke))?;
                }
                EVT_WINDOW_BUFFER_SIZE => {
                    // The record carries only the scrollback buffer size; the agent needs the
                    // visible window, so re-query it.
                    let (cols, rows) = console_size(stdout);
                    let r = size_to_resize(cols, rows);
                    write_frame(tx, FrameKind::Resize, &r.encode())?;
                }
                EVT_MOUSE => {
                    let m = unsafe { rec.Event.MouseEvent };
                    let mev = vtinput::MouseEvent {
                        x: m.dwMousePosition.X,
                        y: m.dwMousePosition.Y,
                        button_state: m.dwButtonState,
                        control_key_state: m.dwControlKeyState,
                        event_flags: m.dwEventFlags,
                    };
                    if gate.forward.load(Ordering::Relaxed) {
                        let sgr = enc.encode_sgr(&mev);
                        if !sgr.is_empty() {
                            write_data(tx, Stream::Pty, &sgr)?;
                        }
                    } else {
                        // Forwarding off: keep the encoder's view clean so a later enable
                        // starts fresh (no unmatched release for a button held across the
                        // enable boundary).
                        enc.reset();
                    }
                }
                // Forward focus in/out as `CSI I`/`CSI O`, but ONLY when the shell enabled
                // ?1004 — else focus-naive programs would see stray `ESC[I`/`ESC[O`. A focus
                // record arriving while the gate is closed falls through to the `_` arm.
                EVT_FOCUS if gate.focus.load(Ordering::Relaxed) => {
                    let focused = unsafe { rec.Event.FocusEvent }.bSetFocus.0 != 0;
                    let seq: &[u8] = if focused { b"\x1b[I" } else { b"\x1b[O" };
                    write_data(tx, Stream::Pty, seq)?;
                }
                // MENU (the shim's own wake record, [`wake_console_input`]) and anything else: ignored.
                _ => {}
            }
        }
        Ok(())
    }
}

/// Ask the person at this console `request`, on the console's own screen, and send the answer. An error when the
/// connection can no longer be written to, so the worker is over: the first write that failed, whatever came after it.
///
/// What is drained before the question, and what is refused, is [`ask_consent`]'s. `stopping` ends the question as a
/// refusal. So does the agent's withdrawal of it ([`ConsentSlot::withdraw`]), but then no answer is sent: the agent
/// asks nothing any more, and the worker goes back to relaying keys.
fn ask_person(
    stdin: HANDLE,
    stdout: HANDLE,
    request: &ConsentRequest,
    consent: &ConsentSlot,
    stopping: &AtomicBool,
    relay: &mut RecordRelay<'_>,
) -> anyhow::Result<()> {
    ask_person_on(
        &mut ConsoleInput(stdin),
        &mut |text| write_console(stdout, text),
        request,
        consent,
        stopping,
        relay,
    )
}

/// [`ask_person`] on the console's input queue and a way to write to its screen, which a test stands in for. The size
/// sent is that of `relay`'s console.
fn ask_person_on(
    queue: &mut impl InputQueue,
    write: &mut dyn FnMut(&str) -> windows::core::Result<()>,
    request: &ConsentRequest,
    consent: &ConsentSlot,
    stopping: &AtomicBool,
    relay: &mut RecordRelay<'_>,
) -> anyhow::Result<()> {
    let _in_question = consent.in_question();
    let question = text::consent_question(&request.command, &request.cwd, text::CONSENT_ANSWER_LINE);
    let mut relay_failure = None;
    let answer = ask_consent(
        queue,
        write,
        &mut |records| match relay.relay(records) {
            Ok(()) => true,
            Err(e) => {
                relay_failure.get_or_insert(e);
                false
            }
        },
        &question,
        &text::CONSENT_ALLOWING_ANSWERS,
        &|| stopping.load(Ordering::Relaxed) || consent.withdrawn(),
    )
    .unwrap_or_else(|e| {
        tracing::warn!("the consent question could not be put on the console, so it is refused: {e}");
        ConsentAnswer::Refuse
    });
    send_outcome(
        &mut *relay.tx,
        consent.finish(request.id, answer),
        console_size(relay.stdout),
        relay_failure,
    )
}

/// Send the console's size, and then the answer if there is one. The question's own resize records were taken from the
/// console's queue, so the size the agent has may be stale; it is given before the answer, so that the command an
/// `Allow` starts is started at the size the person has, and the session is repainted at it. A question the agent
/// withdrew has no answer, and took the resize records all the same.
///
/// `relay_failure`: the records drained before the question could not be relayed, so the question was never shown
/// and the connection is broken. Nothing is sent, and that failure is the error.
fn send_outcome(
    tx: &mut impl std::io::Write,
    reply: Option<ConsentReply>,
    (cols, rows): (u16, u16),
    relay_failure: Option<anyhow::Error>,
) -> anyhow::Result<()> {
    if let Some(e) = relay_failure {
        return Err(e);
    }
    let sent = write_frame(tx, FrameKind::Resize, &size_to_resize(cols, rows).encode()).and_then(|()| match reply {
        Some(reply) => write_frame(tx, FrameKind::ConsentAnswer, &reply.encode()?),
        None => Ok(()),
    });
    sent.map_err(|e| e.context("the consent question's outcome could not be sent"))
}

/// Wake a parked `ReadConsoleInputW` by injecting one MENU record, which the console queues as it is written and
/// `ReadConsoleInputW` returns. The relay ignores records of that kind whatever they hold, wherever one is
/// read: for the stop that woke the worker, or left in the queue after a question and read later. More reliable for
/// console reads than `CancelSynchronousIo` (which may not cancel a parked console wait).
///
/// A write that fails is logged and nothing else: the worker is then woken only by the next record of the console,
/// and a withdrawal that waits for the worker waits as long.
fn wake_console_input(stdin_raw: isize) {
    let rec = wake_record();
    let stdin = HANDLE(stdin_raw as *mut core::ffi::c_void);
    let mut written = 0u32;
    // SAFETY: the handle is the console's input, live for the call; `rec` and `written` are valid for it.
    let result = unsafe { WriteConsoleInputW(stdin, std::slice::from_ref(&rec), &mut written) };
    match result {
        Err(e) => tracing::warn!(
            "the console input could not be woken ({e}), so the input worker is woken only by the next key or other record of the console"
        ),
        Ok(()) if written == 0 => tracing::warn!(
            "the console input could not be woken (no record was written), so the input worker is woken only by the next key or other record of the console"
        ),
        Ok(()) => {}
    }
}

fn wake_record() -> INPUT_RECORD {
    INPUT_RECORD {
        EventType: EVT_MENU,
        Event: INPUT_RECORD_0 {
            MenuEvent: MENU_EVENT_RECORD { dwCommandId: 0 },
        },
    }
}

/// Current visible window size (cols, rows) from the console, or an 80×24 default if the
/// query fails (e.g. a redirected handle).
fn console_size(stdout: HANDLE) -> (u16, u16) {
    unsafe {
        let mut sbi = CONSOLE_SCREEN_BUFFER_INFO::default();
        if GetConsoleScreenBufferInfo(stdout, &mut sbi).is_ok() {
            let w = sbi.srWindow;
            vtinput::win_size(w.Left, w.Top, w.Right, w.Bottom)
        } else {
            (80, 24)
        }
    }
}

#[cfg(test)]
#[path = "shim_pty_tests.rs"]
mod shim_pty_tests;
