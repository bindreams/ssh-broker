//! shim: the SSH `DefaultShell` (default action). Relays the terminal/streams to
//! the agent over AF_UNIX; fails open to a local shell if the agent is unreachable.

use crate::cmdline::{Login, RawExec};
use crate::offer::text;
use crate::protocol::{ElevationPolicy, FrameKind, FrameReader, Handshake, Launch, Mode, Resize, Stream, write_frame};
use crate::relay::{FrameSink, Outcome, PumpError, pump_decode, write_data};
use crate::shell::{self, Session};
use crate::socket_loc::StepDown;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

/// Shim entrypoint. `exec` is `Some(command)` for the `-c "cmd"` EXEC path, `None`
/// for an interactive PTY session. The Windows path connects to the agent and relays;
/// elsewhere there is no session-1 console to relay.
pub fn run(exec: Option<RawExec>) -> anyhow::Result<()> {
    #[cfg(windows)]
    return crate::shim_pty::run_on(exec, crate::cmdline::detect);

    #[cfg(not(windows))]
    {
        let _ = exec;
        anyhow::bail!("the shim relays the session-1 console and runs only on Windows")
    }
}

/// The command line to hand to `CreateProcessW`.
///
/// The command is relayed as the client sent it, minus its leading [`BOUNDARY`] characters:
/// `CreateProcessW` fails on a line that starts with one (`ERROR_INVALID_PARAMETER` for space or
/// tab; a CR or LF is read as part of the program name). Nothing trailing is trimmed, so programs that read their
/// raw command line (`cmd /c echo a   `) see it. A trailing line break after a bare program name
/// therefore fails like a misspelled program; no string rule can tell which shapes
/// `CreateProcessW` would run as sent, since it depends on the files on disk. Both spawn sites
/// (`pipes::ExecChild::spawn` and `shim_pty::start_local`) call this.
pub fn spawn_line(command: &str) -> &str {
    command.trim_start_matches(BOUNDARY)
}

/// Space, tab, CR and LF: the characters trimmed from the start of a spawn line, and the only ones
/// a blank command may consist of. Space and tab are what Windows separates arguments on; CR and LF
/// are included because a line break is blank to a shell. Deliberately NOT Rust's `trim`, whose Unicode `White_Space` set would strip
/// characters this pipeline treats as part of an argument.
pub const BOUNDARY: [char; 4] = [' ', '\t', '\r', '\n'];

/// Whether an exec command is empty or only [`BOUNDARY`] characters. Such a command runs nothing
/// and exits 0, as the shell does for `-c ""`; `CreateProcessW` would fail on it. It is checked
/// once, at the top of `shim_pty::run_on`, before anything connects to the agent.
///
/// A blank command stays an exec request rather than becoming an interactive one: `ssh host " "`
/// is a genuine exec (measured against a stock client, only `ssh host ""` degrades to an
/// interactive session), and mapping it to `None` would hand the caller a shell REPL on the SSH
/// channel.
pub fn is_blank_command(command: &str) -> bool {
    command.trim_matches(BOUNDARY).is_empty()
}

// ── EXEC relay ───────────────────────────────────────────────────────────────────────

/// Relay an EXEC session over an already-connected, split transport: send the handshake,
/// forward `stdin` as `DATA(Stdin)` frames once the agent has answered `Serving`, and write the agent's
/// `Stdout`/`Stderr` (kept separate) to `out`/`err`, returning the child's exit code. For a caller that
/// cannot run the session itself, an agent that hands it back is an error.
///
/// The write half (`tx`) is held until AFTER the `EXIT` frame arrives, so it is not closed mid-run.
/// That matters because of the EXEC convention (see `protocol::Stream`): the agent treats a full
/// socket close as a *disconnect* and kills the child, whereas stdin-EOF is signalled by an empty
/// `DATA(Stdin)` marker. Closing `tx` at stdin EOF would therefore kill a child that is still
/// producing output.
pub fn run_exec_on<R, W, O, E, I>(rx: R, tx: W, hs: &Handshake, out: O, err: E, stdin: I) -> anyhow::Result<i32>
where
    R: Read,
    W: Write + Send + 'static,
    O: Write,
    E: Write,
    I: Read + Send + 'static,
{
    let keep_open = match start_exec_input(tx, hs)? {
        Started::Ready(keep) => keep,
        Started::Closed(e) => return Err(e),
    };
    let mut err = LineStream::new(err);
    let pumped = pump_exec(rx, out, &mut err, keep_open.forwarding(stdin));
    if let Some(cause) = pumped.handed_back() {
        anyhow::bail!("the agent handed the session back instead of running it: {cause}");
    }
    // Route the outcome through the shared exit-code policy so a dead agent (PeerClosed) is
    // 255 and a protocol error is 254 — never the in-band exit 1 that would be
    // indistinguishable from a real command's failure (e.g. `findstr`/`grep` no-match).
    Ok(pumped.finish(&mut err))
}

/// Read the agent's side of an EXEC session until its `EXIT` frame or the end of the connection. `forward` is
/// started when the agent answers `Serving` and never otherwise ([`KeepOpen::forwarding`]).
pub fn pump_exec<R: Read, O: Write, E: Write>(mut rx: R, out: O, err: E, forward: Forwarder) -> Pumped {
    pump_heard(
        &mut rx,
        &mut FrameReader::new(),
        &mut ExecOutSink {
            out,
            err,
            forward: Some(forward),
        },
    )
}

/// How a pump of the agent's frames ended, and whether the agent said anything first.
pub struct Pumped {
    pub outcome: Result<Outcome, PumpError>,
    /// At least one byte came from the agent before the pump ended.
    pub heard: bool,
}

/// The exit code of a client that stops because the agent broke the protocol: the code of a protocol
/// error (see [`map_outcome`]).
pub const PROTOCOL_VIOLATION_CODE: i32 = 254;

/// What a client says when two connections in a row that connected were closed without a byte. An agent
/// that follows the protocol closes a connection without a byte only while its listener is closing, so
/// the connect after that fails or reaches an agent that answers: this one is something else, such as
/// an older agent that does not know the request.
pub fn closed_twice_message(agent: Option<&std::path::Path>) -> String {
    let at = agent.map(|path| format!(" at {}", path.display())).unwrap_or_default();
    format!(
        "ssh-broker: the agent{at} closed the connection twice without answering; it may be a different ssh-broker version"
    )
}

impl Pumped {
    /// The connection ended without the agent having sent a byte: the agent was ending, or was gone,
    /// before it took this session, because an agent that is alive answers every connection it cannot
    /// serve (but for a socket that cannot be made a connection, which it closes: see
    /// `handle_connection_in`'s doc). An interactive session goes back to the path it takes when there is no agent; a command is
    /// never sent again, since the agent may have started it. A protocol or sink failure cannot happen
    /// without a byte.
    pub fn no_answer(&self) -> bool {
        !self.heard
            && match &self.outcome {
                Ok(Outcome::PeerClosed) => true,
                Err(PumpError::Transport(e)) => is_peer_gone(e.kind()),
                _ => false,
            }
    }

    /// A connection whose handshake could not be sent because the peer had closed it (see
    /// [`peer_gone`]): the agent never answered.
    pub fn closed(e: anyhow::Error) -> Pumped {
        let kind = peer_gone(&e).unwrap_or(std::io::ErrorKind::ConnectionReset);
        Pumped {
            outcome: Err(PumpError::Transport(std::io::Error::new(kind, e))),
            heard: false,
        }
    }

    /// Why the agent handed the session back, if it did: it started nothing, and the session is the shim's
    /// to run ([`Outcome::HandedBack`]).
    pub fn handed_back(&self) -> Option<&str> {
        match &self.outcome {
            Ok(Outcome::HandedBack(cause)) => Some(cause),
            _ => None,
        }
    }

    /// The client's exit code (see [`map_outcome`]). Every end but an exit status first writes one line on `stderr`
    /// naming the cause, [`text::agent_ended_unanswered`] and 255 for a connection the agent ended before a byte
    /// ([`Pumped::no_answer`]); the line starts a line of its own, and one that cannot be written leaves the code as
    /// it is. Take a session's hand-back ([`Pumped::handed_back`]) before calling this, and an unanswered connection
    /// that is to be tried again.
    pub fn finish<W: Write>(self, stderr: &mut LineStream<W>) -> i32 {
        if self.no_answer() {
            stderr.say(text::agent_ended_unanswered());
            return 255;
        }
        let line = match &self.outcome {
            Ok(Outcome::PeerClosed) => Some(text::agent_closed_without_exit_status().to_owned()),
            Err(e) if e.peer_gone() => Some(text::agent_connection_failed(&error_chain(e))),
            Err(e) => Some(text::agent_answer_not_relayed(&error_chain(e))),
            Ok(Outcome::HandedBack(cause)) => Some(text::request_handed_back(cause)),
            Ok(Outcome::Exited(_)) => None,
        };
        if let Some(line) = line {
            stderr.say(&line);
        }
        map_outcome(self.outcome)
    }
}

/// A stream that knows whether what was written to it last ended a line, so that a line of the client's own, after
/// the agent's output stopped in the middle of one, starts on a line of its own.
pub struct LineStream<W> {
    inner: W,
    mid_line: bool,
}

impl<W: Write> LineStream<W> {
    pub fn new(inner: W) -> LineStream<W> {
        LineStream { inner, mid_line: false }
    }

    /// Write `line` and a line end, after a line end of its own when the stream is in the middle of a line. A
    /// failure to write is ignored.
    pub fn say(&mut self, line: &str) {
        if self.mid_line {
            let _ = writeln!(self);
        }
        let _ = writeln!(self, "{line}");
    }
}

impl<W: Write> Write for LineStream<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if let Some(&last) = buf[..n].last() {
            self.mid_line = last != b'\n';
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// `e`'s message and those of its causes, joined by `: `. Every `PumpError` message already holds its source's, so
/// the chain is taken from the source's source on.
fn error_chain(e: &PumpError) -> String {
    use std::error::Error as _;
    let mut chain = e.to_string();
    let mut cause = e.source().and_then(|source| source.source());
    while let Some(next) = cause {
        chain.push_str(&format!(": {next}"));
        cause = next.source();
    }
    chain
}

/// Whether an I/O error kind says the peer closed or reset the connection.
fn is_peer_gone(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
    matches!(kind, ConnectionReset | ConnectionAborted | BrokenPipe)
}

/// The kind, if a failed write says the peer closed or reset the connection.
pub fn peer_gone(e: &anyhow::Error) -> Option<std::io::ErrorKind> {
    e.chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind)
        .find(|kind| is_peer_gone(*kind))
}

/// [`pump_decode`], noting whether the agent sent anything.
pub fn pump_heard<R: Read>(rx: &mut R, fr: &mut FrameReader, sink: &mut impl FrameSink) -> Pumped {
    let mut rx = Heard {
        inner: rx,
        heard: false,
    };
    let outcome = pump_decode(&mut rx, fr, sink);
    Pumped {
        outcome,
        heard: rx.heard,
    }
}

/// A reader that notes whether a read has returned a byte.
struct Heard<R> {
    inner: R,
    heard: bool,
}

impl<R: Read> Read for Heard<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.heard |= n > 0;
        Ok(n)
    }
}

/// What [`start_exec_input`] did.
pub enum Started<W> {
    /// The handshake went out. The session lasts while the guard does.
    Ready(KeepOpen<W>),
    /// The peer had closed the connection when the handshake went out.
    Closed(anyhow::Error),
}

/// Holds the write half of an EXEC connection open. The agent takes a close of the socket for a
/// disconnect and kills the command, so the half must outlive the end of the input, which ends the
/// thread that forwards it: it is dropped after the `EXIT` frame has arrived.
pub struct KeepOpen<W> {
    tx: Arc<Mutex<W>>,
}

/// What forwards a session's input, started when the agent says it serves ([`KeepOpen::forwarding`]).
pub type Forwarder = Box<dyn FnOnce() + Send>;

impl<W: Write + Send + 'static> KeepOpen<W> {
    /// The forwarding of `stdin` to this connection, up to an end-of-input marker, for [`pump_exec`] to start
    /// on a thread of its own once the agent answers `Serving`: input read before that answer would be lost
    /// to a shell that is not run, when the agent hands the session back. The thread is detached: a blocking
    /// read of stdin cannot be woken, and the process's exit reaps it.
    pub fn forwarding(&self, stdin: impl Read + Send + 'static) -> Forwarder {
        let tx = Arc::clone(&self.tx);
        Box::new(move || forward_stdin(stdin, tx))
    }
}

/// Send `hs` on `tx` and nothing else: input follows only after the agent's `Serving`.
pub fn start_exec_input<W: Write + Send + 'static>(mut tx: W, hs: &Handshake) -> anyhow::Result<Started<W>> {
    match write_frame(&mut tx, FrameKind::Handshake, &hs.encode()?) {
        Ok(()) => {}
        Err(e) if peer_gone(&e).is_some() => return Ok(Started::Closed(e)),
        Err(e) => return Err(e),
    }
    Ok(Started::Ready(KeepOpen {
        tx: Arc::new(Mutex::new(tx)),
    }))
}

/// Forward `stdin` to `DATA(Stdin)` frames; on EOF (or a read error, treated as EOF) send the
/// empty-`Stdin` EOF marker so a reader like `sort`/`findstr` finishes, without closing the connection.
/// Best-effort: a write failure means the peer is gone, so just stop.
fn forward_stdin<I: Read, W: Write>(mut stdin: I, tx: Arc<Mutex<W>>) {
    let mut buf = [0u8; 32 * 1024];
    loop {
        match stdin.read(&mut buf) {
            // `Interrupted` is retryable, not end-of-input. Folding it into the break would
            // send the stdin-EOF marker while the user is still typing.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut g = tx.lock().unwrap();
                if write_data(&mut *g, Stream::Stdin, &buf[..n]).is_err() {
                    return;
                }
            }
        }
    }
    let mut g = tx.lock().unwrap();
    let _ = write_data(&mut *g, Stream::Stdin, b""); // stdin-EOF marker
}

/// Routes the agent's decoded output streams to the EXEC writers, keeping stderr separate, and starts the
/// input's forwarding when the agent answers `Serving`.
struct ExecOutSink<O: Write, E: Write> {
    out: O,
    err: E,
    /// Taken by [`FrameSink::on_serving`]; still here if the agent never said it serves.
    forward: Option<Forwarder>,
}

impl<O: Write, E: Write> FrameSink for ExecOutSink<O, E> {
    fn on_serving(&mut self) -> anyhow::Result<()> {
        if let Some(forward) = self.forward.take() {
            std::thread::spawn(forward);
        }
        Ok(())
    }

    fn on_data(&mut self, stream: Stream, bytes: &[u8]) -> anyhow::Result<()> {
        // Flush after each frame: `std::io::stdout()` is a LineWriter, so newline-less or binary
        // output (e.g. a streaming command, or a relayed sftp protocol) would otherwise sit in
        // the buffer until a newline or process exit — hanging the client.
        match stream {
            Stream::Stderr => {
                self.err.write_all(bytes)?;
                self.err.flush()?;
            }
            _ => {
                self.out.write_all(bytes)?; // Stdout (Pty/Stdin not expected in EXEC)
                self.out.flush()?;
            }
        }
        Ok(())
    }
}

// ── PTY relay helpers (pure; the live console path is Windows-only, Phase 8) ───────────

/// Map a console size to a `RESIZE` frame — the seam between the Windows
/// `WINDOW_BUFFER_SIZE_EVENT` watcher and the wire, isolated so it is testable off-Windows.
pub fn size_to_resize(cols: u16, rows: u16) -> Resize {
    Resize { cols, rows }
}

/// Strips XTWINOPS window-manipulation sequences (`CSI <params> t`) from a VT byte stream.
/// The agent's ConPTY emits these (e.g. resize reports); relayed verbatim to a real client
/// terminal they trigger spurious window queries/prompts (iTerm2 prompts on every resize).
/// Stateful so a sequence split across reads is handled; every other byte — including all
/// non-`t` CSI sequences (colours, cursor moves) and non-CSI escapes (OSC/DCS) — passes
/// through byte-for-byte.
#[derive(Default)]
pub struct XtwinopsFilter {
    state: FilterState,
    /// Bytes of an in-progress `ESC [ … ` sequence whose final byte is not yet seen.
    pending: Vec<u8>,
}

#[derive(Default, PartialEq)]
enum FilterState {
    #[default]
    Normal,
    Esc, // saw ESC, awaiting '['
    Csi, // inside `ESC [ …`, accumulating until the final byte
}

impl XtwinopsFilter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Filter one chunk, returning the bytes to forward downstream.
    pub fn filter(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            match self.state {
                FilterState::Normal => self.begin(b, &mut out),
                FilterState::Esc => {
                    if b == b'[' {
                        self.state = FilterState::Csi;
                        self.pending.push(b);
                    } else {
                        // Not a CSI: release the held ESC, then reconsider this byte fresh.
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.state = FilterState::Normal;
                        self.begin(b, &mut out);
                    }
                }
                FilterState::Csi => match b {
                    0x20..=0x3F => self.pending.push(b), // parameter / intermediate bytes
                    0x40..=0x7E => {
                        // Final byte: the sequence is complete. Drop it iff it is XTWINOPS.
                        self.pending.push(b);
                        if b != b't' {
                            out.extend_from_slice(&self.pending);
                        }
                        self.pending.clear();
                        self.state = FilterState::Normal;
                    }
                    _ => {
                        // A byte outside the CSI grammar aborts it: emit what we held, then
                        // reconsider this byte (it may itself start a new escape).
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.state = FilterState::Normal;
                        self.begin(b, &mut out);
                    }
                },
            }
        }
        out
    }

    /// Process a byte from the `Normal` state: an ESC starts buffering, anything else passes.
    fn begin(&mut self, b: u8, out: &mut Vec<u8>) {
        if b == 0x1B {
            self.state = FilterState::Esc;
            self.pending.push(b);
        } else {
            out.push(b);
        }
    }
}

// ── mode selection + fail-open ─────────────────────────────────────────────────────

/// What the shim should do once it has tried to reach the agent.
#[derive(Debug, PartialEq, Eq)]
pub enum Fallback {
    /// The agent answered — relay this session to it.
    Relay,
    /// The agent is unreachable — fail open so the box is never locked out, and warn (to a log
    /// in PTY mode, to stderr in EXEC) that parity is unavailable. The session runs through the
    /// configured shell, as it would have under the agent ([`fail_open`]).
    LocalShellWithWarning,
}

/// Decide the shim's action from whether connecting to the agent failed. Isolated as a pure
/// function so the fail-open policy is unit-tested without a live socket.
pub fn decide_fallback(connect_err: bool) -> Fallback {
    if connect_err {
        Fallback::LocalShellWithWarning
    } else {
        Fallback::Relay
    }
}

/// Fail open: run the session locally, through the same shell and with the same packing as the
/// agent would have used, and return the exit code. `start` starts a line; `finish` waits for what
/// it started and returns its exit code. Only a failed `start` falls back to another line: once
/// the shell runs, a failure of `finish` is reported and nothing is run again.
///
/// Starts the session's lines with what [`crate::account::step_down`] returns for `unelevate(asked)`, called
/// once and first: `Refused` prints [`text::always_below_high`] and exits 255; an error is refused with
/// [`text::unelevated_unavailable`] when the login asked for a level; `Fallback` runs the shell with sshd's
/// token after [`text::unelevated_fallback`]. A replacement line is started with the same token.
///
/// The shell is resolved here, in the shim's own environment (`host`), by the one function the agent
/// uses ([`shell::plan`]). When the configured shell cannot be used, the built-in `cmd.exe` runs
/// instead and the reason goes to `stderr` first. A line that cannot be made, or a spawn that
/// fails, exits 255: this crate's code for a broker-side failure, which 1 would hide among a
/// command's own failures.
pub fn fail_open<T, K>(
    host: &dyn shell::Host,
    login: &Login,
    stderr: &mut dyn Write,
    unelevate: impl FnOnce(Option<ElevationPolicy>) -> anyhow::Result<StepDown<K>>,
    mut start: impl FnMut(&str, Option<&K>) -> Result<T, shell::StartError>,
    finish: impl FnOnce(T) -> anyhow::Result<i32>,
) -> i32 {
    let session = match &login.exec {
        Some(exec) => Session::Command {
            text: &exec.command,
            terminal: exec.terminal,
        },
        None => Session::Interactive,
    };
    // Nothing is relayed here and the console is not in raw mode, so every message the user must see
    // goes to stderr, in every mode: with no message, a session that ends at once says nothing.
    let tell = |stderr: &mut dyn Write, text: &str| {
        let _ = writeln!(stderr, "{text}");
    };
    let token = match unelevate(login.elevation) {
        Ok(StepDown::Token(token)) => Some(token),
        Ok(StepDown::Own) => None,
        Ok(StepDown::Fallback(cause)) => {
            tracing::warn!("fail-open could not prepare an unelevated session, so it keeps sshd's token: {cause}");
            tell(stderr, &text::unelevated_fallback(&cause));
            None
        }
        Ok(StepDown::Refused) => {
            tracing::error!("fail-open refused a login that asked for SSH_BROKER_ELEVATION=always below High");
            let _ = stderr.write_all(text::always_below_high().as_bytes());
            return 255;
        }
        Err(e) => {
            tracing::error!("fail-open could not prepare an unelevated session: {e:#}");
            tell(
                stderr,
                &text::unelevated_unavailable(login.elevation, &format!("{e:#}")),
            );
            return 255;
        }
    };
    let plan = match shell::plan(host, &session) {
        Ok(plan) => plan,
        Err(e) => {
            tracing::error!("fail-open could not make the shell's command line: {e:#}");
            tell(stderr, &format!("ssh-broker: could not run the command locally: {e:#}"));
            return 255;
        }
    };
    if let Some(notice) = plan.notice() {
        tracing::warn!("{notice}");
        tell(stderr, &notice);
    }
    // A replacement for a shell that cannot start is warned about by `start_or_fall_back` just before
    // it starts.
    let started = shell::start_or_fall_back(
        host,
        &session,
        &plan,
        |line| start(line, token.as_ref()),
        |replacement| {
            if let Some(notice) = replacement.notice() {
                tracing::warn!("{notice}");
                tell(&mut *stderr, &notice);
            }
        },
    )
    .and_then(|(started, configured)| finish(started).map(|code| (code, configured)));
    match started {
        Ok((code, configured)) => {
            // A configured shell that ends with the loader's "DLL not found" status has said nothing.
            if let Some(notice) = configured.and_then(|shell| shell.exit_notice(code)) {
                tracing::warn!("{notice}");
                tell(stderr, &notice);
            }
            code
        }
        Err(e) => {
            tracing::error!("fail-open spawn of {:?} failed: {e:?}", plan.command_line);
            tell(stderr, &format!("ssh-broker: could not run the command locally: {e}"));
            255
        }
    }
}

/// Map the relay outcome to the shim's process exit code. A clean exit propagates the child's
/// code verbatim (the later `i32`→`u32` at `process::exit` is bit-preserving, so an NTSTATUS
/// like `0xC0000142` survives); a peer that closed with no EXIT frame, or a protocol error,
/// map to distinct nonzero codes — never 0, so a dead agent can't masquerade as success.
///
/// Every [`PumpError`](crate::relay::PumpError) maps to 254 regardless of side, deliberately:
/// from the shim's position a sink failure (its own output breaking, or a frame it does not take)
/// is no more survivable than a lost agent. The distinction exists for the agent, which can keep a
/// session alive when only its sink failed.
pub fn map_outcome(outcome: Result<Outcome, crate::relay::PumpError>) -> i32 {
    match outcome {
        Ok(Outcome::Exited(code)) => code,
        Ok(Outcome::PeerClosed) => {
            tracing::error!("agent closed the connection before sending an exit code");
            255
        }
        // The callers that can run the session themselves take a hand-back before they ask for a code.
        Ok(Outcome::HandedBack(cause)) => {
            tracing::error!("agent handed the session or request back, which this caller cannot run itself: {cause}");
            PROTOCOL_VIOLATION_CODE
        }
        Err(e) => {
            tracing::error!("relay error: {e:?}");
            254
        }
    }
}

/// Build the handshake from the shim's inputs (pure; the Windows caller supplies `term` from
/// `$TERM` and `cols`/`rows` from the live console). A command without a terminal is an EXEC
/// session; a command with one (`ssh -t host cmd`) is a PTY session that carries the command.
/// `cwd` and `env` are empty: the agent supplies the session-1 working dir and profile env. `elevation` is
/// what the login asked for ([`ElevationPolicy::VARIABLE`]); `None`, that it set nothing.
pub fn make_handshake(
    exec: &Option<String>,
    terminal: bool,
    launch: Launch,
    term: String,
    cols: u16,
    rows: u16,
    elevation: Option<ElevationPolicy>,
) -> Handshake {
    Handshake {
        mode: if exec.is_some() && !terminal {
            Mode::Exec
        } else {
            Mode::Pty
        },
        cols,
        rows,
        term,
        cwd: String::new(),
        command: exec.clone(),
        env: Vec::new(),
        launch,
        elevation,
        ..Handshake::pty_default()
    }
}

// ── mouse-mode sniffer (pure; gates mouse forwarding) ──────────────────────────────

/// Observes the agent→client output stream for the shell enabling/disabling mouse tracking
/// and focus reporting, so the input side forwards those events ONLY when the shell wants them
/// (an ungated stream injects `ESC[<…M` / `ESC[I`/`ESC[O` bytes into naive programs).
/// Recognizes the DEC private modes `CSI ? <params> h|l`: tracking 1000/1002/1003, SGR encoding
/// 1006, and focus reporting 1004. Stateful, so a sequence split across reads is handled.
/// Observe-only — it never alters the bytes (the client terminal still receives and honors the
/// same sequences via `XtwinopsFilter`).
#[derive(Default)]
pub struct MouseModeSniffer {
    state: SniffState,
    private: bool,
    params: Vec<u32>,
    cur: u32,
    cur_has_digits: bool,
    tracking: u8, // bitset: 1000 → bit0, 1002 → bit1, 1003 → bit2
    sgr: bool,    // mode 1006 (SGR extended coordinates)
    focus: bool,  // mode 1004 (focus in/out reporting)
}

#[derive(Default, PartialEq)]
enum SniffState {
    #[default]
    Normal,
    Esc,
    Csi,
}

impl MouseModeSniffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a chunk of output bytes (does not modify or consume them).
    pub fn observe(&mut self, bytes: &[u8]) {
        for &b in bytes {
            match self.state {
                SniffState::Normal => {
                    if b == 0x1B {
                        self.state = SniffState::Esc;
                    }
                }
                SniffState::Esc => {
                    if b == b'[' {
                        self.reset_csi_accum();
                        self.state = SniffState::Csi;
                    } else if b != 0x1B {
                        self.state = SniffState::Normal;
                    }
                }
                SniffState::Csi => self.csi_byte(b),
            }
        }
    }

    fn csi_byte(&mut self, b: u8) {
        match b {
            b'?' => self.private = true,
            b'0'..=b'9' => {
                self.cur = self.cur.saturating_mul(10).saturating_add(u32::from(b - b'0'));
                self.cur_has_digits = true;
            }
            b';' => {
                self.params.push(self.cur);
                self.cur = 0;
                self.cur_has_digits = false;
            }
            0x40..=0x7E => {
                // Final byte. Apply only DEC-private set/reset (`?` … h|l).
                if self.cur_has_digits {
                    self.params.push(self.cur);
                }
                if self.private && (b == b'h' || b == b'l') {
                    let set = b == b'h';
                    for p in std::mem::take(&mut self.params) {
                        self.apply_mode(p, set);
                    }
                }
                self.end_csi();
            }
            0x20..=0x2F => {} // intermediate bytes: ignore
            _ => {
                // A control byte (or stray ESC) aborts the malformed sequence.
                self.end_csi();
                if b == 0x1B {
                    self.state = SniffState::Esc;
                }
            }
        }
    }

    fn apply_mode(&mut self, mode: u32, set: bool) {
        let bit = match mode {
            1000 => Some(0u8),
            1002 => Some(1),
            1003 => Some(2),
            1006 => {
                self.sgr = set;
                return;
            }
            1004 => {
                self.focus = set;
                return;
            }
            _ => None, // 1005/1015 etc. recognized-but-unsupported → leave SGR off (gate stays closed)
        };
        if let Some(bit) = bit {
            if set {
                self.tracking |= 1 << bit;
            } else {
                self.tracking &= !(1 << bit);
            }
        }
    }

    fn reset_csi_accum(&mut self) {
        self.private = false;
        self.params.clear();
        self.cur = 0;
        self.cur_has_digits = false;
    }

    fn end_csi(&mut self) {
        self.reset_csi_accum();
        self.state = SniffState::Normal;
    }

    /// Any of the tracking modes (1000/1002/1003) is enabled.
    pub fn tracking_on(&self) -> bool {
        self.tracking != 0
    }
    /// SGR extended coordinate mode (1006) is enabled.
    pub fn sgr_on(&self) -> bool {
        self.sgr
    }
    /// Focus-reporting mode (1004) is enabled — gate focus `CSI I`/`CSI O` events on this.
    pub fn focus_on(&self) -> bool {
        self.focus
    }
    /// Forward mouse events only when the shell enabled tracking AND SGR encoding — the only
    /// encoding `MouseEncoder` emits; sending SGR to a shell that asked for legacy X10 would
    /// corrupt it just as badly as unsolicited events.
    pub fn forward_mouse(&self) -> bool {
        self.tracking != 0 && self.sgr
    }
}

#[cfg(test)]
#[path = "shim_tests.rs"]
mod shim_tests;
