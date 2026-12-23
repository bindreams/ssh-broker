//! protocol: length-prefixed typed frames + handshake (pure logic, host-testable).
//!
//! Wire frame: `[kind: u8][len: u32-LE][payload: len bytes]` — a 5-byte header
//! followed by `len` payload bytes. Chosen over a delimiter scheme because the
//! terminal data stream is arbitrary binary that would otherwise need escaping.

use serde::{Deserialize, Serialize};

use crate::shell::pack::MAX_LINE_UNITS;

pub const HEADER_LEN: usize = 5;
/// Guard against absurd allocations from a malformed/hostile length prefix (1 MiB).
pub const MAX_FRAME: u32 = 1 << 20;

/// The agent's answer: after a [`Mode::Pty`] or [`Mode::Exec`] handshake the agent's first frame is its answer.
/// `Serving` (no payload) means the session's process has started. `HandBack` (payload: the cause, UTF-8) means it
/// starts nothing and the client should run the session itself. A refusal is the other possible start: data
/// frames (the shell's warnings, then the reason on stderr) and `Exit`, never `Serving`. Any first frame ends
/// the client's wait, and a client sends no input before it. `Serving` and `HandBack` anywhere but first are protocol errors. [`Mode::Logout`] is not answered this
/// way. A `Request` is answered the same way (a refusal, or `Serving` once the command has started, then its output
/// and its exit code), and that is how the client tells "ran" from "did not run".
///
/// `Request` (payload: an [`ElevationRequest`]) is a first frame instead of a handshake, on the request socket
/// only; the agent reads it as it reads a handshake, and in a stream it is a protocol error.
///
/// `Consent` (agent to shim, payload: a [`ConsentRequest`]) is the question of a session that has a terminal, and
/// `ConsentAnswer` (shim to agent, payload: a [`ConsentReply`]) its answer, which carries the question's number. The
/// agent sends no output frame after `Consent` until it has the answer, and keeps the input frames that reach it while
/// it waits for the session.
/// `ConsentWithdrawn` (agent to shim, payload: a [`ConsentWithdrawal`]) says the agent asks no longer the question
/// it names: it ended without an answer from the shim, which takes it off its console and sends none, and the agent
/// writes it before the screen goes back to the session. It ends only the question it names: with that one not open
/// it is ignored.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Handshake = 0,
    Data = 1,
    Resize = 2,
    Exit = 3,
    Serving = 4,
    HandBack = 5,
    Request = 6,
    Consent = 7,
    ConsentAnswer = 8,
    ConsentWithdrawn = 9,
}

impl FrameKind {
    fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Handshake),
            1 => Some(Self::Data),
            2 => Some(Self::Resize),
            3 => Some(Self::Exit),
            4 => Some(Self::Serving),
            5 => Some(Self::HandBack),
            6 => Some(Self::Request),
            7 => Some(Self::Consent),
            8 => Some(Self::ConsentAnswer),
            9 => Some(Self::ConsentWithdrawn),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub kind: FrameKind,
    pub len: u32,
}

impl FrameHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0] = self.kind as u8;
        b[1..5].copy_from_slice(&self.len.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> anyhow::Result<Self> {
        anyhow::ensure!(b.len() >= HEADER_LEN, "short header: {} < {HEADER_LEN}", b.len());
        let kind = FrameKind::from_u8(b[0]).ok_or_else(|| anyhow::anyhow!("bad frame kind {}", b[0]))?;
        let len = u32::from_le_bytes([b[1], b[2], b[3], b[4]]);
        anyhow::ensure!(len <= MAX_FRAME, "frame too large: {len} > {MAX_FRAME}");
        Ok(Self { kind, len })
    }
}

/// DATA-frame stream tag (the first payload byte). PTY mode uses a single merged
/// terminal stream; EXEC mode keeps stdin/stdout/stderr separate (SSH preserves
/// stderr as a distinct channel).
///
/// EXEC convention: an empty-payload `DATA(Stdin)` frame is the shim's **stdin-EOF
/// marker** — it tells the agent to close the child's stdin (so a reader like `sort`
/// finishes) while keeping the connection open for stdout/stderr/EXIT. A full socket
/// close is the distinct *disconnect* signal (the agent kills the child).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Pty = 0,
    Stdin = 1,
    Stdout = 2,
    Stderr = 3,
}

impl Stream {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Pty),
            1 => Some(Self::Stdin),
            2 => Some(Self::Stdout),
            3 => Some(Self::Stderr),
            _ => None,
        }
    }
}

/// RESIZE payload (PTY only): new console size, applied via `ResizePseudoConsole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resize {
    pub cols: u16,
    pub rows: u16,
}

impl Resize {
    pub fn encode(&self) -> [u8; 4] {
        let mut b = [0u8; 4];
        b[0..2].copy_from_slice(&self.cols.to_le_bytes());
        b[2..4].copy_from_slice(&self.rows.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> anyhow::Result<Self> {
        anyhow::ensure!(b.len() >= 4, "short resize payload: {}", b.len());
        Ok(Self {
            cols: u16::from_le_bytes([b[0], b[1]]),
            rows: u16::from_le_bytes([b[2], b[3]]),
        })
    }
}

/// EXIT payload: the child's exit code. Carried as `i32` on the wire but the cast
/// from the OS `u32` (`GetExitCodeProcess`) is **bit-preserving**, so high-bit NTSTATUS
/// codes (e.g. `0xC0000142`) survive a round-trip back to `u32` at the shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitCode(pub i32);

impl ExitCode {
    pub fn encode(&self) -> [u8; 4] {
        self.0.to_le_bytes()
    }
    pub fn decode(b: &[u8]) -> anyhow::Result<Self> {
        anyhow::ensure!(b.len() >= 4, "short exit payload: {}", b.len());
        Ok(Self(i32::from_le_bytes([b[0], b[1], b[2], b[3]])))
    }
}

/// The environment variable in which the agent gives each session its own [`SessionId`]. It routes a request
/// to its session and proves nothing: a process of the same account at the same level can read another's.
pub const SESSION_VARIABLE: &str = "SSH_BROKER_SESSION";

/// A session's id: 128 random bits (see `agent::session::new_id`), shown as 32 lower-case hex digits. Never
/// repeated across agent runs.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionId([u8; 16]);

impl SessionId {
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The id `text` shows: exactly 32 lower-case hex digits, nothing around them. Anything else is `None`.
    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if digits.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = (hex_digit(*high)? << 4) | hex_digit(*low)?;
        }
        Some(Self(bytes))
    }
}

/// The value of one lower-case hex digit.
fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl std::fmt::Debug for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionId({self})")
    }
}

/// The wire version; a peer of any other version is refused by name.
pub const PROTOCOL_VERSION: u16 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    Pty,
    Exec,
    /// End the user's background session (`ssh-broker logout`). Appended last: postcard encodes
    /// the variant index, so an installed agent keeps reading the first two.
    Logout,
}

/// Whether the agent starts the user's configured shell for the session, or the command as given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Launch {
    /// The shell from `config.yaml` (see [`crate::shell`]), with the command packed for it.
    Shell,
    /// The line in [`Handshake::command`] is spawned as it stands, with no shell in between.
    /// For ssh-broker's own callers (`doctor`'s probe) and tests; `command` is required.
    Direct,
}

/// What a login asked of elevation, in order of privilege: its variable [`ElevationPolicy::VARIABLE`].
/// Whether a token is elevated is [`crate::socket_loc::Elevation`]; this is what the login wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElevationPolicy {
    /// An unelevated session, and `ssh-broker elevate` in it is refused.
    Never,
    /// An unelevated session, and `ssh-broker elevate` asks the person at the terminal. The default
    /// ([`ElevationPolicy::DEFAULT`]).
    Prompt,
    /// An unelevated session, and `ssh-broker elevate` in it is granted without asking.
    AutoApprove,
    /// An elevated session: the agent's own token. Refused where the agent is below High.
    Always,
}

impl ElevationPolicy {
    /// The environment variable sshd hands the shim when the login set it.
    pub const VARIABLE: &'static str = "SSH_BROKER_ELEVATION";

    /// The level a login that asked for none is given, wherever one is needed: `asked.unwrap_or(DEFAULT)`.
    /// A login that asked for none is not one that asked for this ([`Handshake::elevation`]).
    pub const DEFAULT: ElevationPolicy = ElevationPolicy::Prompt;

    /// The policy `value` of [`Self::VARIABLE`] names. Exactly the four words, in lower case: anything else,
    /// a different case, padding or an empty value included, is an error, since a guess would give the login
    /// a level it did not ask for. A login that set nothing has no value to parse.
    pub fn parse(value: &std::ffi::OsStr) -> Result<Self, UnknownPolicy> {
        match value.to_str() {
            Some("never") => Ok(Self::Never),
            Some("prompt") => Ok(Self::Prompt),
            Some("auto-approve") => Ok(Self::AutoApprove),
            Some("always") => Ok(Self::Always),
            _ => Err(UnknownPolicy {
                value: value.to_string_lossy().into_owned(),
            }),
        }
    }
}

/// A value of [`ElevationPolicy::VARIABLE`] that is none of the four words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownPolicy {
    /// The value's text, with any byte that is not Unicode replaced.
    pub value: String,
}

impl std::fmt::Display for UnknownPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} is not an elevation policy", self.value)
    }
}

impl std::error::Error for UnknownPolicy {}

/// The first frame on a connection (a HANDSHAKE-kind frame whose payload is this
/// struct, `postcard`-serialized). The shim fills `term`/`cwd` and the allow-listed
/// `env`. The agent applies the working directory; `TERM` and the rest of the SSH session's
/// environment are not propagated yet. Raw DATA frames are NOT routed through serde — only
/// this header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handshake {
    pub version: u16,
    pub mode: Mode,
    pub cols: u16,
    pub rows: u16,
    pub term: String,
    pub cwd: String,
    pub command: Option<String>,
    pub env: Vec<(String, String)>,
    pub launch: Launch,
    /// What the login asked of elevation; `None` for a login that did not set [`ElevationPolicy::VARIABLE`]. What it
    /// is given is decided by `account::step_down`.
    pub elevation: Option<ElevationPolicy>,
    /// What the user is to be told about this session ahead of its shell, a text a line, without line ends. The agent
    /// shows each as it is: it goes back to the terminal of the client that sent it. The shim sends what it knows of
    /// the background session it has just started; a [`Launch::Direct`] session has none.
    pub notices: Vec<String>,
}

impl Handshake {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        Ok(postcard::to_stdvec(self)?)
    }
    pub fn decode(b: &[u8]) -> anyhow::Result<Self> {
        // `version` is the first field: read it alone, so a peer of another version is refused
        // by name instead of failing on a field it does not have.
        let (version, _) = postcard::take_from_bytes::<u16>(b)?;
        anyhow::ensure!(
            version == PROTOCOL_VERSION,
            "protocol version mismatch: peer {version} != ours {PROTOCOL_VERSION}"
        );
        Ok(postcard::from_bytes(b)?)
    }

    /// A minimal interactive-PTY handshake, used as a `..Handshake::pty_default()` base in tests
    /// and by `make_handshake`. Its launch is [`Launch::Direct`]: the base for a raw spawn. It asks for
    /// [`ElevationPolicy::DEFAULT`] by name: an agent at High gives it the unelevated token or refuses, one
    /// below High its own; a test that needs the agent's own token at High passes [`ElevationPolicy::Always`].
    pub fn pty_default() -> Self {
        Self {
            version: PROTOCOL_VERSION,
            mode: Mode::Pty,
            cols: 80,
            rows: 24,
            term: "xterm-256color".into(),
            cwd: String::new(),
            command: None,
            env: Vec::new(),
            launch: Launch::Direct,
            elevation: Some(ElevationPolicy::DEFAULT),
            notices: Vec::new(),
        }
    }
}

/// The most UTF-16 units a request's working directory may have (a path of the system's own limit). A command is
/// held to the command line's limit (32,767 units with its terminator, the session's own line's).
pub const MAX_ELEVATION_UNITS: usize = 32_767;

/// What `ssh-broker elevate` sends on `request.sock`, as the payload of a [`FrameKind::Request`] frame. Everything in
/// it comes from a process below High: read it strictly ([`ElevationRequest::decode`]), judge it
/// ([`ElevationRequest::check`]); see the module doc of `agent::requests`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationRequest {
    /// First, so that a peer of another version is refused by name ([`ElevationRequest::decode`]).
    pub version: u16,
    /// The caller's [`SESSION_VARIABLE`], as it shows a [`SessionId`].
    pub session: String,
    /// The line as typed after `elevate`, its program replaced by the quoted absolute path the client found.
    pub command: String,
    /// The working directory to run it in.
    pub cwd: String,
    /// `elevate --terminal`: the command gets a pseudoconsole of its own that owns the session's screen while it
    /// runs. Otherwise its input is closed and its output comes back on this connection.
    pub terminal: bool,
}

impl ElevationRequest {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        Ok(postcard::to_stdvec(self)?)
    }

    /// The request `b` holds, and nothing else: bytes after it are an error. A peer of another version is refused
    /// by its number, before the rest is read.
    pub fn decode(b: &[u8]) -> anyhow::Result<Self> {
        let (version, _) = postcard::take_from_bytes::<u16>(b)?;
        anyhow::ensure!(
            version == PROTOCOL_VERSION,
            "protocol version mismatch: peer {version} != ours {PROTOCOL_VERSION}"
        );
        let (request, rest) = postcard::take_from_bytes::<Self>(b)?;
        anyhow::ensure!(rest.is_empty(), "{} byte(s) after the request", rest.len());
        Ok(request)
    }

    /// The session this request names, if the request is one the agent may act on: a [`SessionId`], a command that
    /// is not empty and whose program is an absolute path (the file is not looked for: starting it reports that), a
    /// command of fewer than 32,767 UTF-16 units (`CreateProcessW` counts its terminator in them, as
    /// the session's own line does), a working directory of at most [`MAX_ELEVATION_UNITS`], and no NUL anywhere.
    /// The error says which field.
    pub fn check(&self) -> anyhow::Result<SessionId> {
        let session = SessionId::parse(&self.session)
            .ok_or_else(|| anyhow::anyhow!("the session is not a session id of this program"))?;
        anyhow::ensure!(!self.command.is_empty(), "the command is empty");
        for (field, text) in [("command", &self.command), ("working directory", &self.cwd)] {
            anyhow::ensure!(!text.contains('\0'), "the {field} holds a NUL");
        }
        let units = self.command.encode_utf16().count();
        anyhow::ensure!(
            units < MAX_LINE_UNITS,
            "the command is {units} UTF-16 units, at or over the limit of {MAX_LINE_UNITS} (with its terminator)"
        );
        let units = self.cwd.encode_utf16().count();
        anyhow::ensure!(
            units <= MAX_ELEVATION_UNITS,
            "the working directory is {units} UTF-16 units, over the limit of {MAX_ELEVATION_UNITS}"
        );
        let (program, _) = crate::cmdline::split_program(&self.command);
        anyhow::ensure!(
            crate::shell::is_absolute_windows(std::path::Path::new(program)),
            "the program of the command is not an absolute path: {program:?}"
        );
        Ok(session)
    }
}

/// What the agent asks the session's shim on its connection, as the payload of a [`FrameKind::Consent`] frame: a
/// program of the session asks to run `command` as administrator. The shim shows both fields to the person at the
/// terminal, cleaned (`offer::text::consent_question`); neither is used as anything else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRequest {
    /// First, so that a peer of another version is refused by name ([`ConsentRequest::decode`]).
    pub version: u16,
    /// The question's number: the agent numbers the questions of a session from 1. The shim echoes it in its answer
    /// ([`ConsentReply`]) and the agent's withdrawal names it ([`ConsentWithdrawal`]), so that an answer or a
    /// withdrawal belongs to this question and no other.
    pub id: u32,
    /// The command line that would run, as the agent would start it.
    pub command: String,
    /// The folder it would run in.
    pub cwd: String,
}

impl ConsentRequest {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        Ok(postcard::to_stdvec(self)?)
    }

    /// The request `b` holds, and nothing else: bytes after it are an error. A peer of another version is refused
    /// by its number, before the rest is read.
    pub fn decode(b: &[u8]) -> anyhow::Result<Self> {
        let (version, _) = postcard::take_from_bytes::<u16>(b)?;
        anyhow::ensure!(
            version == PROTOCOL_VERSION,
            "protocol version mismatch: peer {version} != ours {PROTOCOL_VERSION}"
        );
        let (request, rest) = postcard::take_from_bytes::<Self>(b)?;
        anyhow::ensure!(rest.is_empty(), "{} byte(s) after the consent request", rest.len());
        Ok(request)
    }
}

/// What the person said to a [`ConsentRequest`]. The shim sends `Allow` for the allowing answer and `Refuse` for
/// everything else, including no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsentAnswer {
    Allow,
    Refuse,
}

/// The payload of a [`FrameKind::ConsentAnswer`] frame: the [`ConsentAnswer`] to the question numbered `id`
/// ([`ConsentRequest::id`]). The agent applies it to that question only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentReply {
    pub id: u32,
    pub answer: ConsentAnswer,
}

impl ConsentReply {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        Ok(postcard::to_stdvec(self)?)
    }

    /// The reply `b` holds, and nothing else: another variant, too few bytes, or bytes after it are errors.
    pub fn decode(b: &[u8]) -> anyhow::Result<Self> {
        let (reply, rest) = postcard::take_from_bytes::<Self>(b)?;
        anyhow::ensure!(rest.is_empty(), "{} byte(s) after the consent answer", rest.len());
        Ok(reply)
    }
}

/// The payload of a [`FrameKind::ConsentWithdrawn`] frame: the agent asks no longer the question numbered `id`
/// ([`ConsentRequest::id`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentWithdrawal {
    pub id: u32,
}

impl ConsentWithdrawal {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        Ok(postcard::to_stdvec(self)?)
    }

    /// The withdrawal `b` holds, and nothing else: too few bytes, or bytes after it, are errors.
    pub fn decode(b: &[u8]) -> anyhow::Result<Self> {
        let (withdrawal, rest) = postcard::take_from_bytes::<Self>(b)?;
        anyhow::ensure!(rest.is_empty(), "{} byte(s) after the consent withdrawal", rest.len());
        Ok(withdrawal)
    }
}

/// A fully-reassembled frame: its kind plus the payload bytes (header stripped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

/// Write one length-prefixed frame (`[header][payload]`) to `w`.
pub fn write_frame<W: std::io::Write>(w: &mut W, kind: FrameKind, payload: &[u8]) -> anyhow::Result<()> {
    anyhow::ensure!(
        payload.len() as u64 <= MAX_FRAME as u64,
        "payload too large: {} > {MAX_FRAME}",
        payload.len()
    );
    let header = FrameHeader {
        kind,
        len: payload.len() as u32,
    };
    w.write_all(&header.encode())?;
    w.write_all(payload)?;
    Ok(())
}

/// Incremental frame reassembler: feed arbitrary byte chunks via `push`, pull whole
/// frames via `next_frame`. Carries a residual buffer across chunk boundaries so a
/// frame split across reads (or several frames in one read) is handled correctly.
#[derive(Default)]
pub struct FrameReader {
    buf: Vec<u8>,
    frames_read: u64,
}

impl FrameReader {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }
    /// Bytes buffered but not yet consumed into a complete frame. After draining all
    /// available frames, a non-zero value at EOF means the stream was cut mid-frame.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }
    /// How many frames [`Self::next_frame`] has yielded since the reader was made: over the whole
    /// connection, however many reads or pump calls it took. A frame just yielded is the connection's
    /// first when this is 1.
    pub fn frames_read(&self) -> u64 {
        self.frames_read
    }
    /// `Ok(Some(frame))` once a whole frame is buffered; `Ok(None)` if more bytes are
    /// needed; `Err` on a malformed header (bad kind / oversize length).
    pub fn next_frame(&mut self) -> anyhow::Result<Option<Frame>> {
        if self.buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let header = FrameHeader::decode(&self.buf[..HEADER_LEN])?;
        let total = HEADER_LEN + header.len as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload = self.buf[HEADER_LEN..total].to_vec();
        self.buf.drain(..total);
        self.frames_read += 1;
        Ok(Some(Frame {
            kind: header.kind,
            payload,
        }))
    }
}

/// Read exactly one whole frame from `r`, using `fr`'s residual buffer. Any bytes
/// read past the end of this frame stay in `fr`, so a caller can hand the SAME
/// `FrameReader` to `pump_decode` afterwards without losing pipelined data (e.g. a
/// DATA frame sent in the same write as the HANDSHAKE). Errors on EOF before a
/// complete frame, or on a malformed header.
pub fn read_one_frame(r: &mut impl std::io::Read, fr: &mut FrameReader) -> anyhow::Result<Frame> {
    loop {
        if let Some(frame) = fr.next_frame()? {
            return Ok(frame);
        }
        let mut buf = [0u8; 8192];
        // `Interrupted` is non-fatal and retryable per `Read::read`'s contract: a signal
        // arriving mid-read, not a truncated handshake. Retrying a specific self-clearing
        // condition, not a bounded retry loop.
        let n = loop {
            match r.read(&mut buf) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        };
        anyhow::ensure!(n > 0, "unexpected EOF before a complete frame");
        fr.push(&buf[..n]);
    }
}

#[cfg(test)]
#[path = "protocol_tests.rs"]
mod protocol_tests;
