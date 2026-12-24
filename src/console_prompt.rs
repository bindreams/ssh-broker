//! console_prompt: the password prompt on the real console, and why the shim has no agent.
//!
//! The console is already in the raw mode the relay uses (`console_modes`), so the console echoes nothing and
//! Ctrl+C arrives as a key. Records are peeked one batch at a time and fed to `PasswordEntry`
//! (`batch`), except the last record of each peek, which is fed from the read that removes it (the
//! console may have merged a repeat into it since); only the records fed are taken from the
//! console's queue, and every copy is wiped.
//!
//! The same console also carries the consent question ([`ask_consent`]), which the session's shim writes and reads the
//! answer to itself.

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Console::{
    CONSOLE_SCREEN_BUFFER_INFO, GetConsoleMode, GetConsoleScreenBufferInfo, GetNumberOfConsoleInputEvents,
    GetStdHandle, INPUT_RECORD, PeekConsoleInputW, ReadConsoleInputW, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    WriteConsoleW,
};

use crate::consent_entry::{ConsentEntry, ConsentStep};
use crate::console_modes::ConsoleModes;
use crate::offer::Absence;
use crate::offer::text::{CONSENT_SCREEN_ENTER, no_stars};
use crate::password_entry::{PasswordEntry, ReadOutcome, Step, room_after};
use crate::protocol::ConsentAnswer;
use crate::socket_loc::SocketLocation;
use crate::userdir::NoProfile;

mod batch;
use batch::Batch;
pub(crate) use batch::InputQueue;
#[cfg(test)]
pub(crate) mod fake_queue;

/// Whether stdin and stdout are both a console: the precondition for a prompt. A session without
/// one is a login without a terminal and is never prompted, nor is its console mode touched.
pub fn console_available() -> bool {
    // SAFETY: plain queries on the process's standard handles.
    unsafe {
        let (Ok(stdin), Ok(stdout)) = (GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE)) else {
            return false;
        };
        let mut mode = windows::Win32::System::Console::CONSOLE_MODE(0);
        GetConsoleMode(stdin, &mut mode).is_ok() && GetConsoleMode(stdout, &mut mode).is_ok()
    }
}

/// The raw console, and the password being typed into it.
pub struct ConsolePrompt {
    batch: Batch,
    modes: ConsoleModes,
    entry: PasswordEntry,
}

impl ConsolePrompt {
    /// Put the console into raw mode. `Ok(None)` if there is no console (nothing was changed).
    pub fn enter() -> anyhow::Result<Option<ConsolePrompt>> {
        let modes = ConsoleModes::enter()?;
        if !modes.is_console {
            return Ok(None);
        }
        Ok(Some(ConsolePrompt {
            batch: Batch::new(),
            modes,
            entry: PasswordEntry::new(),
        }))
    }

    /// Hand the raw console on, for the relay that follows a successful logon. Input typed ahead of
    /// the prompt's end was never taken from the console's queue, so the relay reads it in order.
    pub(crate) fn into_modes(self) -> ConsoleModes {
        self.modes
    }

    /// Write `text` to the console (VT, CRLF line ends). It goes as UTF-16: raw UTF-8 bytes are read
    /// in the console's output code page, which is not UTF-8 unless something set it, and an account
    /// name with a non-ASCII letter then shows as other characters.
    pub fn write_text(&mut self, text: &str) {
        write_or_log(self.modes.stdout, text);
    }

    /// Write `line` and block until what is typed after it is a submitted password, an empty Enter, or a
    /// cancel, showing a star per character as far as the line has room. Of the console's input only the
    /// records up to the finishing one are taken: the rest stays queued for the next read or, once the
    /// prompt is over, for the relay.
    /// The error is the console input's failure (the SSH side is gone).
    pub fn read_password(&mut self, line: &str) -> Result<ReadOutcome, windows::core::Error> {
        let output = self.modes.stdout;
        read_password(
            &mut self.batch,
            &mut ConsoleInput(self.modes.stdin),
            &mut self.entry,
            line,
            &mut |text| write_or_log(output, text),
            &mut || cursor(output),
        )
    }
}

/// Where the cursor is on its line.
#[derive(Clone, Copy)]
struct Cursor {
    /// The columns of the console.
    width: i16,
    /// The cursor's, from 0.
    column: i16,
}

impl Cursor {
    /// How many stars fit after it.
    fn room(self) -> usize {
        room_after(self.width, self.column)
    }
}

fn cursor(output: HANDLE) -> windows::core::Result<Cursor> {
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: `info` is valid for the call; the handle is the console's output.
    unsafe { GetConsoleScreenBufferInfo(output, &mut info) }?;
    Ok(Cursor {
        width: info.dwSize.X,
        column: info.dwCursorPosition.X,
    })
}

/// Write `line`, feed `entry` from `queue`, `write` each echo, and end the line when the read ends or fails.
///
/// A new width of the console is looked at when the next character is typed or erased, not when it is reported: a
/// window dragged by its edge reports every width on the way. The line is then ended and begun anew if other stars
/// fit on it than are shown.
fn read_password(
    batch: &mut Batch,
    queue: &mut impl InputQueue,
    entry: &mut PasswordEntry,
    line: &str,
    write: &mut dyn FnMut(&str),
    cursor: &mut dyn FnMut() -> windows::core::Result<Cursor>,
) -> windows::core::Result<ReadOutcome> {
    let mut at = begin_line(entry, line, write, cursor);
    let mut resized = false;
    let mut typed = 0;
    let outcome = loop {
        match batch.step(queue, entry, &|| false) {
            Ok(Step::Continue) => {}
            Ok(Step::Echo(text)) => {
                let before = std::mem::replace(&mut typed, entry.typed());
                let now = if std::mem::take(&mut resized) {
                    cursor().ok().map(|now| Cursor {
                        width: now.width,
                        ..at.unwrap_or(now)
                    })
                } else {
                    at
                };
                if fits_as_before(line, at, now, before.max(typed)) {
                    if let Some(now) = now {
                        entry.show_up_to(now.room());
                    }
                    at = now;
                    write(&text);
                } else {
                    write("\r\n");
                    at = begin_line(entry, line, write, cursor);
                }
            }
            Ok(Step::Resized) => resized = true,
            Ok(Step::Done(outcome)) => break Ok(outcome),
            Err(e) => break Err(e),
        }
    };
    write("\r\n");
    outcome
}

/// Whether the stars of `typed` characters, which begin at `at` after `line`, are shown the same way when that place is
/// `now` (`None`: the console does not say).
///
/// If `line` itself had wrapped, the console has put it, and the place after it, elsewhere under a new width. It had
/// not if the stars begin at a column of at least its number of characters, which take at most two columns each.
fn fits_as_before(line: &str, at: Option<Cursor>, now: Option<Cursor>, typed: usize) -> bool {
    match (at, now) {
        (Some(at), Some(now)) if at.width == now.width => true,
        (Some(at), Some(now)) => at.column as usize >= line.chars().count() && typed <= at.room().min(now.room()),
        (None, None) => true,
        _ => false,
    }
}

/// Write `line` and the stars of what `entry` holds, as many as the line has room for. Returns where the stars begin;
/// `None` if the console did not say, which the person is told before the line they type on.
fn begin_line(
    entry: &mut PasswordEntry,
    line: &str,
    write: &mut dyn FnMut(&str),
    cursor: &mut dyn FnMut() -> windows::core::Result<Cursor>,
) -> Option<Cursor> {
    write(line);
    match cursor() {
        Ok(at) => {
            write(&entry.show_up_to(at.room()));
            Some(at)
        }
        Err(e) => {
            tracing::warn!("the console did not say how wide it is, so the password shows no stars: {e}");
            entry.show_up_to(0);
            write(&format!("\r\n{}{line}", no_stars(&e.to_string())));
            None
        }
    }
}

/// [`write_console`] for text whose loss changes nothing but the screen.
fn write_or_log(output: HANDLE, text: &str) {
    if let Err(e) = write_console(output, text) {
        tracing::debug!("the password prompt could not be written to the console: {e}");
    }
}

/// Write `text` to the console `output` as UTF-16, all of it. The error is the first write that failed or took
/// nothing.
pub(crate) fn write_console(output: HANDLE, text: &str) -> windows::core::Result<()> {
    let units: Vec<u16> = text.encode_utf16().collect();
    let mut rest = units.as_slice();
    while !rest.is_empty() {
        let mut written = 0u32;
        // SAFETY: `rest` and `written` are valid for the call; the handle is the console's output.
        unsafe { WriteConsoleW(output, rest, Some(&mut written), None) }?;
        if written == 0 {
            return Err(windows::core::Error::from_hresult(windows::Win32::Foundation::E_FAIL));
        }
        rest = &rest[written as usize..];
    }
    Ok(())
}

/// Take the console's screen and ask `question` on it: the person's answer is [`ConsentAnswer::Allow`] only for one
/// of `accepted`, without regard to case, and Enter. Anything else, Enter alone, Ctrl+C, a failed read and a `stop`
/// that turns true while the question waits, is [`ConsentAnswer::Refuse`], with no second question.
///
/// The answer is the next line that arrives after the question was asked. What the console had already received
/// before that, what was typed or pasted ahead and what the terminal answered to earlier queries, is the session's,
/// and nothing of it is discarded: every record queued at that moment is taken from the queue, without waiting, and
/// given to `relay` in order, before the question is written. `relay` says `false` when they could not be passed on
/// (the connection is gone): the question is then refused and not written. Keys still on their way from the person's
/// terminal when the question appears are not part of that: they count as typed after it and can answer it. The question is
/// written after the screen's reset, clear and home (`CONSENT_SCREEN_ENTER`), what is typed is echoed, and the session's
/// programs, which wrote to this terminal before and may have left it in any state, can write nothing into it: the
/// agent holds their output. Nothing is written after the answer; the agent repaints the session's screen. An error is
/// a console that could not be read or written to, and nothing was asked.
///
/// `stop` is looked at after the drain, before anything is written (a question that ended meanwhile paints nothing),
/// and in each pass of the wait for the answer, after the queue is looked at and before anything of it is fed: what
/// is queued when it is seen true stays queued for the relay. Whatever makes it true must then put a record in the
/// queue (the shim's does, with `wake_console_input`), which wakes the read. That record is where the question ends:
/// nothing behind it is taken by the question, and of what is ahead of it only what the question had already read.
///
/// `queue` is the console's input ([`ConsoleInput`]) and `write` writes to its screen ([`write_console`]); a test
/// stands in for both.
pub(crate) fn ask_consent(
    queue: &mut impl InputQueue,
    write: &mut dyn FnMut(&str) -> windows::core::Result<()>,
    relay: &mut dyn FnMut(&[INPUT_RECORD]) -> bool,
    question: &str,
    accepted: &[&str],
    stop: &dyn Fn() -> bool,
) -> windows::core::Result<ConsentAnswer> {
    let mut batch = Batch::new();
    if !batch.drain(queue, relay)? || stop() {
        return Ok(ConsentAnswer::Refuse);
    }
    write(&format!("{CONSENT_SCREEN_ENTER}{question}"))?;
    let mut entry = ConsentEntry::new(accepted);
    loop {
        match batch.step(queue, &mut entry, stop) {
            Ok(ConsentStep::Allow) => return Ok(ConsentAnswer::Allow),
            Ok(ConsentStep::Refuse | ConsentStep::Stopped) => return Ok(ConsentAnswer::Refuse),
            // What is typed is shown; a console that cannot show it has shown the question, and the answer is still read.
            Ok(ConsentStep::Echo(text)) => {
                if let Err(e) = write(&text) {
                    tracing::debug!("the consent question's echo could not be written: {e}");
                }
            }
            Ok(ConsentStep::Continue) => {}
            Err(e) => {
                tracing::warn!("the consent question could not be read: {e}");
                return Ok(ConsentAnswer::Refuse);
            }
        }
    }
}

/// The real console's input queue.
pub(crate) struct ConsoleInput(pub(crate) HANDLE);

impl InputQueue for ConsoleInput {
    fn queued(&mut self) -> windows::core::Result<u32> {
        let mut count = 0u32;
        // SAFETY: `count` is valid for the call; the handle is the console's input.
        unsafe { GetNumberOfConsoleInputEvents(self.0, &mut count) }?;
        Ok(count)
    }

    fn peek(&mut self, records: &mut [INPUT_RECORD]) -> windows::core::Result<u32> {
        let mut count = 0u32;
        // SAFETY: `records` and `count` are valid for the call; the handle is the console's input.
        unsafe { PeekConsoleInputW(self.0, records, &mut count) }?;
        Ok(count)
    }

    fn read(&mut self, records: &mut [INPUT_RECORD]) -> windows::core::Result<u32> {
        let mut count = 0u32;
        // SAFETY: `records` and `count` are valid for the call; the handle is the console's input.
        unsafe { ReadConsoleInputW(self.0, records, &mut count) }?;
        Ok(count)
    }
}

/// The OS errors a `connect` to the user's socket fails with when nothing serves it, as the tests
/// observed them: `WSAENETDOWN` (10050) when the folder is missing, `WSAECONNREFUSED` (10061) when
/// the socket file is missing from an existing folder or is left over from an agent that ended.
const NO_AGENT_CODES: &[i32] = &[10050, 10061];

/// Why the shim has no agent to relay into. Mapped on the **codes Windows returns**, not on
/// `ErrorKind`: a connect to a missing path fails with `WSAENETDOWN`, which `NotFound` and
/// `ConnectionRefused` would both miss, and no user would ever see the prompt.
///
/// A user without a profile can be offered a session (the logon creates the profile). A location whose
/// `agent.sock` is too long is refused before any connect ([`crate::socket_loc::SocketLocationError::TooLong`]); an
/// access denial, a protocol error and any code not observed for a missing folder, a missing file or a stale file
/// are not "no agent" either: they keep today's message and fallback. A `request.sock` over the limit is "no agent":
/// no agent at High can exist for that profile ([`crate::socket_loc::RequestPathTooLong`]).
pub fn absence(connect: &anyhow::Result<socket2::Socket>, location: &anyhow::Result<SocketLocation>) -> Absence {
    let location = match location {
        Ok(location) => location,
        Err(e) if e.downcast_ref::<NoProfile>().is_some() => return Absence::NoProfileYet,
        Err(_) => return Absence::Other,
    };
    let _ = location;
    match connect {
        Err(error) if is_no_agent(error) => Absence::NoAgent,
        _ => Absence::Other,
    }
}

/// Whether a failed walk to the user's socket and connect to it means nothing serves it: a folder of
/// the way is not there, no agent at High can exist for the profile (`request.sock`'s path is over the limit), or the
/// OS code of the connect says so. See [`absence`].
pub fn is_no_agent(error: &anyhow::Error) -> bool {
    error.is::<crate::acl::Missing>()
        || error.is::<crate::socket_loc::RequestPathTooLong>()
        || error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
            .is_some_and(|code| NO_AGENT_CODES.contains(&code))
}

#[cfg(test)]
#[path = "console_prompt_tests.rs"]
mod console_prompt_tests;
