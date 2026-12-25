//! The shim on a console of its own, as an account's network token, driven by key events and read
//! as text. **CI only.**
//!
//! A helper started as the account (the `pty` role of `examples/session_stand_in`) hosts the shim in a
//! pseudoconsole and relays it over standard handles. The test types into the console as win32 input
//! mode key events, the form the agent's own pseudoconsoles take, and reads the VT it writes back.
//!
//! The including crate declares `account_fixture`, `bounded_wait`, `desktop`, `process_list` and
//! `stand_in`.
//!
//! Every wait for the console is bounded by the console's silence: output that never comes is an
//! external event that might never happen, and a test that waited for it would hang with its
//! failure unprinted. Expiry fails the test with what the console showed and the process tree.
#![allow(dead_code)]

use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use ssh_broker::conpty::{read_handle, write_all_handle};
use ssh_broker::vtinput::{KeyEvent, encode_key_event};
use ssh_broker::winutil::OwnedHandle;
use windows::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::CREATE_PROCESS_LOGON_FLAGS;

use crate::account_fixture::{Account, Spawned};
use crate::process_list;
use crate::stand_in::Kit;

const LEFT_CTRL: u32 = 0x0008;

/// How long the console may stay silent while a test waits for it. Generous: creating a profile and
/// signing in takes the better part of two minutes on a loaded runner.
const SILENCE_BOUND: Duration = Duration::from_secs(240);

/// The read end of the console's output, moved to the thread that reads it.
struct ReadEnd(OwnedHandle);

// SAFETY: a pipe handle may be used from any thread; this thread is its only user.
unsafe impl Send for ReadEnd {}

/// A pipe whose read end is `read` and write end `write`; the end named by `inherit_read` is the one
/// the child gets (inheritable), the other stays private.
fn pipe(inherit_read: bool) -> (OwnedHandle, OwnedHandle) {
    let inheritable = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    };
    let (mut read, mut write) = (HANDLE::default(), HANDLE::default());
    // SAFETY: valid out-pointers; the handles are closed by `OwnedHandle`.
    unsafe { CreatePipe(&mut read, &mut write, Some(&inheritable), 0) }.expect("CreatePipe");
    let (read, write) = (OwnedHandle(read), OwnedHandle(write));
    let private = if inherit_read { &write } else { &read };
    // SAFETY: a valid handle.
    unsafe { SetHandleInformation(private.0, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) }.expect("keep one end private");
    (read, write)
}

/// A shim running on a pseudoconsole as `account`.
pub struct PtyRun {
    helper: Spawned,
    input: OwnedHandle,
    /// What the reader thread has read, in chunks; disconnected when the console closes.
    output: Receiver<Vec<u8>>,
    /// Everything the shim has written so far.
    transcript: Vec<u8>,
    /// The length in characters of each line the test typed (not the text: a line may be a password),
    /// and the bytes of key events sent in all, for the report of a wait that fails: they say whether
    /// the console went quiet after the last input, and which.
    typed: Vec<usize>,
    sent: usize,
    /// What each process under the helper had read when the first input was about to be sent (a console
    /// host reads kilobytes of its own while it starts), so that the report of a wait that fails can
    /// say what each has read SINCE: the bytes sent, for the host that reads them.
    read_before_input: Option<Vec<(u32, u64)>>,
    /// More to print when a wait fails (the logs the shim and its agent wrote, for one).
    context: Option<Box<dyn Fn() -> String>>,
}

impl PtyRun {
    /// Start the shim (`shim_exe`, no arguments: an interactive login) as `account`, with the environment the system
    /// makes for the account and `variables` put over it, as sshd gives the shim the variables a client sent (how a
    /// login asks for a level of elevation). `logon_flags` are as for [`Account::run_with`]: sshd loads the account's
    /// profile, so give `LOGON_WITH_PROFILE`; without it the shell's profile is `C:\Users\Default`.
    pub fn start(
        kit: &Kit,
        account: &Account,
        shim_exe: &Path,
        logon_flags: CREATE_PROCESS_LOGON_FLAGS,
        variables: &[(&str, &str)],
    ) -> PtyRun {
        let (child_in, my_in) = pipe(true);
        let (my_out, child_out) = pipe(false);
        let mut command_line = format!(
            "\"{helper}\" pty \"{dir}\" \"\\\"{shim}\\\"\"",
            helper = kit.helper.display(),
            dir = kit.dir().display(),
            shim = shim_exe.display()
        );
        for (name, value) in variables {
            debug_assert!(
                !name.contains(['=', '"']) && !value.contains('"') && !value.ends_with('\\'),
                "{name}={value} does not survive the quotes"
            );
            command_line.push_str(&format!(" \"{name}={value}\""));
        }
        let helper = account.spawn_with_stdio(
            &kit.helper,
            &command_line,
            kit.dir(),
            &[kit.dir().to_path_buf()],
            logon_flags,
            None,
            Some([child_in.0, child_out.0, child_out.0]),
        );
        helper.resume();
        // The child's ends are the child's now; keeping ours open would hold the pipes past its exit.
        drop(child_in);
        drop(child_out);
        let (chunks, output) = channel();
        let end = ReadEnd(my_out);
        std::thread::Builder::new()
            .name("pty-reader".into())
            .spawn(move || {
                let end = end;
                loop {
                    let mut buf = [0u8; 4096];
                    let n = read_handle(end.0.raw(), &mut buf);
                    if n == 0 || chunks.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            })
            .expect("start the console reader");
        PtyRun {
            helper,
            input: my_in,
            output,
            transcript: Vec::new(),
            typed: Vec::new(),
            sent: 0,
            read_before_input: None,
            context: None,
        }
    }

    /// The processes under the console that run now: the shim, and the agent and what it runs if this shim started it.
    pub fn descendants(&self) -> Vec<process_list::Member> {
        let found = process_list::descendants(self.helper.process.0, self.helper.pid);
        assert!(found.unopened.is_empty(), "{:?}", found.unopened);
        found.members
    }

    /// Print `context()` with the report of a wait that fails.
    pub fn with_context(mut self, context: impl Fn() -> String + 'static) -> PtyRun {
        self.context = Some(Box::new(context));
        self
    }

    fn extra(&self) -> String {
        self.context.as_ref().map(|context| context()).unwrap_or_default()
    }

    /// Take the next chunk of the console's output into the transcript; `false` once the console has
    /// closed. Fails the test, saying it was waiting for `awaited`, if the console stays silent for
    /// [`SILENCE_BOUND`].
    fn take_chunk(&mut self, awaited: &str) -> bool {
        let received = self.output.recv_timeout(SILENCE_BOUND); // sleep-ok: failure bound on the console's output, an external event that may never come; expiry fails the test and is not read as state
        match received {
            Ok(chunk) => {
                self.transcript.extend_from_slice(&chunk);
                true
            }
            Err(RecvTimeoutError::Disconnected) => false,
            Err(RecvTimeoutError::Timeout) => panic!(
                "the console was silent for {SILENCE_BOUND:?} while the test waited for {awaited}; it showed:
{}

the last bytes it wrote (raw): {:?}
the lengths of the last lines typed: {:?}

sent {} bytes of key events. The host that reads them is the `--headless` conhost whose parent= is the helper (the first line of the tree): compare with what it has read since the first of them was sent. Farther on the counts are less clean: a process's counts cover all its handles (the agent's include its log and every session it serves), and the agent and its console hosts are in this tree only if this console's shim started the agent.
read since the first input was sent, by the processes that were there then:
{}
process tree:
{}

{}",
                self.text(),
                String::from_utf8_lossy(&self.transcript[self.transcript.len().saturating_sub(400)..]),
                &self.typed[self.typed.len().saturating_sub(3)..],
                self.sent,
                self.read_since_input(),
                crate::bounded_wait::process_tree(self.helper.process.0, self.helper.pid),
                self.extra()
            ),
        }
    }

    /// What each process that was under the helper at the first input has read since, one per line.
    fn read_since_input(&self) -> String {
        let Some(before) = &self.read_before_input else {
            return "    (no input was sent)\n".to_string();
        };
        let now = crate::bounded_wait::bytes_read(self.helper.process.0, self.helper.pid);
        before
            .iter()
            .map(|(pid, then)| match now.iter().find(|(p, _)| p == pid) {
                Some((_, bytes)) => format!("    pid {pid}: {} bytes\n", bytes.saturating_sub(*then)),
                None => format!("    pid {pid}: gone\n"),
            })
            .collect()
    }

    fn send(&mut self, bytes: &[u8]) {
        if self.read_before_input.is_none() {
            self.read_before_input = Some(crate::bounded_wait::bytes_read(self.helper.process.0, self.helper.pid));
        }
        self.sent += bytes.len();
        assert!(
            write_all_handle(self.input.raw(), bytes),
            "could not write to the console; it showed:\n{}",
            self.text()
        );
    }

    /// Raw bytes as the terminal would send them (UTF-8 text, for instance).
    pub fn send_raw(&mut self, text: &str) {
        self.send(text.as_bytes());
    }

    fn key(vk: u16, ch: u16, down: bool, control_key_state: u32) -> Vec<u8> {
        encode_key_event(&KeyEvent {
            virtual_key_code: vk,
            virtual_scan_code: 0,
            unicode_char: ch,
            key_down: down,
            control_key_state,
            repeat_count: 1,
        })
    }

    /// Type `text` as key events (a character per event, the way a terminal types).
    pub fn type_text(&mut self, text: &str) {
        let mut bytes = Vec::new();
        for unit in text.encode_utf16() {
            bytes.extend(Self::key(0, unit, true, 0));
            bytes.extend(Self::key(0, unit, false, 0));
        }
        self.send(&bytes);
    }

    pub fn press_enter(&mut self) {
        let mut bytes = Self::key(0x0D, 0x0D, true, 0);
        bytes.extend(Self::key(0x0D, 0x0D, false, 0));
        self.send(&bytes);
    }

    pub fn type_line(&mut self, text: &str) {
        self.typed.push(text.chars().count());
        self.type_text(text);
        self.press_enter();
    }

    /// Ctrl+C as the console delivers it under raw input: a key record with the character 0x03.
    pub fn ctrl_c(&mut self) {
        let mut bytes = Self::key(0x43, 0x03, true, LEFT_CTRL);
        bytes.extend(Self::key(0x43, 0x03, false, LEFT_CTRL));
        self.send(&bytes);
    }

    /// Ctrl+D with the character 0x04.
    pub fn ctrl_d_character(&mut self) {
        let mut bytes = Self::key(0x44, 0x04, true, LEFT_CTRL);
        bytes.extend(Self::key(0x44, 0x04, false, LEFT_CTRL));
        self.send(&bytes);
    }

    /// Ctrl+D as a virtual key that carries no character.
    pub fn ctrl_d_virtual_key(&mut self) {
        let mut bytes = Self::key(0x44, 0, true, LEFT_CTRL);
        bytes.extend(Self::key(0x44, 0, false, LEFT_CTRL));
        self.send(&bytes);
    }

    /// Everything shown so far, as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.transcript).into_owned()
    }

    /// The raw bytes shown so far.
    pub fn bytes(&self) -> &[u8] {
        &self.transcript
    }

    /// Read until the console has shown one of `needles`; returns which. The wait is on the shim
    /// producing output, and ends in a failure that prints the transcript if the console closes
    /// first or stays silent for [`SILENCE_BOUND`].
    pub fn read_until_any(&mut self, needles: &[&str]) -> usize {
        loop {
            let text = self.text();
            if let Some(found) = needles.iter().position(|needle| text.contains(needle)) {
                return found;
            }
            assert!(
                self.take_chunk(&format!("one of {needles:?}")),
                "the console closed before it showed any of {needles:?}; it showed:
{text}

{}",
                self.extra()
            );
        }
    }

    pub fn read_until(&mut self, needle: &str) {
        self.read_until_any(&[needle]);
    }

    /// Read until the console has shown `needle` at least `count` times in all. The transcript is never
    /// consumed, so a second wait for the same text needs `count` 2, or it returns at once.
    pub fn read_until_count(&mut self, needle: &str, count: usize) {
        loop {
            let text = self.text();
            if text.matches(needle).count() >= count {
                return;
            }
            assert!(
                self.take_chunk(&format!("{count} times {needle:?}")),
                "the console closed before it showed {needle:?} {count} times; it showed:
{text}

{}",
                self.extra()
            );
        }
    }

    /// Read until the console closes, and return the shim's exit code.
    pub fn finish(&mut self) -> i32 {
        while self.take_chunk("the console to close") {}
        self.helper.wait() as i32
    }
}

impl Drop for PtyRun {
    fn drop(&mut self) {
        // The helper, the shim and whatever they started end with the test, also when it failed.
        let left = crate::process_list::terminate_tree(self.helper.process.0, self.helper.pid);
        if !left.is_empty() {
            eprintln!("processes of the console run that could not be ended: {left:?}");
        }
    }
}
