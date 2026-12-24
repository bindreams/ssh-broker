//! provision::procwait — wait for processes to be gone: the agents of a stopped task, and the last process of the
//! sshd step ([`wait_until_gone`]).
//!
//! `IRegisteredTask::Stop` ends a process with `TerminateProcess`, which returns before the
//! process is gone: its image stays mapped and its handles stay open until teardown ends. Anything
//! that replaces the exe, or starts a replacement agent that takes the session's lock, has to wait
//! for the process itself.

use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;
use windows::Wdk::System::SystemServices::PROCESS_EXTENDED_BASIC_INFORMATION;
use windows::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation, ProcessImageFileNameWin32,
};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, HANDLE, NTSTATUS, STATUS_PROCESS_IS_TERMINATING,
    STILL_ACTIVE, UNICODE_STRING, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, INFINITE, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};
use windows::core::{HRESULT, PWSTR};

use crate::acl::Sid;
use crate::route::{SESSION_HOST_VERB, SESSION_SHELL_VERB};
use crate::socket_loc::Integrity;
use crate::winutil::{FileId, OwnedHandle};

/// The failure bound of two external events that may never come. A stopped agent's exit: it is the kernel's to
/// finish and nothing here can hurry it, so this bounds a process that never ends (a wedged driver), and the stop
/// is reported as failed, naming it. A task's launch of the sshd step: the Task Scheduler starts the run when it
/// does, and the wait that has found its ticket untaken for this long withdraws it, so that a run that begins later
/// changes nothing. Neither expiry proves anything about the state.
pub const EXIT_BOUND: Duration = Duration::from_secs(60);

/// An open handle on a process, which stays the same process even if its PID is reused.
pub struct Process {
    pub pid: u32,
    handle: OwnedHandle,
}

impl Process {
    /// Open the process `pid` for waiting and reading; `None` if it has exited. What the handle holds is
    /// the process that had `pid` when it was opened, whatever `pid` names later.
    pub fn open(pid: u32) -> anyhow::Result<Option<Process>> {
        Ok(open_for_waiting(pid)?.map(|handle| Process { pid, handle }))
    }

    /// The process handle, for waiting on it. Owned by `self`.
    pub fn handle(&self) -> HANDLE {
        self.handle.0
    }

    /// Wait, with no bound, until the process has exited. For a process that the caller knows is on its
    /// way out and whose exit nothing here can hurry; a caller that must give up after a time uses
    /// [`wait_all_exited`].
    pub fn wait_for_exit(&self) -> anyhow::Result<()> {
        // SAFETY: the handle is open with SYNCHRONIZE for the life of `self`.
        let waited = unsafe { WaitForSingleObject(self.handle.0, INFINITE) };
        anyhow::ensure!(
            waited == WAIT_OBJECT_0,
            "waiting for process {} to exit failed: {}",
            self.pid,
            std::io::Error::last_os_error()
        );
        Ok(())
    }

    /// When the process was created; with its pid, it names the process for as long as the machine runs.
    pub fn started(&self) -> anyhow::Result<SystemTime> {
        let (mut created, mut exited, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        // SAFETY: the handle is open with the right to query for the life of `self`; the out-pointers are locals.
        unsafe { GetProcessTimes(self.handle.0, &mut created, &mut exited, &mut kernel, &mut user) }
            .with_context(|| format!("read when process {} was created", self.pid))?;
        crate::winutil::system_time(created)
    }

    /// The exit code of the process once it has exited; `Err` while it runs, and when the code cannot be read.
    /// Whether it has exited is read from the handle, not from the code: an exit with the code `STILL_ACTIVE`
    /// is an exit.
    pub fn exit_code(&self) -> anyhow::Result<u32> {
        anyhow::ensure!(has_exited(&self.handle), "process {} has not exited", self.pid);
        let mut code = 0u32;
        // SAFETY: the handle is open with PROCESS_QUERY_LIMITED_INFORMATION for the life of `self`; `code` is a
        // local the call fills.
        unsafe { GetExitCodeProcess(self.handle.0, &mut code) }
            .with_context(|| format!("read the exit code of process {}", self.pid))?;
        Ok(code)
    }

    /// End the process. The handle held here keeps its PID from being reused, so reopening it by
    /// PID for the right to terminate it reaches the same process.
    ///
    /// A process that has ended by the time this fails is the goal state, not an error:
    /// `TerminateProcess` on one is refused with access denied.
    ///
    /// The same goes for one that is ending ([`is_ending_now`]): `TerminateProcess` is refused on it
    /// too, and it is on its way out already. Access denied on a process that is running stays an
    /// error.
    pub fn terminate(&self) -> anyhow::Result<()> {
        match self.try_terminate() {
            Err(_) if has_exited(&self.handle) || is_ending_now(&self.handle) => Ok(()),
            result => result,
        }
    }

    fn try_terminate(&self) -> anyhow::Result<()> {
        // SAFETY: plain value arguments; the handle is owned by `OwnedHandle` from here.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, false, self.pid) }
            .map(OwnedHandle)
            .with_context(|| format!("open process {} to end it", self.pid))?;
        // SAFETY: a live process handle with the right to terminate.
        unsafe { TerminateProcess(handle.0, 1) }.with_context(|| format!("end process {}", self.pid))
    }
}

/// Whether the process held by `handle` has ended. It can still be listed while some handle on it
/// is open, with its image and command line unreadable.
fn has_exited(handle: &OwnedHandle) -> bool {
    // SAFETY: the handle carries SYNCHRONIZE.
    let state = unsafe { WaitForSingleObject(handle.0, 0) }; // sleep-ok: zero-timeout state check of a process handle, not a wait
    state == WAIT_OBJECT_0
}

/// A process that has begun to end and has not yet exited: the kernel answers every query about it
/// with `STATUS_PROCESS_IS_TERMINATING`, which Win32 callers see as access denied. Its handle is not
/// signalled yet, so [`has_exited`] says no.
#[derive(Debug)]
pub struct Ending {
    pub pid: u32,
}

impl std::fmt::Display for Ending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "process {} is ending (STATUS_PROCESS_IS_TERMINATING)", self.pid)
    }
}

impl std::error::Error for Ending {}

/// Whether `error` says a process is ending.
fn is_ending(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Ending>())
}

/// Whether the process held by `handle` has begun to end: see [`EndingSigns::ending`].
fn is_ending_now(handle: &OwnedHandle) -> bool {
    EndingSigns::of(handle).ending()
}

/// `IsProcessDeleting` in the flags of `PROCESS_EXTENDED_BASIC_INFORMATION`.
const IS_PROCESS_DELETING: u32 = 1 << 2;

/// Everything the kernel says about whether a process is ending: the answers to the queries that can
/// tell. A process that has been terminated stays listed, with an unsignalled handle, until its last
/// thread has left; in that time `TerminateProcess` is refused with access denied
/// (`STATUS_PROCESS_IS_TERMINATING`), and which other queries refuse it too depends on how far the exit
/// has got. A process held in its exit by a debugger answers the reads of its image and command line,
/// and refuses `TerminateProcess`. No document says which query tells it, so each is
/// kept. In `procwait_ending_tests.rs` the assertions of the first test show them for a held process and
/// a running one, those of the third for the held process only, and the second test's show none.
#[derive(Debug, Clone, Copy)]
struct EndingSigns {
    /// The NTSTATUS of a zero-length probe of the image name.
    probe: i32,
    /// The NTSTATUS of the query for the extended basic information.
    basic: i32,
    /// The exit status it holds: `STILL_ACTIVE` until the process is terminated. Meaningless if
    /// `basic` is a failure.
    exit_status: i32,
    /// Its `IsProcessDeleting` flag. Meaningless if `basic` is a failure.
    deleting: bool,
}

impl EndingSigns {
    fn of(handle: &OwnedHandle) -> Self {
        let mut needed = 0u32;
        // SAFETY: a size probe: no buffer, zero length.
        let probe = unsafe {
            NtQueryInformationProcess(
                handle.0,
                ProcessImageFileNameWin32,
                std::ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        let mut info = PROCESS_EXTENDED_BASIC_INFORMATION {
            Size: size_of::<PROCESS_EXTENDED_BASIC_INFORMATION>(),
            ..Default::default()
        };
        // SAFETY: `info` is the size the call is told, and its `Size` is set as the class requires.
        let basic = unsafe {
            NtQueryInformationProcess(
                handle.0,
                ProcessBasicInformation,
                (&raw mut info).cast(),
                size_of::<PROCESS_EXTENDED_BASIC_INFORMATION>() as u32,
                &mut needed,
            )
        };
        EndingSigns {
            probe: probe.0,
            basic: basic.0,
            exit_status: info.BasicInfo.ExitStatus.0,
            // SAFETY: every bit pattern of the flags is a value of the union's other field.
            deleting: unsafe { info.Anonymous.Flags } & IS_PROCESS_DELETING != 0,
        }
    }

    /// Whether any sign says the process is ending. Each is a sign by itself and none can be taken
    /// for it by a process that is running: a failed query is no answer, so a refusal of anything
    /// else (access denied on a process we may not open) is not one. A process is never out of this
    /// state once it is in it, so a `true` stays true.
    fn ending(&self) -> bool {
        let terminating = STATUS_PROCESS_IS_TERMINATING.0;
        if self.probe == terminating || self.basic == terminating {
            return true;
        }
        NTSTATUS(self.basic).is_ok() && (self.deleting || self.exit_status != STILL_ACTIVE.0)
    }
}

impl std::fmt::Display for EndingSigns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "image name probe {:#010x}; basic information {:#010x}, exit status {:#010x}, deleting {}",
            self.probe, self.basic, self.exit_status, self.deleting
        )
    }
}

/// What to make of a process whose image or command line could not be read.
#[derive(Debug, PartialEq, Eq)]
enum Unreadable {
    /// It has exited: there is nothing left of it to be an agent.
    Exited,
    /// It is ending: it will exit, and is no agent that will ever serve.
    Ending,
    /// Nothing says it is going away: a failure, to be reported.
    Failed,
}

/// Sort the failure `error` to read a process, `exited` being whether the process has exited by now.
fn unreadable(error: &anyhow::Error, exited: bool) -> Unreadable {
    if exited {
        Unreadable::Exited
    } else if is_ending(error) {
        Unreadable::Ending
    } else {
        Unreadable::Failed
    }
}

/// What an ssh-broker process is, from its command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The shim of an SSH session (sshd's `DefaultShell`), or any other verb not named below.
    Shim,
    /// `agent`: started by the logon task in a user's desktop session.
    DesktopAgent,
    /// `agent --background`: started by the password prompt or by an auto-login task.
    BackgroundAgent,
    /// `session-host` or `session-shell`: started by an agent for one of its sessions, and in a job that ends it with
    /// the agent.
    SessionProcess,
}

/// The role of the process whose command line is `command_line`. The first argument after the
/// program decides: `agent` with `--background` among its flags is a background agent, `agent`
/// without it a desktop agent, and a verb that an agent starts for a session a session process. Anything
/// else is a shim, including no argument and `-c <text>` (sshd's form), whose text may itself contain the
/// word `agent`.
pub fn role_of(command_line: &str) -> Role {
    let args = crate::cmdline::split_args(command_line);
    match args.get(1).map(String::as_str) {
        Some("agent") if args[2..].iter().any(|arg| arg == "--background") => Role::BackgroundAgent,
        Some("agent") => Role::DesktopAgent,
        Some(SESSION_HOST_VERB | SESSION_SHELL_VERB) => Role::SessionProcess,
        _ => Role::Shim,
    }
}

/// The command line `process` was started with. A process that is running the installed exe and
/// whose command line cannot be read is an error, the way an unidentifiable image is: it might be
/// the agent.
pub fn command_line_of(process: &Process) -> anyhow::Result<String> {
    let mut needed = 0u32;
    // SAFETY: a size probe: no buffer, zero length.
    let probe = unsafe {
        NtQueryInformationProcess(
            process.handle.0,
            ProcessCommandLineInformation,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if probe == STATUS_PROCESS_IS_TERMINATING || (needed == 0 && is_ending_now(&process.handle)) {
        return Err(Ending { pid: process.pid }.into());
    }
    anyhow::ensure!(
        needed > 0,
        "process {} reported no command line size (NTSTATUS {:#010x})",
        process.pid,
        probe.0
    );
    // Aligned for the `UNICODE_STRING` the answer starts with.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `needed` bytes, which is what the call is told.
    let status = unsafe {
        NtQueryInformationProcess(
            process.handle.0,
            ProcessCommandLineInformation,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            &mut needed,
        )
    };
    if status == STATUS_PROCESS_IS_TERMINATING || (!status.is_ok() && is_ending_now(&process.handle)) {
        return Err(Ending { pid: process.pid }.into());
    }
    anyhow::ensure!(
        status.is_ok(),
        "read the command line of process {} (NTSTATUS {:#010x})",
        process.pid,
        status.0
    );
    // SAFETY: on success the buffer starts with a `UNICODE_STRING` whose `Buffer` points into the buffer.
    let text = unsafe {
        let string = &*(buffer.as_ptr() as *const UNICODE_STRING);
        std::slice::from_raw_parts(string.Buffer.0, usize::from(string.Length) / 2)
    };
    Ok(String::from_utf16_lossy(text))
}

/// Every background agent running `image` right now, other than this process, each held by a
/// handle. The image of a process is compared by file identity; its role by its command line.
///
/// A process the snapshot names `ssh-broker.exe` that cannot be identified or whose command line
/// cannot be read is an error: it might be a background agent. One of that name that is ending is
/// taken for one: it holds the exe until it is gone. A process of any other name that is ending is
/// skipped, whatever it runs: nothing known about it says it holds the exe, and `install` would wait for
/// it. Any other process whose image cannot be read (protected system processes, for one) cannot be
/// the installed exe and is skipped.
pub fn background_agents(image: &Path) -> anyhow::Result<Vec<Process>> {
    Ok(background_agents_among(processes_of(image)?))
}

/// The processes of sessions (`Role::SessionProcess`) that run `image` right now although no agent does, each held by a
/// handle: what is left of the agents that ended. The rules of [`background_agents`] for a process that cannot be read,
/// or is ending, are theirs too.
///
/// None while an agent runs `image` (one started by hand, which nothing here ends): they may be of its sessions, and it
/// holds the exe whatever becomes of them.
pub fn orphaned_session_processes(image: &Path) -> anyhow::Result<Vec<Orphan>> {
    Ok(orphans_among(processes_of(image)?))
}

/// A process [`orphaned_session_processes`] found, with its role: `None` for one that is ending and cannot be read, which
/// may be an agent.
pub type Orphan = (Process, Option<Role>);

/// Wait until every one of `orphans` has exited, each kind up to `bound`. One of unknown role that has not is a
/// [`StillRunning`], since it may hold its session's slot. One known to be a session's holds none, so an agent may
/// start beside it: its error is another.
pub fn wait_orphans_exited(orphans: Vec<Orphan>, bound: Duration) -> anyhow::Result<()> {
    let (unknown, of_sessions): (Vec<_>, Vec<_>) = orphans.into_iter().partition(|(_, role)| role.is_none());
    let processes = |orphans: Vec<Orphan>| orphans.into_iter().map(|(process, _)| process).collect::<Vec<_>>();
    wait_all_exited(&processes(unknown), bound)?;
    wait_all_exited(&processes(of_sessions), bound).map_err(|e| anyhow::anyhow!("{e:#}"))
}

/// The processes running `image`, other than this one, with the role of each; `None` for one of the installed exe's
/// name that is ending and whose role can no longer be read.
fn processes_of(image: &Path) -> anyhow::Result<Vec<(Process, Option<Role>)>> {
    scan_processes(
        &process_names()?,
        std::process::id(),
        super::EXE_NAME,
        &|pid, if_ending| open_if_image_by(pid, image, &file_id, &image_of, if_ending),
    )
}

fn background_agents_among<P>(processes: Vec<(P, Option<Role>)>) -> Vec<P> {
    let is_one = |role| matches!(role, None | Some(Role::BackgroundAgent));
    processes
        .into_iter()
        .filter_map(|(process, role)| is_one(role).then_some(process))
        .collect()
}

fn orphans_among<P>(mut processes: Vec<(P, Option<Role>)>) -> Vec<(P, Option<Role>)> {
    let is_agent = |role: &Option<Role>| matches!(role, Some(Role::DesktopAgent | Role::BackgroundAgent));
    if processes.iter().any(|(_, role)| is_agent(role)) {
        return Vec::new();
    }
    processes.retain(|(_, role)| matches!(role, None | Some(Role::SessionProcess)));
    processes
}

/// [`processes_of`] over the processes `names` lists, each opened by `open` (told what to make of
/// a process that is ending), so a test can make up processes. `ours` is the installed exe's name.
fn scan_processes<P: Inspect>(
    names: &[(u32, String)],
    own: u32,
    ours: &str,
    open: &dyn Fn(u32, IfEnding) -> anyhow::Result<Option<P>>,
) -> anyhow::Result<Vec<(P, Option<Role>)>> {
    let mut found = Vec::new();
    for (pid, name) in names {
        if *pid == own {
            continue;
        }
        let ours_by_name = name.eq_ignore_ascii_case(ours);
        let if_ending = if ours_by_name {
            IfEnding::TakeForRunning
        } else {
            IfEnding::Skip
        };
        let process = match open(*pid, if_ending) {
            Ok(Some(process)) => process,
            Ok(None) => continue,
            Err(e) if ours_by_name => return Err(e),
            Err(_) => continue,
        };
        match process.command_line() {
            Ok(line) => found.push((process, Some(role_of(&line)))),
            Err(e) => match unreadable(&e, process.has_exited()) {
                Unreadable::Exited => {}
                // By our name it may be what the caller looks for, and it holds the exe until it is gone.
                Unreadable::Ending if ours_by_name => found.push((process, None)),
                Unreadable::Ending => {}
                Unreadable::Failed => return Err(e),
            },
        }
    }
    Ok(found)
}

/// The process ids of the machine with the name of each one's image.
fn process_names() -> anyhow::Result<Vec<(u32, String)>> {
    // SAFETY: a snapshot of all processes; the handle is closed by `OwnedHandle`.
    let snapshot =
        OwnedHandle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.context("snapshot the process list")?);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut names = Vec::new();
    // SAFETY: `entry` is a valid out-pointer with `dwSize` set; the snapshot outlives the loop.
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) }.is_ok();
    while more {
        let len = entry
            .szExeFile
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(entry.szExeFile.len());
        names.push((entry.th32ProcessID, String::from_utf16_lossy(&entry.szExeFile[..len])));
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.0, &mut entry) }.is_ok();
    }
    Ok(names)
}

/// The identity of the file at `path`.
pub(crate) fn file_id(path: &Path) -> std::io::Result<FileId> {
    /// `FILE_READ_ATTRIBUTES`: enough to ask for the id, and needs no read access to the file.
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    /// Read, write and delete sharing: this open must not get in the way of a running exe.
    const SHARE_ALL: u32 = 0x7;
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(SHARE_ALL)
        .open(path)?;
    FileId::of_handle(HANDLE(file.as_raw_handle()))
}

/// Open the process `pid` for waiting, if it is running `image`.
///
/// `None` means there is nothing to wait for: no such process (it has exited), a process of
/// another file (the PID was reused after the agent exited), or no `image` at all (nothing can be
/// running a file that is not there). Files are compared by identity, so a junction, a short name
/// or another case of the path is still the same exe. A process whose file cannot be identified is
/// an error: it might be the agent. Holding the handle is what keeps the identity from here on.
pub fn open_if_image(pid: u32, image: &Path) -> anyhow::Result<Option<Process>> {
    open_if_image_by(pid, image, &file_id, &image_of, IfEnding::TakeForRunning)
}

/// What to make of a process whose image cannot be read because it is ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IfEnding {
    /// It holds the file until it is gone, and nothing says it is not the agent: it is waited for. For
    /// a caller that has a reason to think the process is the one (its name, or a scheduler that
    /// named its pid).
    TakeForRunning,
    /// Nothing is known about which file it runs: it is nothing to wait for.
    Skip,
}

/// [`open_if_image`] with the identity of a file by path, the read of a process's image and what to do
/// with an ending process as parameters, so a test can make either read fail.
fn open_if_image_by(
    pid: u32,
    image: &Path,
    identify: &dyn Fn(&Path) -> std::io::Result<FileId>,
    read_image: &dyn Fn(&OwnedHandle) -> anyhow::Result<PathBuf>,
    if_ending: IfEnding,
) -> anyhow::Result<Option<Process>> {
    let wanted = match identify(image) {
        Ok(id) => id,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("identify {}", image.display())),
    };
    let Some(handle) = open_for_waiting(pid)? else {
        return Ok(None);
    };
    // Ended but still listed: nothing to wait for, and its image can no longer be read.
    if has_exited(&handle) {
        return Ok(None);
    }
    match runs_image(&handle, pid, &wanted, identify, read_image) {
        Ok(runs) => Ok(runs.then_some(Process { pid, handle })),
        Err(e) => match unreadable(&e, has_exited(&handle)) {
            // It may have ended since the check above.
            Unreadable::Exited => Ok(None),
            // Its image is unreadable while it ends, and if it runs the file it holds it until it is
            // gone. The wait ends when it does.
            Unreadable::Ending => Ok(match if_ending {
                IfEnding::TakeForRunning => Some(Process { pid, handle }),
                IfEnding::Skip => None,
            }),
            Unreadable::Failed => Err(e),
        },
    }
}

/// Open the process `pid` for waiting and reading; `None` if it has exited.
fn open_for_waiting(pid: u32) -> anyhow::Result<Option<OwnedHandle>> {
    // SAFETY: plain value arguments; the handle is owned by `OwnedHandle` from here.
    match unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => Ok(Some(OwnedHandle(handle))),
        Err(e) if e.code() == HRESULT::from_win32(ERROR_INVALID_PARAMETER.0) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("open process {pid}")),
    }
}

/// Whether the process held by `handle` runs the file `wanted`.
fn runs_image(
    handle: &OwnedHandle,
    pid: u32,
    wanted: &FileId,
    identify: &dyn Fn(&Path) -> std::io::Result<FileId>,
    read_image: &dyn Fn(&OwnedHandle) -> anyhow::Result<PathBuf>,
) -> anyhow::Result<bool> {
    let path = read_image(handle)
        .map_err(|e| {
            if is_ending_now(handle) {
                anyhow::Error::new(Ending { pid })
            } else {
                e
            }
        })
        .with_context(|| format!("read the image of process {pid}"))?;
    let running = identify(&path).with_context(|| {
        format!(
            "identify {}, which process {pid} runs, to tell if it runs the agent",
            path.display()
        )
    })?;
    Ok(running == *wanted)
}

/// Every agent (desktop or background) of `user` that is running `image` right now, other than this
/// process, each held by a handle: the agents that exist, whether or not they serve yet. A process
/// that has ended, or is ending, is not one. Only agents at `integrity`'s folder level count (High or
/// above for `High`, below for `Medium`, per `account::integrity_class`): an agent at the other level
/// serves a folder the caller does not look in. Only processes whose snapshot name is the file name of
/// `image` are looked at (the installed exe is `ssh-broker.exe`; a copy run under another name is found
/// by that name); the file's identity decides the rest.
///
/// A process that cannot be opened, or whose token cannot be read, is refused to this user, and a
/// process of the user is not (it is made with a default access list that names the user): it is
/// none of this user's and is skipped. A process of `user` whose image cannot be identified or whose
/// command line cannot be read, and which is not ending, is an error naming it: it might be the agent.
pub fn user_agents(image: &Path, user: &Sid, integrity: Integrity) -> anyhow::Result<Vec<Process>> {
    let wanted_user = user.to_sddl()?;
    let wanted = match file_id(image) {
        Ok(id) => id,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("identify {}", image.display())),
    };
    let name = image
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("{} has no file name to look for", image.display()))?;
    scan_user_agents(
        &process_names()?,
        std::process::id(),
        name,
        &wanted_user,
        integrity,
        &wanted,
        &|pid| Process::open(pid).or_else(|e| if is_denied(&e) { Ok(None) } else { Err(e) }),
    )
}

/// What the scan for a user's agents, and the wait for a recorded process, ask of a process they have opened.
trait Inspect {
    /// The SID of the process's owner, in SDDL form.
    fn owner(&self) -> anyhow::Result<String>;
    /// The folder level the integrity level of the process's token puts it at.
    fn integrity(&self) -> anyhow::Result<Integrity>;
    /// Whether the process runs the file `wanted`.
    fn runs_image(&self, wanted: &FileId) -> anyhow::Result<bool>;
    fn has_exited(&self) -> bool;
    /// Whether the kernel says the process is ending, whether or not its reads still succeed.
    fn is_ending(&self) -> bool;
    fn command_line(&self) -> anyhow::Result<String>;
    /// When the process was created.
    fn started(&self) -> anyhow::Result<SystemTime>;
    /// Wait, with no bound, until the process has exited.
    fn wait_for_exit(&self) -> anyhow::Result<()>;
}

impl Inspect for Process {
    fn owner(&self) -> anyhow::Result<String> {
        Sid::of_process(self.handle.0)
            .and_then(|owner| owner.to_sddl())
            .with_context(|| format!("read the owner of process {}", self.pid))
    }

    fn integrity(&self) -> anyhow::Result<Integrity> {
        crate::winutil::process_token(self.handle.0)
            .and_then(|token| crate::account::integrity_of(token.0))
            .map(crate::account::integrity_class)
            .with_context(|| format!("read the integrity level of process {}", self.pid))
    }

    fn runs_image(&self, wanted: &FileId) -> anyhow::Result<bool> {
        runs_image(&self.handle, self.pid, wanted, &file_id, &image_of)
    }

    fn has_exited(&self) -> bool {
        has_exited(&self.handle)
    }

    fn is_ending(&self) -> bool {
        is_ending_now(&self.handle)
    }

    fn command_line(&self) -> anyhow::Result<String> {
        command_line_of(self)
    }

    fn started(&self) -> anyhow::Result<SystemTime> {
        Process::started(self)
    }

    fn wait_for_exit(&self) -> anyhow::Result<()> {
        Process::wait_for_exit(self)
    }
}

/// Return once the process that has `pid` and was created at `started` is gone, with no bound. `running` is called
/// before the process is waited for.
///
/// Gone at once: no process has `pid`, the one that has it may not be opened by this one (it is not the process
/// that was recorded: an elevated administrator may open a process of SYSTEM to wait on it), it has exited, or it was
/// created at another time (the pid was given to another process). Waited for: a process that is ending, whose
/// creation time it may refuse, and one created at `started`. A creation time refused for any other reason is an
/// error: it might be the process.
pub fn wait_until_gone(pid: u32, started: SystemTime, running: &mut dyn FnMut()) -> anyhow::Result<()> {
    wait_until_gone_by(pid, started, &Process::open, running)
}

/// [`wait_until_gone`] with the open of a process as a parameter, so a test can make up processes.
fn wait_until_gone_by<P: Inspect>(
    pid: u32,
    started: SystemTime,
    open: &dyn Fn(u32) -> anyhow::Result<Option<P>>,
    running: &mut dyn FnMut(),
) -> anyhow::Result<()> {
    let process = match open(pid) {
        Ok(Some(process)) => process,
        Ok(None) => return Ok(()),
        Err(e) if is_denied(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    // Exited, then ending, then the creation time: an ending process may refuse to say when it was created.
    if process.has_exited() {
        return Ok(());
    }
    let waited = process.is_ending()
        || match process.started() {
            Ok(created) => created == started,
            Err(_) if process.has_exited() => false,
            // It began to end as it was asked.
            Err(_) if process.is_ending() => true,
            Err(e) => return Err(e),
        };
    if waited {
        running();
        process.wait_for_exit()?;
    }
    Ok(())
}

/// [`user_agents`] over the processes `names` lists, each opened by `open` (`None`: not to be
/// looked at), so a test can make up processes. Only those named `name` are opened.
fn scan_user_agents<P: Inspect>(
    names: &[(u32, String)],
    own: u32,
    name: &str,
    user: &str,
    integrity: Integrity,
    image: &FileId,
    open: &dyn Fn(u32) -> anyhow::Result<Option<P>>,
) -> anyhow::Result<Vec<P>> {
    let mut agents = Vec::new();
    for (pid, process_name) in names {
        if *pid == own || !process_name.eq_ignore_ascii_case(name) {
            continue;
        }
        let Some(process) = open(*pid)? else {
            continue;
        };
        if is_agent_of(&process, user, integrity, image)? {
            agents.push(process);
        }
    }
    Ok(agents)
}

/// Whether `process` is an agent of the user `user` at the folder level `integrity` running `image`. A
/// process that has exited or is ending, or exits or begins to end while it is read, is none; any other
/// failure to read it is the error, except that a token this process may not read is none of the user's.
fn is_agent_of(process: &impl Inspect, user: &str, integrity: Integrity, image: &FileId) -> anyhow::Result<bool> {
    if process.has_exited() || process.is_ending() {
        return Ok(false);
    }
    let verdict = (|| {
        match process.owner() {
            Ok(owner) if owner == user => {}
            Ok(_) => return Ok(false),
            Err(e) if is_denied(&e) => return Ok(false),
            Err(e) => return Err(e),
        }
        match process.integrity() {
            Ok(level) if level == integrity => {}
            Ok(_) => return Ok(false),
            Err(e) if is_denied(&e) => return Ok(false),
            Err(e) => return Err(e),
        }
        if !process.runs_image(image)? {
            return Ok(false);
        }
        Ok(matches!(
            role_of(&process.command_line()?),
            Role::DesktopAgent | Role::BackgroundAgent
        ))
    })();
    match verdict {
        Err(e) if unreadable(&e, process.has_exited()) != Unreadable::Failed => Ok(false),
        verdict => verdict,
    }
}

/// Whether `error` is Windows refusing access.
fn is_denied(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<windows::core::Error>())
        .any(|e| e.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0))
}

fn image_of(process: &OwnedHandle) -> anyhow::Result<PathBuf> {
    // 32 767 units is the longest path Windows has, plus the NUL.
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` units, which is what the call is told.
    unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }?;
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

/// A process that outlived the bound, or whose exit could not be confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survivor {
    pub pid: u32,
    /// The session it runs in, or `None` if that could not be read.
    pub session: Option<u32>,
    /// Why its exit could not be confirmed, if the wait itself failed; `None` if it timed out.
    pub unconfirmed: Option<String>,
}

/// Agent processes, or ones that may be, still alive when the bound ran out, or that could not be confirmed gone. The
/// old agent of each holds its session's slot, so an agent started in that session meanwhile would
/// find the slot taken, exit, and leave the session with none once the old one dies.
#[derive(Debug)]
pub struct StillRunning {
    pub survivors: Vec<Survivor>,
    bound: Duration,
}

impl StillRunning {
    pub fn new(survivors: Vec<Survivor>, bound: Duration) -> Self {
        StillRunning { survivors, bound }
    }
}

impl std::fmt::Display for StillRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (unconfirmed, timed_out): (Vec<_>, Vec<_>) = self.survivors.iter().partition(|s| s.unconfirmed.is_some());
        let mut parts = Vec::new();
        if !timed_out.is_empty() {
            let pids: Vec<String> = timed_out.iter().map(|s| s.pid.to_string()).collect();
            parts.push(format!(
                "process {} did not exit within {} s of being stopped",
                pids.join(", "),
                self.bound.as_secs()
            ));
        }
        for survivor in unconfirmed {
            parts.push(format!(
                "could not confirm that process {} has exited ({})",
                survivor.pid,
                survivor.unconfirmed.as_deref().unwrap_or_default()
            ));
        }
        write!(
            f,
            "{}; run install again once {} exited",
            parts.join("; "),
            if self.survivors.len() == 1 {
                "it has"
            } else {
                "they have"
            }
        )
    }
}

impl std::error::Error for StillRunning {}

/// Return once every process in `processes` has exited. Processes still alive after `bound`
/// (shared by all of them, counted from the call) are an error, [`StillRunning`], naming each: the
/// exit is an external event that might never come. A process whose wait fails is one whose exit
/// is not confirmed, and is carried the same way, with the error.
pub fn wait_all_exited(processes: &[Process], bound: Duration) -> anyhow::Result<()> {
    wait_all_exited_by(processes, bound, &wait_on)
}

/// Wait up to `millis` for `process` to exit: `true` if it did, `false` if the time ran out. What the expiry
/// means is the caller's: [`wait_all_exited`] reports it as a failure bound, and the restart of sshd uses it as
/// the pause between two looks at something else.
pub fn wait_on(process: &Process, millis: u32) -> std::io::Result<bool> {
    // SAFETY: the handle is open for the life of `process`.
    let outcome = unsafe { WaitForSingleObject(process.handle.0, millis) }; // sleep-ok: failure bound on an external process exit, reported as an error
    if outcome == WAIT_OBJECT_0 {
        Ok(true)
    } else if outcome == WAIT_TIMEOUT {
        Ok(false)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// How long a loop that looks at something again pauses between two looks, in milliseconds. The pause's expiry
/// proves nothing; each loop's own doc says how it ends.
pub const BETWEEN_LOOKS: u32 = 100;

/// [`wait_all_exited`] with the wait on one process as a parameter, so a test can make it fail.
fn wait_all_exited_by(
    processes: &[Process],
    bound: Duration,
    wait: &dyn Fn(&Process, u32) -> std::io::Result<bool>,
) -> anyhow::Result<()> {
    let deadline = Instant::now().checked_add(bound);
    let mut survivors = Vec::new();
    for process in processes {
        // `INFINITE` is `u32::MAX`; a wait that long is clamped below it so it stays a bound. Once
        // the deadline has passed the rest are only polled, so every one still alive is found.
        let millis = match deadline {
            Some(deadline) => deadline.saturating_duration_since(Instant::now()).as_millis(),
            None => u128::from(u32::MAX - 1),
        };
        let millis = u32::try_from(millis).unwrap_or(u32::MAX - 1);
        let unconfirmed = match wait(process, millis) {
            Ok(true) => continue,
            Ok(false) => None,
            Err(e) => Some(e.to_string()),
        };
        survivors.push(Survivor {
            pid: process.pid,
            session: session_of(process.pid),
            unconfirmed,
        });
    }
    if survivors.is_empty() {
        Ok(())
    } else {
        Err(StillRunning::new(survivors, bound).into())
    }
}

fn session_of(pid: u32) -> Option<u32> {
    let mut session = 0u32;
    // SAFETY: `session` is a valid out pointer.
    unsafe { ProcessIdToSessionId(pid, &mut session) }
        .ok()
        .map(|()| session)
}

#[cfg(test)]
#[path = "procwait_tests.rs"]
mod procwait_tests;

#[cfg(test)]
#[path = "procwait_ending_tests.rs"]
mod procwait_ending_tests;
