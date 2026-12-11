//! The live descendants of a process, found without mistaking a reused process id for one.
//!
//! Windows never updates a process's recorded parent id, and ids are reused, so "the processes
//! whose parent id is X" can include one that is no descendant of X; [`Entry::is_child_of`] tells
//! them apart. A descendant that cannot be opened is named in [`Descendants::unopened`], so a
//! process left alive is never silent.
#![allow(dead_code)]

use std::collections::BTreeSet;

use ssh_broker::winutil::OwnedHandle;
use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemProcessInformation};
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows::Win32::Foundation::{
    ERROR_INVALID_PARAMETER, FILETIME, HANDLE, STATUS_INFO_LENGTH_MISMATCH, WAIT_OBJECT_0,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_BASIC_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};
use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

/// A descendant, held open.
pub struct Member {
    pub pid: u32,
    pub parent: u32,
    /// The executable name as the system lists it, for example `PING.EXE`.
    pub exe: String,
    created: u64,
    process: OwnedHandle,
}

impl Member {
    /// The process, held open by this member.
    pub fn handle(&self) -> HANDLE {
        self.process.0
    }
}

/// What [`descendants`] found.
pub struct Descendants {
    pub members: Vec<Member>,
    /// Descendants that could not be opened or read, and those under them, which are not opened,
    /// each with the reason; one gone from a later list is left out.
    pub unopened: Vec<String>,
}

/// A process the system lists.
pub struct Entry {
    pub pid: u32,
    pub parent: u32,
    /// When it was created, as a 64-bit FILETIME. With `pid`, it names the process.
    pub created: u64,
    pub exe: String,
}

impl Entry {
    /// Whether process `parent_pid`, created at `parent_created`, started this one: this names it
    /// as its parent and was created after it. Holds for a parent that had its id from its creation
    /// until this entry was listed: one held open, or one in the same list. One created earlier names
    /// an earlier holder of the id. Strictly after, as a process runs for milliseconds before it can
    /// start one.
    pub fn is_child_of(&self, parent_pid: u32, parent_created: u64) -> bool {
        self.parent == parent_pid && self.created > parent_created
    }
}

/// The entries that [`Entry::is_child_of`] process `parent_pid`, created at `parent_created`.
fn children(entries: &[Entry], parent_pid: u32, parent_created: u64) -> impl Iterator<Item = &Entry> {
    entries
        .iter()
        .filter(move |entry| entry.is_child_of(parent_pid, parent_created))
}

/// Every process the system lists, each with its creation time, which the system gives here without
/// opening the process.
pub fn snapshot() -> Vec<Entry> {
    // `u64`s, so the records the call writes are aligned as it expects.
    let mut buffer: Vec<u64> = Vec::new();
    loop {
        let mut needed = 0u32;
        // SAFETY: `buffer` is writable for the length passed; `needed` is a valid out-pointer.
        let status = unsafe {
            NtQuerySystemInformation(
                SystemProcessInformation,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut needed,
            )
        };
        // Processes started since the length was given can need more again.
        if status == STATUS_INFO_LENGTH_MISMATCH {
            debug_assert!(
                needed as usize > buffer.len() * 8,
                "a list that did not fit asks for more room"
            );
            buffer.resize((needed as usize).div_ceil(8), 0);
            continue;
        }
        status.ok().expect("list the processes");
        break;
    }
    let base = buffer.as_ptr().cast::<u8>();
    let mut entries = Vec::new();
    let mut offset = 0;
    loop {
        // SAFETY: the call wrote a chain of records into `buffer`, each at the offset the one before names.
        let info = unsafe { &*base.add(offset).cast::<SYSTEM_PROCESS_INFORMATION>() };
        let exe = if info.ImageName.Buffer.is_null() {
            String::new()
        } else {
            // SAFETY: the name is `Length` bytes of UTF-16 inside `buffer`.
            String::from_utf16_lossy(unsafe {
                std::slice::from_raw_parts(info.ImageName.Buffer.0, usize::from(info.ImageName.Length) / 2)
            })
        };
        entries.push(Entry {
            pid: info.UniqueProcessId.0 as usize as u32,
            // winternl.h hides `InheritedFromUniqueProcessId` as `Reserved2`, and `CreateTime` in `Reserved1`
            // after `WorkingSetPrivateSize`, `HardFaultCount`, `NumberOfThreadsHighWatermark` and `CycleTime`.
            parent: info.Reserved2 as usize as u32,
            created: u64::from_ne_bytes(info.Reserved1[24..32].try_into().unwrap()),
            exe,
        });
        if info.NextEntryOffset == 0 {
            break;
        }
        offset += info.NextEntryOffset as usize;
    }
    debug_assert!(
        {
            // SAFETY: the pseudo-handle of this process.
            let own = unsafe { GetCurrentProcess() };
            let listed = entries.iter().find(|entry| entry.pid == std::process::id());
            listed.map(|entry| (entry.parent, entry.created))
                == Some((recorded_parent(own).unwrap(), creation_time(own).unwrap()))
        },
        "the hidden fields of SYSTEM_PROCESS_INFORMATION are not where this reads them"
    );
    entries
}

/// The creation time of `process` as a 64-bit FILETIME.
fn creation_time(process: HANDLE) -> windows::core::Result<u64> {
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: `process` is a live handle with query access; the out-pointers are valid.
    unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) }?;
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// The parent id recorded in `process` itself.
fn recorded_parent(process: HANDLE) -> windows::core::Result<u32> {
    let mut info = PROCESS_BASIC_INFORMATION::default();
    // SAFETY: `info` is a valid out buffer of the size passed; `process` is a live handle with query
    // access.
    unsafe {
        NtQueryInformationProcess(
            process,
            ProcessBasicInformation,
            &mut info as *mut PROCESS_BASIC_INFORMATION as *mut std::ffi::c_void,
            std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    }
    .ok()?;
    Ok(info.InheritedFromUniqueProcessId as u32)
}

/// Every process under `root` (process `root_pid`, itself excluded) that is provably a
/// descendant: its recorded parent is `root_pid` or a descendant, and it was created after that
/// parent. `root` stays open for the call, so `root_pid` cannot have been reused.
pub fn descendants(root: HANDLE, root_pid: u32) -> Descendants {
    walk(root, root_pid, &[])
}

/// The descendants of `root` that are not in `known`, looking under `known` too. A member of
/// `known` is held open, so its id cannot have been reused, even after it has exited.
fn walk(root: HANDLE, root_pid: u32, known: &[Member]) -> Descendants {
    let root_created = creation_time(root).expect("GetProcessTimes of the root process");
    let entries = snapshot();
    let mut members: Vec<Member> = Vec::new();
    let mut refused: Vec<(&Entry, String)> = Vec::new();
    // (pid, creation time) of the processes whose children are looked for: the root and `known`, held
    // open, and every descendant in `entries` that was opened or has exited since the snapshot, as
    // `is_child_of` holds within one list. One that was refused is not: its subtree is named below.
    let mut parents = vec![(root_pid, root_created)];
    parents.extend(known.iter().map(|m| (m.pid, m.created)));
    while let Some((parent_pid, parent_created)) = parents.pop() {
        for entry in children(&entries, parent_pid, parent_created) {
            if known.iter().any(|m| m.pid == entry.pid) {
                continue;
            }
            // SAFETY: a plain open by id; the handle is closed by `OwnedHandle`.
            let opened = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                    false,
                    entry.pid,
                )
            };
            let process = match opened {
                Ok(handle) => OwnedHandle(handle),
                // Gone since the snapshot: not a survivor itself.
                Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                    parents.push((entry.pid, entry.created));
                    continue;
                }
                Err(e) => {
                    refused.push((entry, e.to_string()));
                    continue;
                }
            };
            let created = match creation_time(process.0) {
                Ok(created) => created,
                Err(e) => {
                    refused.push((entry, format!("no creation time: {e}")));
                    continue;
                }
            };
            parents.push((entry.pid, entry.created));
            // The listed process has exited since the snapshot and a newer one has its id.
            if created != entry.created {
                continue;
            }
            members.push(Member {
                pid: entry.pid,
                parent: entry.parent,
                exe: entry.exe.clone(),
                created,
                process,
            });
        }
    }
    // What is under a refused entry is not opened either; the entry is in `entries`, so `children` holds for it.
    let mut under_refused: Vec<&Entry> = refused.iter().map(|(entry, _)| *entry).collect();
    while let Some(parent) = under_refused.pop() {
        for child in children(&entries, parent.pid, parent.created) {
            refused.push((child, format!("under pid {}, which was not opened", parent.pid)));
            under_refused.push(child);
        }
    }
    // An entry may have exited since the snapshot and left its id to another process: it is named only
    // if a later list still has it.
    let unopened = if refused.is_empty() {
        Vec::new()
    } else {
        let now = snapshot();
        refused
            .into_iter()
            .filter(|(entry, _)| now.iter().any(|e| e.pid == entry.pid && e.created == entry.created))
            .map(|(entry, reason)| format!("pid {} {}: {reason}", entry.pid, entry.exe))
            .collect()
    };
    Descendants { members, unopened }
}

/// Terminate `root` and the descendants reachable from it through a chain of parents each held
/// open or in the same list as its child (a child whose parent had exited unheld before the list
/// is not), and wait for each to exit. What is under a descendant that could not be opened is
/// named, not ended. A pass looks only after every process ended so far has exited, and looks under
/// all of them, so a child that one of them started before it exited is found by its recorded
/// parent, as [`descendants`] does; the last pass finds nothing new. Returns what was not ended: a
/// descendant that could not be opened, terminated or waited for, and each process under one that
/// could not be opened, each with the reason.
pub fn terminate_tree(root: HANDLE, root_pid: u32) -> BTreeSet<String> {
    let mut problems = BTreeSet::new();
    end(root, &format!("root pid {root_pid}"), &mut problems);
    let mut ended: Vec<Member> = Vec::new();
    loop {
        let found = walk(root, root_pid, &ended);
        problems.extend(found.unopened);
        if found.members.is_empty() {
            return problems;
        }
        for member in found.members {
            end(
                member.process.0,
                &format!("pid {} {}", member.pid, member.exe),
                &mut problems,
            );
            ended.push(member);
        }
    }
}

/// The user `process` runs as, in SDDL form, or `None` when that cannot be read.
pub fn owner_sddl(process: HANDLE) -> Option<String> {
    ssh_broker::acl::Sid::of_process(process).ok()?.to_sddl().ok()
}

/// Terminate every process that runs as the user `sid_text` (SDDL form) and wait for each to exit,
/// pass after pass until a pass finds none: a process ended in one pass can have started another.
/// A process that cannot be ended is reported and is not looked at again.
///
/// Processes that cannot be opened are skipped: the system's own are, and an account's own are
/// opened by the administrator that runs the tests.
pub fn terminate_processes_of(sid_text: &str) -> BTreeSet<String> {
    let own = std::process::id();
    let mut problems = BTreeSet::new();
    let mut given_up: BTreeSet<u32> = BTreeSet::new();
    loop {
        let mut found = Vec::new();
        for entry in snapshot() {
            if entry.pid == own || entry.pid == 0 || given_up.contains(&entry.pid) {
                continue;
            }
            // SAFETY: a plain open by id; the handle is closed by `OwnedHandle`.
            let Ok(handle) = (unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                    false,
                    entry.pid,
                )
            }) else {
                continue;
            };
            let process = OwnedHandle(handle);
            if owner_sddl(process.0).is_some_and(|owner| owner == sid_text) {
                found.push((entry, process));
            }
        }
        if found.is_empty() {
            return problems;
        }
        for (entry, process) in found {
            let before = problems.len();
            end(process.0, &format!("pid {} {}", entry.pid, entry.exe), &mut problems);
            if problems.len() != before {
                given_up.insert(entry.pid);
            }
        }
    }
}

/// How long a terminated process may take to be gone. Termination is asynchronous but quick; a
/// process still there after this is stuck in the kernel, and is reported instead of waited for.
const EXIT_AFTER_TERMINATE_BOUND_MS: u32 = 30_000;

/// Terminate `process` and wait for it to exit, up to [`EXIT_AFTER_TERMINATE_BOUND_MS`]; a
/// process that is still there then is added to `problems`.
fn end(process: HANDLE, name: &str, problems: &mut BTreeSet<String>) {
    // SAFETY: `process` is a live process handle with terminate access.
    let terminated = unsafe { TerminateProcess(process, 1) };
    if let Err(e) = &terminated
        && !has_exited(process)
    {
        problems.insert(format!("{name}: {e}"));
        return;
    }
    // SAFETY: as above; the handle carries SYNCHRONIZE.
    let rc = unsafe { WaitForSingleObject(process, EXIT_AFTER_TERMINATE_BOUND_MS) }; // sleep-ok: failure bound on a terminated process's exit, an external event; expiry is reported and is not read as state
    if rc != WAIT_OBJECT_0 {
        // An exit status that is already set while the process is listed means it began to end by
        // itself and is stuck ending; a refused `TerminateProcess` then says nothing about the kernel.
        let how = match terminated {
            Ok(()) => "after being terminated".to_string(),
            Err(e) => format!(
                "(TerminateProcess was refused: {e}; the exit status was already set, so the process had begun to end by itself and is stuck ending)"
            ),
        };
        problems.insert(format!(
            "{name}: still there {EXIT_AFTER_TERMINATE_BOUND_MS} ms {how} ({rc:?})"
        ));
    }
}

pub fn has_exited(process: HANDLE) -> bool {
    /// `STILL_ACTIVE`: the exit code of a process that has not exited.
    const STILL_ACTIVE: u32 = 259;
    let mut code = 0u32;
    // SAFETY: a live process handle and a valid out-pointer.
    unsafe { GetExitCodeProcess(process, &mut code) }.is_ok() && code != STILL_ACTIVE
}
