//! The drive table of a logon session: the object directory in which `subst`, `net use` and `DefineDosDevice`
//! keep the letters the session made, and which Windows searches first for every letter.

use anyhow::Context;
use windows::Wdk::Storage::FileSystem::{NtOpenDirectoryObject, NtOpenSymbolicLinkObject, NtQueryDirectoryObject};
use windows::Wdk::System::SystemServices::{DIRECTORY_QUERY, DIRECTORY_TRAVERSE, SYMBOLIC_LINK_QUERY};
use windows::Win32::Foundation::{
    HANDLE, HLOCAL, LocalFree, NTSTATUS, STATUS_BUFFER_TOO_SMALL, STATUS_MORE_ENTRIES, STATUS_NO_MORE_ENTRIES,
    STATUS_SUCCESS, UNICODE_STRING,
};
use windows::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo,
    TRUSTEE_IS_SID, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACE_FLAGS, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, NO_INHERITANCE, OBJECT_INHERIT_ACE,
    PSECURITY_DESCRIPTOR, TOKEN_STATISTICS, TokenStatistics,
};
use windows::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};
use windows::core::PWSTR;

use super::{LocalSd, OpenOutcome, Sid, classify_open, status_error, with_attributes};
use crate::winutil::{OwnedHandle, token_information};

const READ_TABLE: u32 = DIRECTORY_QUERY | DIRECTORY_TRAVERSE | READ_CONTROL.0;
const READ_NAME: u32 = SYMBOLIC_LINK_QUERY | READ_CONTROL.0;
const CHANGE_DACL: u32 = READ_CONTROL.0 | WRITE_DAC.0;
/// Room for the names of any ordinary logon.
const LIST_BYTES: usize = 0x8000;

/// Where Windows keeps the drive table of the logon session of `token`.
fn table_path(token: HANDLE) -> anyhow::Result<String> {
    let info = token_information(token, TokenStatistics).context("read the token's logon session")?;
    // SAFETY: every bit pattern is a valid `TOKEN_STATISTICS`.
    let logon = unsafe { info.header::<TOKEN_STATISTICS>() }?.AuthenticationId;
    Ok(format!(
        r"\Sessions\0\DosDevices\{:08x}-{:08x}",
        logon.HighPart, logon.LowPart
    ))
}

/// The object directory at `path`, opened with `access`.
fn open_table(path: &str, access: u32) -> anyhow::Result<OwnedHandle> {
    open(None, &utf16(path), |handle, attributes| {
        // SAFETY: a valid out-pointer and attributes that outlive the call.
        unsafe { NtOpenDirectoryObject(handle, access, attributes) }
    })
    .with_context(|| format!("open the drive table {path}"))?
    .with_context(|| format!("there is no drive table {path}"))
}

/// Let the user of `token` read the drive table of the token's logon session: the table, the names in it now
/// and the names made later. The token of an elevated process is the one that may do this.
///
/// The table of an elevated logon admits `Administrators`, SYSTEM and whoever made a name. An unelevated token
/// made from it has none of these, and then every lookup of a letter is refused, `C:` too, because the table is
/// searched before the machine's. Making and removing names stays refused: elevated programs of the logon use
/// the same table, and an unelevated one must not decide what a letter means to them.
///
/// Granting again changes nothing, so sessions that start together may each do it.
pub(crate) fn allow_reading_drives(token: HANDLE) -> anyhow::Result<()> {
    let path = table_path(token)?;
    let table = open_table(&path, DIRECTORY_QUERY | CHANGE_DACL)?;
    allow_reading(table.0, &Sid::of_token(token)?).with_context(|| format!("the drive table {path}"))
}

/// Let `user` read `table`, the names in it now and the names made later.
fn allow_reading(table: HANDLE, user: &Sid) -> anyhow::Result<()> {
    // The table first: a name made after this inherits the grant, and one made before it is in the list below.
    grant(
        table,
        user,
        &[
            (READ_TABLE, NO_INHERITANCE),
            (READ_NAME, OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE),
        ],
    )
    .context("let the user read it")?;
    for_each_drive(&names(table, LIST_BYTES).context("list its names")?, |name| {
        // `None` is a name that was removed since it was listed.
        open_name(table, name)?.map_or(Ok(()), |link| grant(link.0, user, &[(READ_NAME, NO_INHERITANCE)]))
    })
}

/// The name `name` of `table`, opened to change who may read it; `None` when it is not there.
fn open_name(table: HANDLE, name: &[u16]) -> anyhow::Result<Option<OwnedHandle>> {
    open(Some(table), name, |handle, attributes| {
        // SAFETY: a valid out-pointer and attributes that outlive the call.
        unsafe { NtOpenSymbolicLinkObject(handle, CHANGE_DACL, attributes) }
    })
}

/// Call `allow` for every name, also after one that failed: a drive whose access list cannot be changed says
/// nothing about the others. The error has each drive that failed with its reason.
fn for_each_drive(names: &[Vec<u16>], mut allow: impl FnMut(&[u16]) -> anyhow::Result<()>) -> anyhow::Result<()> {
    let failed: Vec<String> = names
        .iter()
        .filter_map(|name| {
            let error = allow(name).err()?;
            Some(format!("{} ({error:#})", String::from_utf16_lossy(name)))
        })
        .collect();
    anyhow::ensure!(failed.is_empty(), "let the user read a drive: {}", failed.join(", "));
    Ok(())
}

fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// The object `call` opens at `name`; `None` when nothing is there.
fn open(
    root: Option<HANDLE>,
    name: &[u16],
    call: impl FnOnce(*mut HANDLE, *const windows::Wdk::Foundation::OBJECT_ATTRIBUTES) -> NTSTATUS,
) -> anyhow::Result<Option<OwnedHandle>> {
    let mut handle = HANDLE::default();
    let status = with_attributes(root, name, None, |attributes| call(&mut handle, attributes))?;
    match classify_open(status) {
        OpenOutcome::Opened => Ok(Some(OwnedHandle(handle))),
        OpenOutcome::Missing => Ok(None),
        _ => Err(status_error(status)).context("open the object"),
    }
}

/// The names of the symbolic links in `directory`, which drive letters are. The buffer they are read into has
/// `bytes` at first and grows as needed.
fn names(directory: HANDLE, bytes: usize) -> anyhow::Result<Vec<Vec<u16>>> {
    /// `OBJECT_DIRECTORY_INFORMATION`, which the `windows` crate does not have.
    #[repr(C)]
    struct Entry {
        name: UNICODE_STRING,
        kind: UNICODE_STRING,
    }
    /// # Safety
    /// `text` points to `Length` readable bytes.
    unsafe fn units(text: &UNICODE_STRING) -> Vec<u16> {
        // SAFETY: the caller's.
        unsafe { std::slice::from_raw_parts(text.Buffer.0, usize::from(text.Length) / 2) }.to_vec()
    }

    // One call that returns every name is a consistent list; one per call could skip a name when another is
    // removed in between. So a buffer that was too small is replaced by a larger one, and the list read anew.
    let mut buffer = vec![0u64; bytes.div_ceil(8)];
    loop {
        // SAFETY: the length is the live buffer's, and `context` is a local.
        let status = unsafe {
            let mut context = 0u32;
            NtQueryDirectoryObject(
                directory,
                Some(buffer.as_mut_ptr().cast()),
                u32::try_from(buffer.len() * 8).context("the directory has too many names")?,
                false,
                true,
                &mut context,
                None,
            )
        };
        match status {
            STATUS_NO_MORE_ENTRIES => return Ok(Vec::new()),
            STATUS_MORE_ENTRIES | STATUS_BUFFER_TOO_SMALL => buffer = vec![0u64; buffer.len() * 2],
            STATUS_SUCCESS => break,
            other => return Err(status_error(other)).context("read the names of the directory"),
        }
    }
    let link = utf16("SymbolicLink");
    let mut found = Vec::new();
    let mut entry = buffer.as_ptr().cast::<Entry>();
    // SAFETY: a success wrote an array of entries that ends in a zeroed one, whose strings point into the buffer.
    unsafe {
        while !(*entry).name.Buffer.is_null() {
            if units(&(*entry).kind) == link {
                found.push(units(&(*entry).name));
            }
            entry = entry.add(1);
        }
    }
    Ok(found)
}

/// Add `rights`, each with its inheritance, for `user` to the DACL of `object`, which needs [`CHANGE_DACL`].
fn grant(object: HANDLE, user: &Sid, rights: &[(u32, ACE_FLAGS)]) -> anyhow::Result<()> {
    let entries: Vec<EXPLICIT_ACCESS_W> = rights
        .iter()
        .map(|&(access, inheritance)| EXPLICIT_ACCESS_W {
            grfAccessPermissions: access,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                ptstrName: PWSTR(user.as_psid().0.cast()),
                ..Default::default()
            },
        })
        .collect();
    let mut old: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: a valid handle and out-pointers; `LocalSd` frees the descriptor, which `old` points into.
    unsafe {
        GetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut old),
            None,
            Some(&mut descriptor),
        )
    }
    .ok()
    .context("read the access list")?;
    let _descriptor = LocalSd(descriptor);
    // A null DACL admits everyone; merging into it would admit only the user.
    if old.is_null() {
        return Ok(());
    }
    let mut new: *mut ACL = std::ptr::null_mut();
    // SAFETY: the entries' SID and `old` outlive the call; the new list is freed below.
    unsafe { SetEntriesInAclW(Some(&entries), Some(old), &mut new) }
        .ok()
        .context("make the access list")?;
    // SAFETY: a valid handle and the list just made.
    let set = unsafe {
        SetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new),
            None,
        )
    };
    // SAFETY: the allocation of the call above, freed once.
    let _ = unsafe { LocalFree(Some(HLOCAL(new.cast()))) };
    set.ok().context("write the access list")
}

#[cfg(test)]
#[path = "drive_table_tests.rs"]
mod drive_table_tests;
