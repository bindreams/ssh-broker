use super::*;
use crate::acl::descriptor_from_sddl;
use crate::test_support::{AclEntry, acl_entries};
use windows::Wdk::Storage::FileSystem::NtCreateDirectoryObject;
use windows::core::PWSTR;

/// `STANDARD_RIGHTS_REQUIRED` and every right of the kind (ntifs.h), which the `windows` crate does not have.
const DIRECTORY_ALL_ACCESS: u32 = 0xf_000f;
const SYMBOLIC_LINK_ALL_ACCESS: u32 = 0xf_0001;

#[test]
fn a_drive_that_fails_does_not_keep_the_others_from_being_read_and_is_named_with_its_reason() {
    let names = ["P:", "X:", "Q:", "Y:"].map(utf16);
    let mut asked = Vec::new();
    let error = for_each_drive(&names, |name| {
        let name = String::from_utf16_lossy(name);
        asked.push(name.clone());
        anyhow::ensure!(name != "P:" && name != "Q:", "refused {name}");
        Ok(())
    })
    .unwrap_err();
    assert_eq!(asked, ["P:", "X:", "Q:", "Y:"]);
    assert_eq!(
        format!("{error:#}"),
        "let the user read a drive: P: (refused P:), Q: (refused Q:)"
    );
}

#[test]
fn drives_that_can_all_be_read_are_no_error() {
    for_each_drive(&[utf16("X:")], |_| Ok(())).unwrap();
    for_each_drive(&[], |_| panic!("there is no drive")).unwrap();
}

/// `\GLOBAL??` holds the machine's device names, `C:` among them, and any process may list it.
#[test]
fn every_name_is_listed_also_when_the_first_buffer_is_too_small() {
    let directory = open_table(r"\GLOBAL??", DIRECTORY_QUERY).unwrap();
    let drive = std::env::var("SystemDrive").expect("SystemDrive is set");
    for bytes in [8, 0x1000, 0x10_0000] {
        let names: Vec<String> = names(directory.0, bytes)
            .unwrap()
            .iter()
            .map(|name| String::from_utf16_lossy(name))
            .collect();
        for expected in [drive.as_str(), "NUL", "PIPE", "GLOBALROOT"] {
            assert!(
                names.iter().any(|name| name.eq_ignore_ascii_case(expected)),
                "{expected} is missing with {bytes} bytes: {names:?}"
            );
        }
    }
}

#[test]
fn a_table_that_is_not_there_is_an_error_naming_it() {
    let error = open_table(r"\Sessions\0\DosDevices\no-such-logon", DIRECTORY_QUERY)
        .map(drop)
        .unwrap_err();
    let said = format!("{error:#}");
    assert!(said.contains(r"DosDevices\no-such-logon"), "{said}");
}

fn entries(object: HANDLE) -> Vec<AclEntry> {
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: a valid handle and out-pointers; `LocalSd` frees the descriptor, which `dacl` points into.
    unsafe {
        GetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut dacl),
            None,
            Some(&mut descriptor),
        )
    }
    .ok()
    .unwrap();
    let _descriptor = LocalSd(descriptor);
    assert!(!dacl.is_null(), "the object has an access list");
    // SAFETY: a valid ACL in the live descriptor.
    unsafe { acl_entries(dacl) }
}

#[link(name = "ntdll")]
unsafe extern "system" {
    /// The `windows` crate has the opening of a symbolic link and not its creation.
    fn NtCreateSymbolicLinkObject(
        handle: *mut HANDLE,
        access: u32,
        attributes: *const windows::Wdk::Foundation::OBJECT_ATTRIBUTES,
        target: *const UNICODE_STRING,
    ) -> NTSTATUS;
}

/// A table of the test's own, without a name, which no other test can reach: the logon's is granted by every test
/// that makes an unelevated token. It is closed to the user, as an elevated logon's is, and so is what is made in it.
fn closed_table() -> OwnedHandle {
    let closed = descriptor_from_sddl("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)").unwrap();
    let mut handle = HANDLE::default();
    let status = with_attributes(None, &[], Some(closed.0), |attributes| {
        // SAFETY: a valid out-pointer and attributes that outlive the call.
        unsafe { NtCreateDirectoryObject(&mut handle, DIRECTORY_ALL_ACCESS, attributes) }
    })
    .unwrap();
    assert_eq!(status, STATUS_SUCCESS, "make a table");
    OwnedHandle(handle)
}

/// A name in `table`, as a drive letter is one in a logon's.
fn make_name(table: HANDLE, name: &str) -> OwnedHandle {
    let mut target = utf16(r"\Device\Null");
    let bytes = (target.len() * 2) as u16;
    let target = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: PWSTR(target.as_mut_ptr()),
    };
    let mut handle = HANDLE::default();
    let status = with_attributes(Some(table), &utf16(name), None, |attributes| {
        // SAFETY: a valid out-pointer, and attributes and a target that outlive the call.
        unsafe { NtCreateSymbolicLinkObject(&mut handle, SYMBOLIC_LINK_ALL_ACCESS, attributes, &target) }
    })
    .unwrap();
    assert_eq!(status, STATUS_SUCCESS, "make the name {name}");
    OwnedHandle(handle)
}

#[test]
fn names_from_before_and_after_become_readable_and_no_more_and_granting_again_changes_nothing() {
    let user = Sid::current_user().unwrap();
    let text = user.to_sddl().unwrap();
    let rights = |object: HANDLE| {
        let own = entries(object).into_iter().filter(|entry| entry.trustee == text);
        own.map(|entry| (entry.mask, entry.flags)).collect::<Vec<_>>()
    };
    let table = closed_table();
    let before = make_name(table.0, "P:");
    assert_eq!(rights(table.0), [], "the table starts closed to the user");
    assert_eq!(rights(before.0), [], "the name starts closed to the user");

    allow_reading(table.0, &user).unwrap();
    let after = make_name(table.0, "X:");
    let to_names = (OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE).0 as u8;
    let mut of_the_table = rights(table.0);
    of_the_table.sort();
    assert_eq!(of_the_table, [(READ_NAME, to_names), (READ_TABLE, 0)]);
    assert_eq!(rights(before.0), [(READ_NAME, 0)], "a name from before");
    let of_the_later: Vec<u32> = rights(after.0).iter().map(|(mask, _)| *mask).collect();
    assert_eq!(of_the_later, [READ_NAME], "a name from after");

    let once = [table.0, before.0, after.0].map(entries);
    allow_reading(table.0, &user).unwrap();
    assert_eq!([table.0, before.0].map(entries), once[..2], "granted again");
    assert_eq!(
        rights(after.0).iter().fold(0, |all, (mask, _)| all | mask),
        READ_NAME,
        "a name from after, granted again"
    );
}
