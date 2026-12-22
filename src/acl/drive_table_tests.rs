use super::*;
use crate::acl::descriptor_from_sddl;
use crate::test_support::{AclEntry, DeviceName, acl_entries, assert_elevated};
use crate::winutil::own_token;
use windows::Win32::Security::{GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION};
use windows::core::BOOL;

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

/// Elevated (CI only): only an elevated logon's table keeps its own user out. The name is given the access list it
/// has in a logon whose table was never opened to the user: an earlier test may have done that to this one.
#[test]
fn a_name_from_before_becomes_readable_and_no_more_and_granting_again_changes_nothing() {
    assert_elevated();
    let token = own_token().unwrap();
    let user = Sid::of_token(token.0).unwrap().to_sddl().unwrap();
    let name = format!("sb-drive-table-{}", std::process::id());
    let _made = DeviceName::new(&name).expect("make a device name");
    let table = open_table(&table_path(token.0).unwrap(), DIRECTORY_QUERY | CHANGE_DACL).unwrap();
    let link = open(Some(table.0), &utf16(&name), |handle, attributes| {
        // SAFETY: a valid out-pointer and attributes that outlive the call.
        unsafe { NtOpenSymbolicLinkObject(handle, CHANGE_DACL, attributes) }
    })
    .unwrap()
    .expect("the name is in the table");
    let closed = descriptor_from_sddl("D:P(A;;0xf0001;;;SY)(A;;0xf0001;;;BA)").unwrap();
    let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: a valid descriptor that outlives both calls, and local out-pointers.
    unsafe {
        GetSecurityDescriptorDacl(closed.0, &mut present, &mut dacl, &mut defaulted).unwrap();
        SetSecurityInfo(
            link.0,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        )
    }
    .ok()
    .unwrap();
    let of_the_user = |entries: &[AclEntry]| {
        let own = entries.iter().filter(|entry| entry.trustee == user);
        own.map(|entry| (entry.mask, entry.flags)).collect::<Vec<_>>()
    };
    assert_eq!(of_the_user(&entries(link.0)), [], "the user starts with no entry");

    allow_reading_drives(token.0).unwrap();
    let (name_after, table_after) = (entries(link.0), entries(table.0));
    assert_eq!(of_the_user(&name_after), [(READ_NAME, 0)], "{name_after:?}");
    let to_names = (OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE).0 as u8;
    for given in [(READ_TABLE, 0), (READ_NAME, to_names)] {
        assert!(of_the_user(&table_after).contains(&given), "{given:?}: {table_after:?}");
    }

    allow_reading_drives(token.0).unwrap();
    assert_eq!(entries(link.0), name_after, "the name, granted again");
    assert_eq!(entries(table.0), table_after, "the table, granted again");
}
