//! Unit tests for the `acl` module. Windows-only (the module is `#[cfg(windows)]`);
//! they run on a real Windows host via the cross-compile -> scp -> run loop and fail loudly if the
//! ACL primitives are broken (no skip-on-missing).
use super::*;
use windows::Win32::Security::Authorization::SetNamedSecurityInfoW;
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetSecurityDescriptorSacl,
    PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[test]
fn current_user_sid_is_the_one_whoami_reports() {
    let text = crate::test_support::whoami_csv("/user");
    let reported = text
        .trim()
        .rsplit(',')
        .next()
        .map(|field| field.trim_matches('"'))
        .unwrap_or_default();

    assert!(reported.starts_with("S-1-"), "whoami printed no SID: {text}");
    assert_eq!(Sid::current_user().unwrap().to_sddl().unwrap(), reported);
}

/// A logon SID is `S-1-5-5-<high>-<low>`, and is the one Windows gives for the class `TokenLogonSid`, a
/// different read from the group walk under test.
#[test]
fn the_logon_sid_of_this_process_is_a_logon_session_sid() {
    use crate::winutil::token_information;
    use windows::Win32::Security::{SID_AND_ATTRIBUTES, TOKEN_GROUPS, TokenLogonSid};
    let token = crate::winutil::own_token().unwrap();
    let logon = Sid::logon_of_token(token.0).unwrap().to_sddl().unwrap();
    let parts: Vec<&str> = logon.split('-').collect();
    assert_eq!(parts.len(), 6, "{logon}");
    assert_eq!(&parts[..4], ["S", "1", "5", "5"], "{logon}");

    let info = token_information(token.0, TokenLogonSid).expect("read the logon SID class");
    // SAFETY: the group count is a `u32`.
    let count = unsafe { info.header::<u32>() }.expect("read the group count");
    assert_eq!(count, 1, "the class names one group");
    // SAFETY: every bit pattern is a valid `SID_AND_ATTRIBUTES` (a pointer and an integer).
    let groups = unsafe { info.array::<SID_AND_ATTRIBUTES>(std::mem::offset_of!(TOKEN_GROUPS, Groups), 1) }
        .expect("read the group");
    let given = info.sid(groups[0].Sid).expect("read the group's SID");
    assert_eq!(sid_to_string(given).unwrap(), logon);
}

#[test]
fn well_known_sids_are_the_documented_ones() {
    assert_eq!(
        Sid::well_known(WellKnown::System).unwrap().to_sddl().unwrap(),
        "S-1-5-18"
    );
    assert_eq!(
        Sid::well_known(WellKnown::Administrators).unwrap().to_sddl().unwrap(),
        "S-1-5-32-544"
    );
}

#[test]
fn harden_then_verify_roundtrips() {
    let dir = std::env::temp_dir().join(format!("ssh-broker-acltest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let me = Sid::current_user().unwrap();
    harden_dir(&dir, &me).unwrap();
    assert!(
        verify_dir_acl(&dir, &me, crate::socket_loc::Integrity::Medium).unwrap(),
        "a freshly hardened dir must verify"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn unhardened_dir_does_not_verify() {
    // A default temp dir carries inherited/broad perms (not PROTECTED); the exact-match
    // verifier must reject it.
    let dir = std::env::temp_dir().join(format!("ssh-broker-acl-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let me = Sid::current_user().unwrap();
    assert!(
        !verify_dir_acl(&dir, &me, crate::socket_loc::Integrity::Medium).unwrap(),
        "an un-hardened dir must NOT verify"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn hardened_dir_with_extra_everyone_ace_does_not_verify() {
    // The load-bearing security assertion: after hardening, injecting an over-broad
    // Everyone:F grant must break verification (the verifier rejects any grantee outside
    // {target, SYSTEM, Administrators}). This is the local-EoP vector the ACL prevents.
    let dir = std::env::temp_dir().join(format!("ssh-broker-acl-eve-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let me = Sid::current_user().unwrap();
    harden_dir(&dir, &me).unwrap();
    assert!(
        verify_dir_acl(&dir, &me, crate::socket_loc::Integrity::Medium).unwrap(),
        "sanity: a freshly hardened dir must verify before we corrupt it"
    );

    // Add an explicit Everyone (S-1-1-0) Full-Control ACE; the protected DACL is kept.
    let status = std::process::Command::new("icacls")
        .arg(&dir)
        .arg("/grant")
        .arg("*S-1-1-0:(OI)(CI)F")
        .status()
        .expect("run icacls");
    assert!(status.success(), "icacls /grant should succeed");

    assert!(
        !verify_dir_acl(&dir, &me, crate::socket_loc::Integrity::Medium).unwrap(),
        "a dir granting Everyone must NOT verify"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn hardened_dir_with_deny_ace_does_not_verify() {
    // A DENY ACE (any) must break the exact-match (all-ALLOW) verifier.
    let dir = std::env::temp_dir().join(format!("ssh-broker-acl-deny-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let me = Sid::current_user().unwrap();
    harden_dir(&dir, &me).unwrap();
    let status = std::process::Command::new("icacls")
        .arg(&dir)
        .arg("/deny")
        .arg("*S-1-1-0:(F)")
        .status()
        .expect("run icacls");
    assert!(status.success(), "icacls /deny should succeed");
    assert!(
        !verify_dir_acl(&dir, &me, crate::socket_loc::Integrity::Medium).unwrap(),
        "a DENY ACE must break verification"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn hardened_dir_with_inheritance_enabled_does_not_verify() {
    // Re-enabling inheritance clears the PROTECTED flag and merges inherited parent ACEs;
    // the verifier must reject the now-non-protected DACL.
    let dir = std::env::temp_dir().join(format!("ssh-broker-acl-inh-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let me = Sid::current_user().unwrap();
    harden_dir(&dir, &me).unwrap();
    let status = std::process::Command::new("icacls")
        .arg(&dir)
        .arg("/inheritance:e")
        .status()
        .expect("run icacls");
    assert!(status.success(), "icacls /inheritance:e should succeed");
    assert!(
        !verify_dir_acl(&dir, &me, crate::socket_loc::Integrity::Medium).unwrap(),
        "a non-protected (inheritance-enabled) DACL must NOT verify"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// install directory ------------------------------------------------------------------

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows::Win32::Foundation::{
    ERROR_SUCCESS, GetLastError, LUID, STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SHARING_VIOLATION, STATUS_SUCCESS,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    SE_RESTORE_NAME, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES, TOKEN_ALL_ACCESS, TOKEN_DUPLICATE,
    TOKEN_PRIVILEGES, TOKEN_QUERY, TokenImpersonation,
};
use windows::Win32::System::Threading::SetThreadToken;

/// A not-yet-created path under the temp dir that is removed on drop.
struct TempPath(PathBuf);

impl TempPath {
    fn new(tag: &str) -> TempPath {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        TempPath(std::env::temp_dir().join(format!("ssh-broker-install-{tag}-{}-{n}", std::process::id())))
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn icacls(args: &[&std::ffi::OsStr]) -> String {
    let out = Command::new("icacls").args(args).output().expect("run icacls");
    assert!(
        out.status.success(),
        "icacls {args:?} failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn icacls_str(dir: &Path, rest: &[&str]) -> String {
    let mut args: Vec<&std::ffi::OsStr> = vec![dir.as_os_str()];
    args.extend(rest.iter().map(std::ffi::OsStr::new));
    icacls(&args)
}

/// A fresh install directory that `ensure_install_dir` made.
fn hardened_install_dir(tag: &str) -> TempPath {
    let dir = TempPath::new(tag);
    ensure_install_dir(&dir.0).unwrap();
    assert!(
        verify_install_dir_acl(&dir.0).unwrap(),
        "sanity: a fresh install dir must verify"
    );
    dir
}

#[test]
fn ensure_install_dir_creates_a_directory_that_verifies() {
    let dir = TempPath::new("create");
    ensure_install_dir(&dir.0).unwrap();
    assert!(dir.0.is_dir());
    assert!(verify_install_dir_acl(&dir.0).unwrap());
}

#[test]
fn ensure_install_dir_accepts_its_own_previous_result() {
    let dir = hardened_install_dir("again");
    let before = icacls_str(&dir.0, &[]);
    ensure_install_dir(&dir.0).unwrap();
    assert_eq!(icacls_str(&dir.0, &[]), before, "the DACL must not change");
    assert!(verify_install_dir_acl(&dir.0).unwrap());
}

#[test]
fn ensure_install_dir_rejects_a_default_inherited_directory_and_leaves_it_unchanged() {
    let dir = TempPath::new("default");
    std::fs::create_dir_all(&dir.0).unwrap();
    let before = icacls_str(&dir.0, &[]);

    let err = format!("{:#}", ensure_install_dir(&dir.0).unwrap_err());

    assert!(
        err.contains(&dir.0.display().to_string()),
        "the error must name the directory: {err}"
    );
    assert!(err.contains("owner"), "the error must name the owner found: {err}");
    assert!(err.contains("remove"), "the error must say how to fix it: {err}");
    assert_eq!(icacls_str(&dir.0, &[]), before, "the DACL must be left unchanged");
    assert_eq!(
        std::fs::read_dir(&dir.0).unwrap().count(),
        0,
        "nothing may be written into it"
    );
}

/// Give `dir` the install-directory policy ([`INSTALL_DIR_SDDL`]) with `owner` as its owner.
/// Setting an owner other than the caller's needs SeRestorePrivilege, so the caller enables it.
fn set_install_policy(dir: &Path, owner: &Sid) {
    set_security(
        dir,
        &INSTALL_DIR_SDDL.replace("O:BA", &format!("O:{}", owner.to_sddl().unwrap())),
    );
}

/// Replace `dir`'s owner and protected DACL with those of `sddl`.
fn set_security(dir: &Path, sddl: &str) {
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let path_w = wide(dir);
    unsafe {
        let mut psd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl_w.as_ptr()), SDDL_REVISION_1, &mut psd, None)
            .unwrap();
        let _sd = LocalSd(psd);
        let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
        let mut dacl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(psd, &mut present, &mut dacl, &mut defaulted).unwrap();
        let mut sd_owner = PSID::default();
        GetSecurityDescriptorOwner(psd, &mut sd_owner, &mut defaulted).unwrap();
        SetNamedSecurityInfoW(
            PCWSTR(path_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            Some(sd_owner),
            None,
            Some(dacl as *const ACL),
            None,
        )
        .ok()
        .unwrap();
    }
}

/// Enable SeRestorePrivilege on this process token (held, disabled, by an elevated administrator).
fn enable_restore_privilege() {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).unwrap();
        let _token = OwnedHandle(token);
        let mut luid = LUID::default();
        LookupPrivilegeValueW(PCWSTR::null(), SE_RESTORE_NAME, &mut luid).unwrap();
        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None).unwrap();
        // AdjustTokenPrivileges succeeds even when it assigned nothing; that case is an error here.
        assert_eq!(
            GetLastError(),
            ERROR_SUCCESS,
            "SeRestorePrivilege is not held: run elevated"
        );
    }
}

#[test]
fn install_dir_problem_blames_only_the_owner_of_an_otherwise_exact_directory() {
    // Host-safe: the owner is this user, who is not Administrators.
    let dir = TempPath::new("owner-me");
    std::fs::create_dir(&dir.0).unwrap();
    let me = Sid::current_user().unwrap();
    set_install_policy(&dir.0, &me);

    let problem = install_dir_problem(&dir.0)
        .unwrap()
        .expect("a foreign owner is a problem");
    assert!(
        problem.contains(&me.to_sddl().unwrap()),
        "it must name the owner found: {problem}"
    );
    assert!(
        problem.contains("Administrators"),
        "it must name the owner wanted: {problem}"
    );
    assert!(
        !problem.contains("ACL is not") && !problem.contains("not the hardened"),
        "the ACL is exact, so the message must not blame it: {problem}"
    );
}

/// Elevated (CI only): setting an owner other than the caller's needs SeRestorePrivilege.
#[test]
fn a_trusted_owner_is_accepted_and_a_users_owner_is_refused_with_the_same_acl() {
    let dir = TempPath::new("owner-control");
    std::fs::create_dir(&dir.0).unwrap();
    enable_restore_privilege();

    set_install_policy(&dir.0, &Sid::well_known(WellKnown::Administrators).unwrap());
    assert!(
        verify_install_dir_acl(&dir.0).unwrap(),
        "control: the policy with an Administrators owner must verify"
    );
    assert_eq!(install_dir_problem(&dir.0).unwrap(), None);

    set_install_policy(&dir.0, &Sid::well_known(WellKnown::Users).unwrap());
    assert!(
        !verify_install_dir_acl(&dir.0).unwrap(),
        "the same policy with a Users owner must not verify"
    );
    assert!(install_dir_problem(&dir.0).unwrap().is_some());
}

#[test]
fn ensure_install_dir_rejects_a_users_owned_directory_with_the_exact_acl() {
    let dir = hardened_install_dir("owner-users");
    enable_restore_privilege();
    set_install_policy(&dir.0, &Sid::well_known(WellKnown::Users).unwrap());
    assert!(
        !verify_install_dir_acl(&dir.0).unwrap(),
        "a Users-owned dir must not verify"
    );
    assert!(ensure_install_dir(&dir.0).is_err());
}

/// Elevated (CI only). `create_install_dir` is nothing but the creation call, so a directory that
/// verifies the moment it returns got its final DACL from that call and not from a later step.
#[test]
fn create_install_dir_gives_the_directory_its_final_acl_at_creation() {
    let dir = TempPath::new("at-creation");
    create_install_dir(&dir.0).unwrap();
    assert!(
        verify_install_dir_acl(&dir.0).unwrap(),
        "the directory must verify straight after the creation call"
    );
}

/// Elevated (CI only). Races an observer against creation; the deterministic check above is the
/// one that pins the property, this one catches a window the creation call itself opens.
#[test]
fn ensure_install_dir_is_never_observable_unhardened() {
    const ROUNDS: usize = 200;
    let checked = AtomicUsize::new(0);
    for _ in 0..ROUNDS {
        let dir = TempPath::new("atomic");
        let start = std::sync::Barrier::new(2);
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let observer = s.spawn(|| {
                start.wait();
                // Re-checks the real condition; once creation is over it looks one last time.
                while !dir.0.exists() {
                    if done.load(Ordering::Acquire) {
                        if !dir.0.exists() {
                            return;
                        }
                        break;
                    }
                    std::hint::spin_loop();
                }
                assert!(
                    verify_install_dir_acl(&dir.0).unwrap(),
                    "the directory was observable before it was hardened"
                );
                checked.fetch_add(1, Ordering::Relaxed);
            });
            start.wait();
            let created = ensure_install_dir(&dir.0);
            done.store(true, Ordering::Release);
            created.unwrap();
            observer.join().unwrap();
        });
    }
    assert!(
        checked.load(Ordering::Relaxed) >= 1,
        "the observer never saw a directory, so nothing was checked"
    );
}

#[test]
fn ensure_install_dir_rejects_a_junction() {
    let target = hardened_install_dir("junction-target");
    let link = TempPath::new("junction");
    let out = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link.0)
        .arg(&target.0)
        .output()
        .expect("run mklink");
    assert!(
        out.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    let err = format!("{:#}", ensure_install_dir(&link.0).unwrap_err());
    assert!(err.contains("reparse point"), "the error must say why: {err}");

    // Remove the junction itself before `target` goes, never through it.
    std::fs::remove_dir(&link.0).unwrap();
    assert!(target.0.is_dir());
}

#[test]
fn verify_install_dir_acl_rejects_an_added_users_write_grant() {
    let dir = hardened_install_dir("users-write");
    icacls_str(&dir.0, &["/grant", "*S-1-5-32-545:(OI)(CI)M"]);
    assert!(!verify_install_dir_acl(&dir.0).unwrap());
}

#[test]
fn verify_install_dir_acl_rejects_an_extra_grantee() {
    let dir = hardened_install_dir("everyone");
    icacls_str(&dir.0, &["/grant", "*S-1-1-0:(OI)(CI)(R)"]);
    assert!(!verify_install_dir_acl(&dir.0).unwrap());
}

#[test]
fn verify_install_dir_acl_rejects_a_deny_ace() {
    let dir = hardened_install_dir("deny");
    icacls_str(&dir.0, &["/deny", "*S-1-1-0:(W)"]);
    assert!(!verify_install_dir_acl(&dir.0).unwrap());
}

#[test]
fn verify_install_dir_acl_rejects_a_non_inheritable_ace() {
    let dir = hardened_install_dir("noninherit");
    // Same grantee and mask as the policy's Users ACE, but without OI/CI.
    icacls_str(&dir.0, &["/remove:g", "*S-1-5-32-545"]);
    icacls_str(&dir.0, &["/grant", "*S-1-5-32-545:(RX)"]);
    assert!(!verify_install_dir_acl(&dir.0).unwrap());
}

#[test]
fn verify_install_dir_acl_rejects_a_missing_users_grant() {
    let dir = hardened_install_dir("nousers");
    icacls_str(&dir.0, &["/remove:g", "*S-1-5-32-545"]);
    assert!(!verify_install_dir_acl(&dir.0).unwrap());
}

#[test]
fn verify_install_dir_acl_rejects_enabled_inheritance() {
    let dir = hardened_install_dir("inherit");
    icacls_str(&dir.0, &["/inheritance:e"]);
    assert!(!verify_install_dir_acl(&dir.0).unwrap());
}

#[test]
fn ensure_install_dir_is_safe_under_concurrent_callers() {
    const CALLERS: usize = 8;
    let dir = TempPath::new("race");
    let start = std::sync::Barrier::new(CALLERS);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..CALLERS)
            .map(|_| {
                s.spawn(|| {
                    start.wait();
                    ensure_install_dir(&dir.0)
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap().unwrap();
        }
    });
    assert!(verify_install_dir_acl(&dir.0).unwrap());
}

/// Elevated (CI only): setting an owner other than the caller's needs SeRestorePrivilege.
#[test]
fn a_system_owned_directory_with_the_exact_acl_is_refused() {
    let dir = TempPath::new("owner-system");
    std::fs::create_dir(&dir.0).unwrap();
    enable_restore_privilege();
    set_install_policy(&dir.0, &Sid::well_known(WellKnown::System).unwrap());

    let problem = install_dir_problem(&dir.0)
        .unwrap()
        .expect("only Administrators may own the install directory");
    assert!(problem.contains("Administrators"), "{problem}");
    assert!(!problem.contains("not the hardened"), "{problem}");
    assert!(ensure_install_dir(&dir.0).is_err());
}

fn ace_count(dir: &Path) -> u32 {
    let security = Security::from_path(dir, Integrity::Medium).unwrap();
    let mut info = ACL_SIZE_INFORMATION::default();
    unsafe {
        GetAclInformation(
            security.dacl,
            &mut info as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
        .unwrap();
    }
    info.AceCount
}

/// Elevated (CI only). The policy with one ACE changed, owned as `ensure_install_dir` owns it.
fn assert_refused_with_acl_problem(tag: &str, sddl: String) {
    assert_ne!(sddl, INSTALL_DIR_SDDL, "the test must change the policy");
    let dir = TempPath::new(tag);
    std::fs::create_dir(&dir.0).unwrap();
    enable_restore_privilege();
    set_security(&dir.0, &sddl);
    assert_eq!(
        ace_count(&dir.0) as usize,
        sddl.matches("(A;").count(),
        "the DACL must keep every ACE"
    );

    assert!(!verify_install_dir_acl(&dir.0).unwrap(), "{sddl} must not verify");
    let problem = install_dir_problem(&dir.0).unwrap().expect("a problem");
    assert!(problem.contains("ACL is not the hardened one"), "{problem}");
    assert!(
        !problem.contains("not the Administrators"),
        "the owner is fine: {problem}"
    );
}

#[test]
fn verify_install_dir_acl_rejects_a_reduced_mask_for_system() {
    assert_refused_with_acl_problem(
        "mask-sy",
        INSTALL_DIR_SDDL.replace("(A;OICI;FA;;;SY)", "(A;OICI;FRFX;;;SY)"),
    );
}

#[test]
fn verify_install_dir_acl_rejects_a_reduced_mask_for_administrators() {
    assert_refused_with_acl_problem(
        "mask-ba",
        INSTALL_DIR_SDDL.replace("(A;OICI;FA;;;BA)", "(A;OICI;FRFX;;;BA)"),
    );
}

/// The security descriptor of `sddl`, held in memory (never applied to an object).
pub(super) fn in_memory(sddl: &str) -> Security {
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut psd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl_w.as_ptr()), SDDL_REVISION_1, &mut psd, None)
            .unwrap();
        let sd = LocalSd(psd);
        let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
        let mut dacl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(psd, &mut present, &mut dacl, &mut defaulted).unwrap();
        let mut owner = PSID::default();
        GetSecurityDescriptorOwner(psd, &mut owner, &mut defaulted).unwrap();
        let mut label: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorSacl(psd, &mut present, &mut label, &mut defaulted).unwrap();
        Security { sd, dacl, label, owner }
    }
}

/// The ACL helper APIs and the file system merge identical ACEs when a DACL is applied to an
/// object, so a duplicate cannot be put on a directory; the check is exercised in memory.
#[test]
fn the_install_policy_rejects_a_duplicate_ace_and_accepts_the_exact_acl() {
    let system = Sid::well_known(WellKnown::System).unwrap();
    let admins = Sid::well_known(WellKnown::Administrators).unwrap();
    let users = Sid::well_known(WellKnown::Users).unwrap();
    let grants = install_grants(&system, &admins, &users);
    let exact = in_memory(INSTALL_DIR_SDDL);
    let duplicated = in_memory(&INSTALL_DIR_SDDL.replace("(A;OICI;FA;;;SY)", "(A;OICI;FA;;;SY)(A;OICI;FA;;;SY)"));

    assert!(exact.dacl_matches(&grants).unwrap(), "positive control");
    assert!(
        !duplicated.dacl_matches(&grants).unwrap(),
        "four ACEs, one grantee twice"
    );
}

/// What a file inherits from a folder that has [`INSTALL_DIR_SDDL`]: the same ACEs, marked inherited, not
/// protected. `owner` replaces the owner (`BA` in the policy).
fn install_file_sddl(owner: &str) -> String {
    INSTALL_DIR_SDDL
        .replace("OICI", "ID")
        .replace("D:P", "D:")
        .replace("O:BA", &format!("O:{owner}"))
}

fn installed_file_problem(sddl: &str) -> Option<String> {
    problem_from_install_dir_file(&in_memory(sddl))
}

#[test]
fn the_file_policy_accepts_what_a_file_inherits_from_the_install_directory() {
    assert_eq!(installed_file_problem(&install_file_sddl("BA")), None);
    assert_eq!(installed_file_problem(&install_file_sddl("SY")), None);
}

#[test]
fn the_file_policy_refuses_one_more_ace() {
    let sddl = install_file_sddl("BA").replace("(A;ID;FRFX;;;BU)", "(A;ID;FRFX;;;BU)(A;ID;FRFX;;;WD)");
    assert!(installed_file_problem(&sddl).is_some_and(|p| p.contains("ACL")));
}

#[test]
fn the_file_policy_refuses_one_less_ace_or_a_changed_mask() {
    let without_users = install_file_sddl("BA").replace("(A;ID;FRFX;;;BU)", "");
    assert!(installed_file_problem(&without_users).is_some(), "no Users");
    let widened = install_file_sddl("BA").replace("(A;ID;FRFX;;;BU)", "(A;ID;FA;;;BU)");
    assert!(installed_file_problem(&widened).is_some(), "Users full control");
}

#[test]
fn the_file_policy_refuses_a_dacl_that_is_not_inherited() {
    // The same ACEs, set on the file itself: a copy of the folder's, not what the folder gives.
    let explicit = install_file_sddl("BA").replace(";ID;", ";;");
    assert!(
        installed_file_problem(&explicit).is_some_and(|p| p.contains("ACL")),
        "explicit"
    );
    let protected = install_file_sddl("BA").replace("D:", "D:P");
    assert!(installed_file_problem(&protected).is_some(), "protected");
    let one_explicit = install_file_sddl("BA").replace("(A;ID;FRFX;;;BU)", "(A;;FRFX;;;BU)");
    assert!(installed_file_problem(&one_explicit).is_some(), "one ACE not inherited");
}

#[test]
fn the_file_policy_refuses_an_owner_that_is_not_system_or_administrators() {
    let problem = installed_file_problem(&install_file_sddl("BU")).expect("a Users-owned file");
    assert!(problem.contains("owner"), "{problem}");
    assert!(!problem.contains("ACL"), "the ACL is fine: {problem}");
}

#[test]
fn ensure_install_dir_rejects_a_regular_file() {
    let path = TempPath::new("file");
    std::fs::write(&path.0, "x").unwrap();

    let err = format!("{:#}", ensure_install_dir(&path.0).unwrap_err());

    assert!(err.contains("not a directory"), "{err}");
    assert_eq!(std::fs::read_to_string(&path.0).unwrap(), "x");
    std::fs::remove_file(&path.0).unwrap();
}

#[test]
fn ensure_install_dir_reports_a_missing_parent_as_a_creation_error() {
    let parent = TempPath::new("no-parent");
    let dir = parent.0.join("child");

    let err = format!("{:#}", ensure_install_dir(&dir).unwrap_err());

    assert!(
        err.contains(&format!(
            "create {} with the install directory's permissions (this needs an elevated administrator)",
            dir.display()
        )),
        "{err}"
    );
    assert!(!parent.0.exists(), "no parent may be created on the way");
}

/// Needs symlink creation rights (an elevated administrator or Developer Mode).
#[test]
fn ensure_install_dir_rejects_a_symlink() {
    let target = hardened_install_dir("symlink-target");
    let link = TempPath::new("symlink");
    std::os::windows::fs::symlink_dir(&target.0, &link.0)
        .expect("create a directory symlink: needs an elevated administrator or Developer Mode");

    let err = format!("{:#}", ensure_install_dir(&link.0).unwrap_err());
    assert!(err.contains("reparse point"), "the error must say why: {err}");

    std::fs::remove_dir(&link.0).unwrap();
    assert!(target.0.is_dir());
}

// A hostile directory must be refused with a reason, not fail the inspection itself ------

/// A plain directory this user owns (no elevation needed), with the deny ACE a local attacker
/// would plant. `/deny (W)` includes SYNCHRONIZE, which `CreateFileW` always requests.
fn plain_dir_denying(tag: &str) -> TempPath {
    let dir = TempPath::new(tag);
    std::fs::create_dir(&dir.0).unwrap();
    icacls_str(&dir.0, &["/deny", "*S-1-1-0:(W)"]);
    dir
}

#[test]
fn install_dir_problem_is_reported_for_a_dir_denying_everyone_write() {
    let dir = plain_dir_denying("deny-w");
    assert!(
        open_for_inspection(&dir.0).unwrap().is_some(),
        "the deny covers SYNCHRONIZE, which the inspection open must not request"
    );
    let problem = install_dir_problem(&dir.0).unwrap().expect("a deny ACE is a problem");
    assert!(problem.contains("not the hardened one"), "{problem}");
    icacls_str(&dir.0, &["/remove:d", "*S-1-1-0"]);
}

#[test]
fn an_open_maps_each_status_to_one_outcome() {
    assert_eq!(classify_open(STATUS_SUCCESS), OpenOutcome::Opened);
    assert_eq!(classify_open(STATUS_ACCESS_DENIED), OpenOutcome::Denied);
    assert_eq!(classify_open(STATUS_NOT_A_DIRECTORY), OpenOutcome::NotADirectory);
    for status in [STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND] {
        assert_eq!(classify_open(status), OpenOutcome::Missing);
    }
    assert_eq!(classify_open(STATUS_SHARING_VIOLATION), OpenOutcome::SharingViolation);
}

#[test]
fn a_dir_whose_acl_cannot_be_opened_is_a_problem_that_says_so() {
    let problem = problem_from_open(Path::new("anything"), None)
        .unwrap()
        .expect("an unreadable ACL is a problem");

    assert!(problem.contains("denied access to read its ACL"), "{problem}");
}

/// Runs `f` on this thread with a copy of the process token that holds no privileges, so
/// SeBackupPrivilege/SeRestorePrivilege (enabled process-wide by other tests) cannot grant access
/// that the DACL withholds. Other threads keep the process token.
fn without_privileges<T>(f: impl FnOnce() -> T) -> T {
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            unsafe { SetThreadToken(None, None) }.expect("revert to the process token");
        }
    }
    unsafe {
        let mut process = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut process).unwrap();
        let _process = OwnedHandle(process);
        let mut copy = HANDLE::default();
        DuplicateTokenEx(
            process,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenImpersonation,
            &mut copy,
        )
        .unwrap();
        let _copy = OwnedHandle(copy);
        // Removes every privilege.
        AdjustTokenPrivileges(copy, true, None, 0, None, None).unwrap();
        SetThreadToken(None, Some(copy)).unwrap();
    }
    let _revert = Revert;
    f()
}

/// A directory this user owns whose DACL denies READ_CONTROL to everyone and (OWNER RIGHTS)
/// withholds the owner's implicit READ_CONTROL, so only a privilege could open it for its ACL.
#[test]
fn install_dir_problem_says_so_when_the_acl_cannot_be_read() {
    let dir = TempPath::new("no-read-control");
    std::fs::create_dir(&dir.0).unwrap();
    let me = Sid::current_user().unwrap().to_sddl().unwrap();
    set_security(&dir.0, &format!("O:{me}D:P(D;;RC;;;WD)(A;;;;;OW)(A;;0x10001;;;{me})"));

    let (opened, problem, ensured) = without_privileges(|| {
        (
            open_for_inspection(&dir.0).map(|handle| handle.is_some()),
            install_dir_problem(&dir.0),
            ensure_install_dir(&dir.0),
        )
    });

    assert!(!opened.unwrap(), "the open must be denied, not fail");
    let problem = problem.unwrap().expect("an unreadable ACL is a problem");
    assert!(problem.contains("denied access to read its ACL"), "{problem}");
    assert!(ensured.is_err());
}

/// The same folder as above, as the private folder of a user: the refusal says that this process may
/// not read its security, not that the owner or the ACL is wrong, and ends with the remedy.
#[test]
fn ensure_private_dir_says_so_when_the_folders_security_cannot_be_read() {
    let parent = TempPath::new("priv-no-read");
    let me_sid = Sid::current_user().unwrap();
    let me = me_sid.to_sddl().unwrap();
    std::fs::create_dir_all(parent.0.join("ssh-broker")).unwrap();
    set_security(
        &parent.0.join("ssh-broker"),
        &format!("O:{me}D:P(D;;RC;;;WD)(A;;;;;OW)(A;;0x10001;;;{me})"),
    );
    let root = open_root(&parent.0).unwrap();

    let err = without_privileges(|| {
        ensure_private_dir(&root, "ssh-broker", &me_sid, Hold::Held, Integrity::Medium)
            .err()
            .expect("refused")
    });

    assert!(err.is::<Refused>(), "{err:#}");
    let text = format!("{err:#}");
    assert!(text.contains("denied access to read its ACL"), "{text}");
    assert!(text.contains("remove"), "{text}");
    assert!(!text.contains("its owner is"), "{text}");
    assert!(
        text.contains("may not make it"),
        "the creating path says what else may be wrong: {text}"
    );

    let err = without_privileges(|| {
        open_private_dir(&root, "ssh-broker", &me_sid, Hold::Held, Integrity::Medium)
            .err()
            .expect("refused")
    });
    let text = format!("{err:#}");
    assert!(text.contains("denied access to read its ACL"), "{text}");
    assert!(!text.contains("make"), "a look never makes anything: {text}");
}

/// A component of the profile that this process may not open is a system error of the walk, not a
/// refusal and not a missing name: the shim shows every one of them (`shim_offer::Folder::refusal`).
#[test]
fn a_profile_folder_that_cannot_be_opened_is_a_system_error_naming_it() {
    let parent = TempPath::new("walk-denied");
    let me_sid = Sid::current_user().unwrap();
    let me = me_sid.to_sddl().unwrap();
    std::fs::create_dir_all(parent.0.join("Local")).unwrap();
    set_security(
        &parent.0.join("Local"),
        &format!("O:{me}D:P(D;;RC;;;WD)(A;;;;;OW)(A;;0x10001;;;{me})"),
    );
    let root = open_root(&parent.0).unwrap();

    let err = without_privileges(|| open_dir(&root, "Local").err().expect("denied"));

    assert!(!err.is::<Refused>() && !err.is::<Missing>(), "{err:#}");
    let text = format!("{err:#}");
    assert!(text.contains(&parent.0.join("Local").display().to_string()), "{text}");
    assert!(text.to_lowercase().contains("denied"), "{text}");
}

#[test]
fn the_owner_and_the_acl_are_blamed_separately_with_the_wording_of_each_kind_of_object() {
    for (owner_set, acl_is) in [
        ("the Administrators group", "the hardened one"),
        ("SYSTEM or Administrators", "exactly SYSTEM and Administrators"),
    ] {
        let problem = |owner_ok, acl_ok| {
            owner_acl_problem(owner_ok, acl_ok, || OwnerAclWords {
                owner: "X".into(),
                owner_set: owner_set.into(),
                acl_is: acl_is.into(),
            })
        };
        assert_eq!(problem(true, true), None);
        let owner = problem(false, true).unwrap();
        assert_eq!(owner, format!("its owner is X, not {owner_set}"));
        let acl = problem(true, false).unwrap();
        assert_eq!(acl, format!("its ACL is not {acl_is} (its owner, X, is fine)"));
        let both = problem(false, false).unwrap();
        assert_eq!(
            both,
            format!("its owner is X, not {owner_set}, and its ACL is not {acl_is}")
        );
    }
}

#[test]
fn nothing_is_looked_up_to_judge_an_owner_and_an_acl_that_are_right() {
    // Naming an owner or a user is an account lookup, which can block on a domain controller; only a
    // refusal needs the names.
    let words = || -> OwnerAclWords { panic!("the words of a refusal were built for an object that is fine") };
    assert_eq!(owner_acl_problem(true, true, words), None);
}

#[test]
fn nt_path_prefixes_each_win32_path_form() {
    let nt = |p: &str| String::from_utf16(&nt_path(Path::new(p)).unwrap()).unwrap();
    assert_eq!(nt(r"C:\a\b"), r"\??\C:\a\b");
    assert_eq!(nt(r"\\?\C:\a\b"), r"\??\C:\a\b");
    assert_eq!(nt(r"\\.\C:\a\b"), r"\??\C:\a\b");
    assert_eq!(nt(r"\\server\share\a"), r"\??\UNC\server\share\a");
    assert_eq!(nt(r"\\?\UNC\server\share\a"), r"\??\UNC\server\share\a");
}

// per-user socket directory and socket file ------------------------------------------------

/// A directory made by this module's `harden_dir` for the current user.
fn hardened_user_dir(tag: &str) -> TempPath {
    let dir = TempPath::new(tag);
    std::fs::create_dir(&dir.0).unwrap();
    harden_dir(&dir.0, &Sid::current_user().unwrap()).unwrap();
    dir
}

#[test]
fn hardened_dir_aces_are_inheritable() {
    let dir = hardened_user_dir("inheritable");
    let listing = icacls_str(&dir.0, &[]);
    // Three ACEs, each applying to this folder, subfolders and files.
    assert_eq!(listing.matches("(OI)(CI)(F)").count(), 3, "{listing}");
}

#[test]
fn a_file_created_in_a_hardened_dir_is_born_with_exactly_the_three_aces() {
    let dir = hardened_user_dir("born");
    let file = dir.0.join("agent.lock");
    std::fs::write(&file, "").unwrap();
    let me = Sid::current_user().unwrap();
    assert!(verify_file_acl(&file, &me, crate::socket_loc::Integrity::Medium).unwrap());
}

#[test]
fn a_subdirectory_created_in_a_hardened_dir_inherits_the_three_aces() {
    let dir = hardened_user_dir("subdir");
    let sub = dir.0.join("logs");
    std::fs::create_dir(&sub).unwrap();
    let me = Sid::current_user().unwrap();
    // Inherited ACEs are not a protected, uninherited set, so the dir verifier is the wrong test:
    // the file verifier accepts inherited ACEs, and a directory carries the same three.
    assert!(verify_file_acl(&sub, &me, crate::socket_loc::Integrity::Medium).unwrap());
}

#[test]
fn dir_with_non_inheritable_aces_does_not_verify() {
    // An exact, protected DACL whose ACEs do not inherit: the socket file would be born with the
    // creator's default DACL, so the dir is not trusted.
    let dir = TempPath::new("non-inheritable");
    std::fs::create_dir(&dir.0).unwrap();
    let me = Sid::current_user().unwrap();
    let sid = me.to_sddl().unwrap();
    set_security(&dir.0, &format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)"));
    assert!(!verify_dir_acl(&dir.0, &me, crate::socket_loc::Integrity::Medium).unwrap());
}

#[test]
fn dir_hardened_for_one_user_does_not_verify_for_another() {
    let dir = hardened_user_dir("other-user");
    let me = Sid::current_user().unwrap();
    assert!(
        verify_dir_acl(&dir.0, &me, crate::socket_loc::Integrity::Medium).unwrap(),
        "control"
    );
    assert!(
        !verify_dir_acl(
            &dir.0,
            &Sid::well_known(WellKnown::Users).unwrap(),
            crate::socket_loc::Integrity::Medium
        )
        .unwrap()
    );
}

#[test]
fn describe_names_the_account() {
    let text = Sid::well_known(WellKnown::System).unwrap().describe();
    assert!(text.contains("S-1-5-18"), "{text}");
}

#[test]
fn verify_file_acl_rejects_a_file_widened_after_the_fact() {
    let dir = hardened_user_dir("widened-file");
    let file = dir.0.join("agent.sock");
    std::fs::write(&file, "").unwrap();
    let me = Sid::current_user().unwrap();
    assert!(
        verify_file_acl(&file, &me, crate::socket_loc::Integrity::Medium).unwrap(),
        "control"
    );
    icacls_str(&file, &["/grant", "*S-1-1-0:(R)"]);
    assert!(!verify_file_acl(&file, &me, crate::socket_loc::Integrity::Medium).unwrap());
}

/// `sddl` for a file that inherited its three ACEs, owned by `owner`.
fn inherited_file_sddl(owner: &str, user: &str) -> String {
    format!("O:{owner}D:AI(A;ID;FA;;;{user})(A;ID;FA;;;SY)(A;ID;FA;;;BA)")
}

#[test]
fn the_file_policy_accepts_the_inherited_set_and_rejects_every_deviation() {
    let me = Sid::current_user().unwrap();
    let user = me.to_sddl().unwrap();
    let holds = |sddl: &str| file_policy_holds(&in_memory(sddl), &me, Integrity::Medium).unwrap();

    assert!(
        holds(&inherited_file_sddl(&user, &user)),
        "control: the exact inherited set"
    );
    assert!(
        holds(&inherited_file_sddl("BA", &user)),
        "an Administrators-owned file is in the set"
    );
    assert!(
        holds(&format!("O:{user}D:(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)")),
        "explicit ACEs are as good as inherited ones"
    );

    assert!(
        !holds(&format!("{}(A;ID;FA;;;WD)", inherited_file_sddl(&user, &user))),
        "an extra Everyone ACE"
    );
    assert!(
        !holds(&format!("O:{user}D:AI(A;ID;FA;;;{user})(A;ID;FA;;;SY)")),
        "a missing Administrators ACE"
    );
    assert!(
        !holds(&format!(
            "O:{user}D:AI(D;ID;FA;;;WD)(A;ID;FA;;;{user})(A;ID;FA;;;SY)(A;ID;FA;;;BA)"
        )),
        "a DENY ACE"
    );
    assert!(
        !holds(&format!("O:{user}D:AI(A;ID;FR;;;{user})(A;ID;FA;;;SY)(A;ID;FA;;;BA)")),
        "a reduced mask"
    );
    assert!(
        !holds(&format!(
            "O:{user}D:AI(A;ID;FA;;;{user})(A;ID;FA;;;{user})(A;ID;FA;;;SY)(A;ID;FA;;;BA)"
        )),
        "the user twice"
    );
    assert!(!holds(&inherited_file_sddl("WD", &user)), "an owner outside the set");
    assert!(
        !file_policy_holds(
            &in_memory(&inherited_file_sddl(&user, &user)),
            &Sid::well_known(WellKnown::Users).unwrap(),
            Integrity::Medium
        )
        .unwrap(),
        "the set is for one user only"
    );
}

/// Elevated (CI only): a folder whose ACL is exactly the private one but whose owner is outside
/// {user, SYSTEM, Administrators} is refused and left as it is.
#[test]
fn ensure_private_dir_refuses_a_foreign_owner_and_leaves_the_folder() {
    let parent = TempPath::new("ensure-owner");
    std::fs::create_dir(&parent.0).unwrap();
    let dir = parent.0.join("d");
    std::fs::create_dir(&dir).unwrap();
    enable_restore_privilege();
    let me = Sid::current_user().unwrap();
    let private_with_owner =
        |owner: &Sid| format!("O:{}{}", owner.to_sddl().unwrap(), private_dir_dacl_sddl(&me).unwrap());
    let handle = open_root(&parent.0).unwrap();

    set_security(&dir, &private_with_owner(&Sid::well_known(WellKnown::Users).unwrap()));
    let owner_of = |path: &Path| {
        let security = Security::from_path(path, Integrity::Medium).unwrap();
        describe_sid(security.owner)
    };
    let before = owner_of(&dir);
    let err = format!(
        "{:#}",
        ensure_private_dir(&handle, "d", &me, Hold::Held, Integrity::Medium)
            .err()
            .expect("a Users owner is refused")
    );
    assert!(err.contains("owner"), "{err}");
    assert_eq!(owner_of(&dir), before, "left as it was");

    set_security(
        &dir,
        &private_with_owner(&Sid::well_known(WellKnown::Administrators).unwrap()),
    );
    ensure_private_dir(&handle, "d", &me, Hold::Held, Integrity::Medium)
        .expect("control: an Administrators owner is accepted");
}

// the label of the elevated folder -----

/// The label the elevated folder is born with: High, no write up, inherited by what is made inside.
const HIGH_LABEL: &str = "S:(ML;OICI;NW;;;HI)";

/// `sddl` of a private folder owned by `user` with `label` as its SACL.
fn private_dir_sddl_with(user: &str, label: &str) -> String {
    format!("O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){label}")
}

#[test]
fn a_high_folder_must_carry_the_high_no_write_up_label_that_what_is_made_inside_inherits() {
    let me = Sid::current_user().unwrap();
    let user = me.to_sddl().unwrap();
    let holds = |label: &str| {
        let (owner_ok, acl_ok) =
            dir_policy(&in_memory(&private_dir_sddl_with(&user, label)), &me, Integrity::High).unwrap();
        owner_ok && acl_ok
    };

    assert!(holds(HIGH_LABEL), "control: the label the folder is made with");
    assert!(holds("S:AI(ML;OICI;NW;;;HI)"), "as Windows reads it back");
    assert!(!holds(""), "no label");
    assert!(!holds("S:(ML;OICI;NW;;;ME)"), "Medium is no label at all");
    assert!(!holds("S:(ML;OICI;NW;;;LW)"), "Low");
    assert!(
        !holds("S:(ML;OICI;NW;;;SI)"),
        "System is a label no process below System writes up to"
    );
    assert!(!holds("S:(ML;OICI;NR;;;HI)"), "no read up refuses reads, not writes");
    assert!(!holds("S:(ML;OICI;NWNR;;;HI)"), "more than no write up");
    assert!(!holds("S:(ML;;NW;;;HI)"), "not inherited by what is made inside");
    assert!(!holds("S:(ML;OI;NW;;;HI)"), "inherited by files and not by folders");
    assert!(!holds("S:(ML;CI;NW;;;HI)"), "inherited by folders and not by files");
    assert!(!holds("S:(ML;OICI;NW;;;HI)(ML;OICI;NW;;;HI)"), "two labels");
}

#[test]
fn the_label_is_judged_with_the_owner_and_the_dacl_and_is_part_of_the_dacl_s_refusal() {
    let me = Sid::current_user().unwrap();
    let user = me.to_sddl().unwrap();
    let unlabelled = in_memory(&private_dir_sddl_with(&user, ""));
    assert_eq!(
        dir_policy(&unlabelled, &me, Integrity::High).unwrap(),
        (true, false),
        "the owner is right, the folder is not"
    );
    assert_eq!(dir_policy(&unlabelled, &me, Integrity::Medium).unwrap(), (true, true));
}

#[test]
fn a_medium_folder_asks_for_no_label_and_takes_one() {
    let me = Sid::current_user().unwrap();
    let user = me.to_sddl().unwrap();
    for label in ["", HIGH_LABEL, "S:(ML;OICI;NW;;;LW)"] {
        let security = in_memory(&private_dir_sddl_with(&user, label));
        assert_eq!(
            dir_policy(&security, &me, Integrity::Medium).unwrap(),
            (true, true),
            "label {label:?}"
        );
    }
}

#[test]
fn a_high_file_must_carry_the_high_label_it_inherited() {
    let me = Sid::current_user().unwrap();
    let user = me.to_sddl().unwrap();
    let inherited = inherited_file_sddl(&user, &user);
    let holds =
        |label: &str, integrity| file_policy_holds(&in_memory(&format!("{inherited}{label}")), &me, integrity).unwrap();

    assert!(
        holds("S:AI(ML;ID;NW;;;HI)", Integrity::High),
        "control: as a file made in the folder reads"
    );
    assert!(
        holds("S:(ML;;NW;;;HI)", Integrity::High),
        "a label of its own is as good"
    );
    assert!(!holds("", Integrity::High), "no label");
    assert!(!holds("S:AI(ML;ID;NW;;;ME)", Integrity::High), "Medium");
    assert!(!holds("S:AI(ML;ID;NW;;;LW)", Integrity::High), "Low");
    assert!(!holds("S:AI(ML;ID;NR;;;HI)", Integrity::High), "no read up");
    assert!(
        !holds("S:AI(ML;OICIID;NW;;;HI)", Integrity::High),
        "a file does not carry inheritance flags"
    );
    assert!(holds("", Integrity::Medium), "a Medium file asks for no label");
    assert!(holds("S:AI(ML;ID;NW;;;HI)", Integrity::Medium), "and takes one");
}

#[test]
fn the_elevated_folder_is_made_with_the_label_in_its_descriptor_and_the_plain_one_without() {
    let me = Sid::current_user().unwrap();
    let dacl = private_dir_dacl_sddl(&me).unwrap();
    assert_eq!(private_dir_sddl(&me, Integrity::Medium).unwrap(), dacl);
    assert_eq!(
        private_dir_sddl(&me, Integrity::High).unwrap(),
        format!("{dacl}{HIGH_LABEL}")
    );
}

#[test]
fn the_label_of_an_ordinary_file_is_read_without_any_privilege_and_is_not_high() {
    let dir = hardened_user_dir("label-read");
    let file = dir.0.join("plain");
    std::fs::write(&file, "").unwrap();
    let me = Sid::current_user().unwrap();
    assert!(verify_file_acl(&file, &me, Integrity::Medium).unwrap(), "control");
    assert!(
        !verify_file_acl(&file, &me, Integrity::High).unwrap(),
        "a file with no label is not a file of the elevated folder"
    );
    assert!(
        !verify_dir_acl(&dir.0, &me, Integrity::High).unwrap(),
        "a hardened folder with no label is not the elevated folder"
    );
    assert!(
        verify_dir_acl(&dir.0, &me, Integrity::Medium).unwrap(),
        "and is the plain one"
    );
}

#[test]
fn the_high_label_is_the_well_known_sid_of_the_high_level() {
    assert_eq!(
        Sid::well_known(WellKnown::HighLabel).unwrap().to_sddl().unwrap(),
        "S-1-16-12288"
    );
}

#[test]
fn a_label_set_on_a_real_folder_is_read_back_by_the_check_and_is_not_the_high_one() {
    let dir = hardened_user_dir("low-label");
    icacls_str(&dir.0, &["/setintegritylevel", "(OI)(CI)L"]);
    let me = Sid::current_user().unwrap();

    let security = Security::from_path(&dir.0, Integrity::High).unwrap();
    assert!(!security.label.is_null(), "the label is read with READ_CONTROL");
    assert!(
        !verify_dir_acl(&dir.0, &me, Integrity::High).unwrap(),
        "a Low label is not the High one"
    );
    assert!(
        verify_dir_acl(&dir.0, &me, Integrity::Medium).unwrap(),
        "and the plain folder takes any label"
    );

    let file = dir.0.join("inherits");
    std::fs::write(&file, "").unwrap();
    assert!(
        !verify_file_acl(&file, &me, Integrity::High).unwrap(),
        "what it holds inherits the Low label"
    );
    assert!(verify_file_acl(&file, &me, Integrity::Medium).unwrap());
}

/// The entry is added to what the token's default DACL has, once.
#[test]
fn new_objects_are_shared_by_one_more_entry_in_the_default_dacl() {
    let entries = |token: HANDLE| {
        let info = token_information(token, TokenDefaultDacl).unwrap();
        // SAFETY: every bit pattern is a valid `TOKEN_DEFAULT_DACL`, and its list is in `info`.
        let entries = unsafe {
            let dacl = info.header::<TOKEN_DEFAULT_DACL>().unwrap().DefaultDacl;
            assert!(!dacl.is_null(), "the token has a default DACL");
            crate::test_support::acl_entries(dacl)
        };
        let mut entries: Vec<_> = entries.into_iter().map(|e| (e.trustee, e.mask, e.flags)).collect();
        entries.sort();
        entries
    };
    let token = crate::test_support::own_token_copy();
    let reader = Sid::well_known(WellKnown::Users).unwrap();
    let mut expected = entries(token.0);
    expected.push((reader.to_sddl().unwrap(), 0xA000_0000, 0)); // GENERIC_READ | GENERIC_EXECUTE
    expected.sort();
    for _ in 0..2 {
        share_new_objects_with(token.0, &reader).unwrap();
        assert_eq!(entries(token.0), expected);
    }
}
