//! The token a session's program is started with when the session is to be unelevated.

use anyhow::Context;
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows::Win32::Security::{
    CreateRestrictedToken, GetLengthSid, LUA_TOKEN, PSID, SID_AND_ATTRIBUTES, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TokenIntegrityLevel,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

use super::{OwnedHandle, SE_GROUP_INTEGRITY};
use crate::account::{INTEGRITY_MEDIUM, StepDown, integrity, integrity_of, step_down};
use crate::acl::{Sid, WellKnown, allow_reading_drives, set_token_default_dacl};
use crate::protocol::ElevationPolicy;

/// A primary token for a session's program when the session is unelevated: an elevated token with what
/// UAC takes from an administrator's (`LUA_TOKEN`: `Administrators` becomes deny-only, and the privileges
/// but the five a standard user has go), at Medium integrity or its own level when that is lower,
/// and with the default DACL UAC's filtered token has. Same logon session, so the profile, HKCU and DPAPI
/// are the elevated token's, as is the drive table; above Medium, making the token lets the user read it.
///
/// The default DACL is not optional. The elevated token's names `Administrators`, which is now deny-only,
/// so the objects the child's console is made with have no usable ACE for the user, and a child on pipes
/// dies at start (`0xC0000142`; measured).
pub struct UnelevatedToken(OwnedHandle);

impl UnelevatedToken {
    /// The token made from this process's own. It opens the process token itself: making a token from it
    /// and setting the label and default DACL need more access than the `TOKEN_QUERY` of
    /// [`own_token`](super::own_token). The restricted token has the access of the handle it is made from,
    /// so it is changed and used directly.
    pub fn of_this_process() -> anyhow::Result<UnelevatedToken> {
        let mut own = HANDLE::default();
        // SAFETY: a valid out-pointer; the handle is closed by `OwnedHandle`. `TOKEN_QUERY` is for the user and
        // the logon SID read below, `TOKEN_ADJUST_DEFAULT` for the label and the default DACL.
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                &mut own,
            )
        }
        .context("open the process token")?;
        UnelevatedToken::cut_from(&OwnedHandle(own))
    }

    /// The token made from the primary token `full`, whose handle has the access [`UnelevatedToken::of_this_process`]
    /// opens its own with.
    pub(super) fn cut_from(full: &OwnedHandle) -> anyhow::Result<UnelevatedToken> {
        let mut made = HANDLE::default();
        // SAFETY: valid handles; the new token is closed by `OwnedHandle`. A token made from a primary one is
        // primary.
        unsafe { CreateRestrictedToken(full.0, LUA_TOKEN, None, None, None, &mut made) }
            .context("make the restricted token")?;
        let token = OwnedHandle(made);

        // At Medium and below the logon's drive table is the user's already. Best effort: without it the session cannot
        // look up some drives or any, which is no reason to refuse the session.
        if integrity_of(full.0)? > INTEGRITY_MEDIUM
            && let Err(e) = allow_reading_drives(full.0)
        {
            tracing::warn!("an unelevated session cannot look up every drive: {e:#}");
        }

        lower_integrity(token.0, INTEGRITY_MEDIUM).context("set the token's integrity level")?;
        let sddl = default_dacl_sddl(full.0).context("make the token's default DACL")?;
        set_token_default_dacl(token.0, &sddl).context("set the token's default DACL")?;
        Ok(UnelevatedToken(token))
    }

    /// What a login that `asked` for a level (`None`: set nothing) runs its session with in this process: the
    /// production maker of [`crate::account::step_down`], for the agent and the shim alike.
    pub fn for_policy(asked: Option<ElevationPolicy>) -> anyhow::Result<StepDown<UnelevatedToken>> {
        step_down(asked, integrity, UnelevatedToken::of_this_process)
    }

    /// The token itself, with the access of the handle it was made from.
    pub fn into_handle(self) -> OwnedHandle {
        self.0
    }

    /// The token, for `CreateProcessAsUserW`.
    pub(super) fn handle(&self) -> HANDLE {
        self.0.0
    }
}

/// The default DACL of UAC's filtered token for the account of `token`: Full Control for the user and SYSTEM,
/// execute and read for the logon session.
fn default_dacl_sddl(token: HANDLE) -> anyhow::Result<String> {
    let user = Sid::of_token(token)?.to_sddl()?;
    let system = Sid::well_known(WellKnown::System)?.to_sddl()?;
    let logon = Sid::logon_of_token(token)?.to_sddl()?;
    Ok(format!("D:(A;;GA;;;{user})(A;;GA;;;{system})(A;;GXGR;;;{logon})"))
}

/// Set the integrity label of `token` to the level `rid` ([`INTEGRITY_MEDIUM`]) when it is above it, and
/// leave it when it is at or below: a raise needs a privilege and fails. Lowering needs
/// `TOKEN_ADJUST_DEFAULT` and `TOKEN_QUERY`, and no privilege.
fn lower_integrity(token: HANDLE, rid: u32) -> anyhow::Result<()> {
    if integrity_of(token)? <= rid {
        return Ok(());
    }
    let label: Vec<u16> = format!("S-1-16-{rid}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sid = PSID::default();
    // SAFETY: a NUL-terminated string and a valid out-pointer; the SID is freed after the call that reads it.
    unsafe { ConvertStringSidToSidW(PCWSTR(label.as_ptr()), &mut sid) }.context("make the label's SID")?;
    let mandatory = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: SE_GROUP_INTEGRITY,
        },
    };
    // SAFETY: `mandatory` and the SID it points to are live; the size is the structure's and the SID's, which
    // is what the call reads.
    let set = unsafe {
        SetTokenInformation(
            token,
            TokenIntegrityLevel,
            (&raw const mandatory).cast(),
            std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(sid),
        )
    };
    // SAFETY: the allocation made by the conversion above, freed once. A failure only leaks the SID.
    let _ = unsafe { LocalFree(Some(HLOCAL(sid.0))) };
    set.context("set the integrity label")
}

#[cfg(test)]
#[path = "unelevated_tests.rs"]
mod unelevated_tests;
