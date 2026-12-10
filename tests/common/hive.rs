//! What the system says about a test account's registry hive, and where measurements are recorded.
//! **CI only.**
//!
//! The hive of a profile (`HKEY_USERS\<sid>` and `_Classes`) can stay loaded 120 s after the account's
//! processes ended, with no process handle on it and no logon session of the account (bar one Batch
//! session). The profile service decides when a hive unloads, from the reference count in
//! `ProfileList\<sid>`; [`profile_list`] prints it. `RegUnLoadKey` by hand is refused (access denied, even
//! with backup/restore privileges), so a test cannot unload it.
//!
//! A teardown hides a passing test's output, so a measurement is also written to a file that CI prints
//! ([`record`]).
#![allow(dead_code)]

use std::io::Write;
use std::path::PathBuf;

use ssh_broker::provision::registry;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows::core::PCWSTR;

use super::wide;

/// Where [`record`] appends. A fixed path, because the M3 tests run as SYSTEM in a scheduled task and see
/// none of the runner's variables; the CI job prints it after the tests.
pub const MEASUREMENT_FILE: &str = r"C:\ProgramData\sb-profile-measure.log";

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// Append `entry` to [`MEASUREMENT_FILE`] in one write, and print it. nextest hides the output of a test that
/// passes, which is why the file exists.
pub fn record(entry: &str) {
    eprintln!("{entry}");
    let text = format!("{entry}\n");
    let written = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(MEASUREMENT_FILE)
        .and_then(|mut file| file.write_all(text.as_bytes()));
    if let Err(e) = written {
        eprintln!("could not write the measurement to {MEASUREMENT_FILE}: {e}");
    }
}

fn describe(result: WIN32_ERROR) -> String {
    if result == ERROR_SUCCESS {
        "ok".to_string()
    } else {
        format!("{} ({:#x})", windows::core::Error::from(result.to_hresult()), result.0)
    }
}

/// `RefCount`, `State`, `Flags` and `ProfileImagePath` of `ProfileList\<sid>`, read only, as text.
pub fn profile_list(sid_text: &str) -> String {
    let entry = match Entry::open(sid_text) {
        Ok(Some(entry)) => entry,
        Ok(None) => return "no entry".to_string(),
        Err(why) => return format!("could not open it: {why}"),
    };
    let mut values: Vec<String> = ["RefCount", "State", "Flags"]
        .iter()
        .map(|name| format!("{name} = {}", dword(entry.0, name)))
        .collect();
    let path = match entry.profile_path() {
        Ok(Some(path)) => path.display().to_string(),
        Ok(None) => "absent".to_string(),
        Err(why) => format!("unreadable ({why})"),
    };
    values.push(format!("ProfileImagePath = {path}"));
    values.join(", ")
}

/// The profile folder of the account `sid_text` (SDDL form), as `ProfileList\<sid>` names it: also one that a logon
/// made, not the test. `None` when the account has no profile.
pub fn profile_path(sid_text: &str) -> Result<Option<PathBuf>, String> {
    match Entry::open(sid_text)? {
        Some(entry) => entry.profile_path(),
        None => Ok(None),
    }
}

/// `ProfileList\<sid>`, open for reading, closed on drop.
struct Entry(HKEY);

impl Entry {
    /// `None` when the account has no entry, which is an account with no profile.
    fn open(sid_text: &str) -> Result<Option<Entry>, String> {
        let path = format!(r"{PROFILE_LIST}\{sid_text}");
        let mut key = HKEY::default();
        // SAFETY: a NUL-terminated name and a valid out-pointer; `Entry` closes the key.
        let opened = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wide(&path).as_ptr()),
                None,
                KEY_QUERY_VALUE,
                &mut key,
            )
        };
        if opened == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if opened != ERROR_SUCCESS {
            return Err(describe(opened));
        }
        Ok(Some(Entry(key)))
    }

    /// `ProfileImagePath` with its `%VARIABLES%` expanded; `None` when the value is absent.
    fn profile_path(&self) -> Result<Option<PathBuf>, String> {
        let name = wide("ProfileImagePath");
        let mut kind = REG_VALUE_TYPE(0);
        let mut size = 0u32;
        // SAFETY: a NUL-terminated name; with no buffer the call stores the size the value needs.
        let probed = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut size),
            )
        };
        if probed == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if probed != ERROR_SUCCESS {
            return Err(describe(probed));
        }
        if kind != REG_SZ && kind != REG_EXPAND_SZ {
            return Err(format!("not a string (type {})", kind.0));
        }
        let mut buffer = vec![0u16; (size as usize).div_ceil(2)];
        // SAFETY: as above; `buffer` holds `size` bytes.
        let read = unsafe {
            RegQueryValueExW(
                self.0,
                PCWSTR(name.as_ptr()),
                None,
                None,
                Some(buffer.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        if read != ERROR_SUCCESS {
            return Err(describe(read));
        }
        let units = &buffer[..(size as usize / 2).min(buffer.len())];
        let raw = String::from_utf16_lossy(&units[..units.iter().position(|&u| u == 0).unwrap_or(units.len())]);
        let path = registry::expand_environment(&raw).map_err(|e| format!("{raw}: {e:#}"))?;
        Ok(Some(PathBuf::from(path)))
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        // SAFETY: the key `open` opened, closed once.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn dword(key: HKEY, name: &str) -> String {
    let mut kind = REG_VALUE_TYPE(0);
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: valid out-pointers for a 4-byte value.
    let result = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide(name).as_ptr()),
            None,
            Some(&mut kind),
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        "absent".to_string()
    } else if result != ERROR_SUCCESS {
        format!("unreadable ({})", describe(result))
    } else if kind != REG_DWORD {
        format!("not a DWORD (type {})", kind.0)
    } else {
        format!("{value} ({value:#x})")
    }
}
