//! Device names of this process's logon session, which drive letters are: make one, look one up.
#![allow(dead_code)]

use windows::Win32::Foundation::GetLastError;
use windows::Win32::Storage::FileSystem::{
    DDD_EXACT_MATCH_ON_REMOVE, DDD_RAW_TARGET_PATH, DDD_REMOVE_DEFINITION, DefineDosDeviceW, QueryDosDeviceW,
};
use windows::core::{PCWSTR, w};

const TARGET: PCWSTR = w!("\\Device\\Null");

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A device name of this logon, as `subst` and `net use` make for a letter; removed on drop.
pub struct DeviceName(Vec<u16>);

impl DeviceName {
    pub fn new(name: &str) -> windows::core::Result<DeviceName> {
        let name = wide(name);
        // SAFETY: NUL-terminated strings.
        unsafe { DefineDosDeviceW(DDD_RAW_TARGET_PATH, PCWSTR(name.as_ptr()), TARGET) }?;
        Ok(DeviceName(name))
    }
}

impl Drop for DeviceName {
    fn drop(&mut self) {
        let flags = DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE;
        // SAFETY: NUL-terminated strings.
        if let Err(e) = unsafe { DefineDosDeviceW(flags, PCWSTR(self.0.as_ptr()), TARGET) } {
            eprintln!("could not remove the device name: {e}");
        }
    }
}

/// What looking `name` up as a device gives this process: `found`, or the error.
pub fn look_up(name: &str) -> String {
    let name = wide(name);
    let mut target = [0u16; 1024];
    // SAFETY: a NUL-terminated name and a live buffer.
    if unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) } == 0 {
        // SAFETY: reads this thread's last error, set by the call above.
        return format!("not found ({:?})", unsafe { GetLastError() });
    }
    "found".to_owned()
}
