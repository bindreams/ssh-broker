//! handle_value: the value of a handle as two processes tell it to each other.

use serde::{Deserialize, Serialize};

/// The value of an open handle in some process: positive, and no wider than 32 bits, which is what Windows gives out.
/// So it is none of the pseudo-handles, which are negative and would name the process that duplicates them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct HandleValue(u32);

impl TryFrom<u32> for HandleValue {
    type Error = NotAHandle;

    fn try_from(value: u32) -> Result<Self, NotAHandle> {
        if value == 0 || value > i32::MAX as u32 {
            return Err(NotAHandle(value.into()));
        }
        Ok(HandleValue(value))
    }
}

/// The value in decimal, as `FromStr` reads it.
impl std::fmt::Display for HandleValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl From<HandleValue> for u32 {
    fn from(value: HandleValue) -> u32 {
        value.0
    }
}

#[cfg(windows)]
impl HandleValue {
    /// The value of `handle`, in the process it is open in.
    pub fn of(handle: windows::Win32::Foundation::HANDLE) -> Result<HandleValue, NotAHandle> {
        let value = handle.0 as usize as u64;
        u32::try_from(value).map_err(|_| NotAHandle(value))?.try_into()
    }

    /// The handle with this value, which means something only in the process the value is of.
    pub fn to_handle(self) -> windows::Win32::Foundation::HANDLE {
        windows::Win32::Foundation::HANDLE(self.0 as usize as *mut core::ffi::c_void)
    }
}

/// A value that no open handle has.
#[derive(Debug, thiserror::Error)]
#[error("{0:#x} is not the value of a handle")]
pub struct NotAHandle(u64);

#[cfg(all(windows, test))]
#[path = "handle_value_tests.rs"]
mod handle_value_tests;
