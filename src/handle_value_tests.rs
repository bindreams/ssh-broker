//! Unit tests for `handle_value`: the way from a handle and back. What a value may be is in `session_host::wire`'s tests.
use super::*;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Threading::GetCurrentProcess;

#[test]
fn an_open_handle_comes_back_from_its_value() {
    let token = crate::winutil::own_token().unwrap();
    assert_eq!(HandleValue::of(token.0).unwrap().to_handle(), token.0);
}

#[test]
fn no_handle_and_a_pseudo_handle_have_no_value() {
    // SAFETY: no arguments.
    let own_process = unsafe { GetCurrentProcess() };
    for handle in [HANDLE::default(), own_process] {
        assert!(HandleValue::of(handle).is_err(), "{handle:?}");
    }
}
