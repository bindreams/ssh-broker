//! Unit tests for `winutil::interactive`. What a program on the logon can do is in `tests/interactive_logon_windows.rs`.
use super::*;
use crate::account::{Elevation, elevation_of};
use crate::test_support::own_token_copy;

/// The runner's own token stands in for the logon of an account whose logons Windows does not split. Elevated (CI), it
/// is cut down; at Medium it is kept.
#[test]
fn an_elevated_logon_is_cut_down() {
    let logon = InteractiveLogon::new(own_token_copy(), PathBuf::from("ssh-broker.exe")).unwrap();
    assert!(integrity_of(logon.token()).unwrap() <= INTEGRITY_MEDIUM);
    assert_ne!(elevation_of(logon.token()).unwrap(), Elevation::Full);
}
