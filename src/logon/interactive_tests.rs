//! Unit tests for `logon::interactive`. The logon of an administrator UAC splits is made for real in
//! `tests/session_on_demand_windows.rs` and `tests/prompt_path_windows.rs`.
use super::*;
use crate::account::integrity;
use crate::socket_loc::Integrity;
use crate::test_support::{own_token_at, own_token_copy};

/// This process's own token stands in for the logon of an account Windows does not split: elevated (CI), it is the
/// agent's. One at Medium is for the sessions.
#[test]
fn an_elevated_logon_is_the_agents_and_an_unelevated_one_the_sessions() {
    let whole = matches!(
        InteractiveToken::of(own_token_copy()).unwrap(),
        InteractiveToken::Whole(_)
    );
    assert_eq!(whole, integrity().unwrap() == Integrity::High);
    assert!(matches!(
        InteractiveToken::of(own_token_at(INTEGRITY_MEDIUM)).unwrap(),
        InteractiveToken::Half(_)
    ));
}
