//! Unit tests for `winutil::interactive`. What a program on the logon can do is in `tests/interactive_logon_windows.rs`.
use super::*;
use crate::test_support::own_token_at;

fn own_logon() -> Arc<InteractiveLogon> {
    let token = own_token_at(INTEGRITY_MEDIUM);
    Arc::new(InteractiveLogon::new(token, PathBuf::from("ssh-broker.exe")).expect("a token at Medium"))
}

/// Unelevated sessions would run on it as it is. Only a process at High (CI) can show the refusal.
#[test]
fn a_token_above_medium_is_no_logon_for_unelevated_sessions() {
    let at_high = integrity().unwrap() == crate::socket_loc::Integrity::High;
    let own = crate::winutil::own_token().unwrap();
    let logon = InteractiveLogon::new(own, PathBuf::from("ssh-broker.exe"));
    assert_eq!(logon.is_err(), at_high, "{:?}", logon.err());
}

/// The agent's maker of the step-down follows the table of [`crate::account::step_down`] for this process's own level:
/// a token for the three policies that start unelevated and for a login that set nothing, exactly when this process is
/// at High; for `always`, the process's own token at High and a refusal below it. The token is the interactive
/// logon's where there is one.
#[test]
fn the_agents_step_down_follows_the_table_at_this_process_s_level() {
    let at_high = integrity().unwrap() == crate::socket_loc::Integrity::High;
    let logon = own_logon();
    for policy in [
        Some(ElevationPolicy::Never),
        Some(ElevationPolicy::Prompt),
        Some(ElevationPolicy::AutoApprove),
        None,
    ] {
        let with = Unelevated::for_policy(policy, Some(&logon)).unwrap();
        let without = Unelevated::for_policy(policy, None).unwrap();
        assert!(
            matches!(
                (at_high, &with, &without),
                (
                    true,
                    StepDown::Token(Unelevated::Interactive(_)),
                    StepDown::Token(Unelevated::Cut(_))
                ) | (false, StepDown::Own, StepDown::Own)
            ),
            "{policy:?}"
        );
    }
    let always = Unelevated::for_policy(Some(ElevationPolicy::Always), Some(&logon)).unwrap();
    assert!(
        matches!((at_high, &always), (true, StepDown::Own) | (false, StepDown::Refused)),
        "always"
    );
}
