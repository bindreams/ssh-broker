//! Unit tests for `logon_handover`.
use super::*;

fn value(raw: u32) -> HandleValue {
    HandleValue::try_from(raw).unwrap()
}

#[test]
fn a_value_arrives_as_it_was_sent() {
    for raw in [4, 0x1234, i32::MAX as u32] {
        assert_eq!(read(&mut encode(value(raw)).as_slice()).unwrap(), value(raw));
    }
}

/// The shim ended, or could not send.
#[test]
fn a_pipe_that_ends_early_gives_no_value() {
    let whole = encode(value(0x1234));
    for sent in 0..whole.len() {
        let error = read(&mut &whole[..sent]).unwrap_err();
        assert!(error.to_string().contains(&format!("{sent} bytes")), "{error:#}");
    }
}

#[test]
fn more_than_a_value_is_not_one() {
    let mut long = encode(value(0x1234)).to_vec();
    long.push(0);
    assert!(read(&mut long.as_slice()).is_err());
}

/// The pseudo-handles are negative, and would name the agent itself.
#[test]
fn a_value_no_handle_has_is_refused() {
    for raw in [0, u32::MAX] {
        assert!(read(&mut raw.to_le_bytes().as_slice()).is_err(), "{raw:#x}");
    }
}
