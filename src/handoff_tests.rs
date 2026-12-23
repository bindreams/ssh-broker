use super::SessionRequest;

fn request(notices: &[&str], command: Option<&str>) -> SessionRequest {
    SessionRequest {
        notices: notices.iter().map(|notice| (*notice).to_owned()).collect(),
        command: command.map(str::to_owned),
    }
}

#[test]
fn the_notices_and_the_command_come_back_exactly() {
    let long = "x".repeat(32_766);
    for sent in [
        request(&[], None),
        request(&["a notice"], None),
        request(&["first", "", "héllo ✓\r\n"], Some("echo a\r\nb\t")),
        // An empty command is not a login.
        request(&[], Some("")),
        request(&["n"], Some(r#"echo "x  y" \"#)),
        request(&["n"], Some(&long)),
    ] {
        assert_eq!(SessionRequest::decode(&sent.encode().unwrap()).unwrap(), sent);
    }
}

/// An agent that died mid-write leaves a prefix; reading it as a shorter command would run the wrong one.
#[test]
fn a_hand_off_cut_short_is_an_error_at_every_length() {
    let bytes = request(&["a notice"], Some("echo hi")).encode().unwrap();
    for len in 0..bytes.len() {
        assert!(
            SessionRequest::decode(&bytes[..len]).is_err(),
            "a prefix of {len} bytes was read"
        );
    }
}

/// A stream that holds more than was written is not the one the agent wrote.
#[test]
fn bytes_after_the_command_are_an_error() {
    let mut bytes = request(&["a notice"], Some("echo hi")).encode().unwrap();
    bytes.push(0);
    assert!(SessionRequest::decode(&bytes).is_err());
    let one = request(&["n"], None).encode().unwrap();
    assert!(SessionRequest::decode(&[one.clone(), one].concat()).is_err());
}
