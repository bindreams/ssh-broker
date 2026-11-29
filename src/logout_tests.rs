//! Unit tests for the `logout` client (in-process; no socket, no agent).
use super::*;
use crate::protocol::{ExitCode, FrameKind, FrameReader, Handshake, Mode, Stream, write_frame};
use crate::relay::write_data;
use crate::test_support::{ClosedStream, said};
use std::io::Cursor;

/// What an agent would send: stderr text, then an exit code.
fn reply(text: &str, code: i32) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_data(&mut bytes, Stream::Stderr, text.as_bytes()).unwrap();
    write_frame(&mut bytes, FrameKind::Exit, &ExitCode(code).encode()).unwrap();
    bytes
}

fn logout(server_says: Vec<u8>) -> (i32, String, Vec<u8>) {
    let mut sent = Vec::new();
    let mut err = Vec::new();
    let Asked::Code(code) = logout_on(&mut Cursor::new(server_says), &mut sent, &mut err) else {
        panic!("the agent answered, so it was not unanswered");
    };
    (code, String::from_utf8(err).unwrap(), sent)
}

#[test]
fn it_sends_a_logout_handshake_and_nothing_else() {
    let (_, _, sent) = logout(reply("bye\r\n", 0));
    let mut fr = FrameReader::new();
    fr.push(&sent);
    let frame = fr.next_frame().unwrap().unwrap();
    assert_eq!(frame.kind, FrameKind::Handshake);
    assert_eq!(Handshake::decode(&frame.payload).unwrap().mode, Mode::Logout);
    assert!(fr.next_frame().unwrap().is_none(), "no stdin, no resize");
}

#[test]
fn the_agents_reply_goes_to_stderr_and_its_exit_code_is_ours() {
    let (code, err, _) = logout(reply("ssh-broker: ending your background session.\r\n", 0));
    assert_eq!(code, 0);
    assert_eq!(err, "ssh-broker: ending your background session.\r\n");

    let (code, err, _) = logout(reply("desktop\r\n", 2));
    assert_eq!(code, 2);
    assert_eq!(err, "desktop\r\n");
}

/// A logout is not answered `Serving`: an agent that does is a failure, its text is not shown, and the line says
/// why.
#[test]
fn a_reply_that_begins_with_the_answer_serving_is_a_failure() {
    let mut server_says = Vec::new();
    crate::relay::write_serving(&mut server_says).unwrap();
    server_says.extend(reply("bye\r\n", 0));
    let (code, err, _) = logout(server_says);
    assert_eq!(code, 254);
    let err = said(err);
    assert!(
        err.starts_with("ssh-broker: the agent's answer could not be relayed (") && err.contains("Serving"),
        "{err}"
    );
}

/// A logout is never handed back: an agent that does fails it with 254, and the line says so and why.
#[test]
fn a_reply_that_hands_the_request_back_is_254_and_says_why() {
    let mut server_says = Vec::new();
    write_frame(&mut server_says, FrameKind::HandBack, b"the reason").unwrap();
    let (code, err, _) = logout(server_says);
    assert_eq!(code, 254);
    assert_eq!(
        said(err),
        "ssh-broker: the agent handed the request back, which it never does: the reason\n"
    );
}

/// A connection whose read fails as told.
struct Failing(std::io::ErrorKind);

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(self.0.into())
    }
}

#[test]
fn a_connection_that_is_reset_or_gone_before_the_agents_first_byte_is_unanswered() {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
    for kind in [ConnectionReset, ConnectionAborted, BrokenPipe] {
        let asked = logout_on(&mut Failing(kind), &mut Vec::new(), &mut Vec::new());
        assert!(matches!(asked, Asked::Unanswered), "{kind:?}");
    }
}

#[test]
fn a_request_that_cannot_be_sent_because_the_agent_has_gone_is_unanswered() {
    let mut err = Vec::new();
    let asked = logout_on(&mut Cursor::new(Vec::new()), &mut ClosedStream, &mut err);
    assert!(matches!(asked, Asked::Unanswered));
    assert!(err.is_empty(), "nothing is said until the next connect has answered");
}

#[test]
fn a_crash_after_a_frame_is_not_unanswered() {
    let mut half = Vec::new();
    write_data(&mut half, Stream::Stderr, b"partial\r\n").unwrap();
    let (code, err, _) = logout(half);
    assert_eq!(
        code, 255,
        "the exec relay's code for a peer that closed without an exit"
    );
    assert_eq!(
        said(err),
        "partial\r\nssh-broker: the agent closed the connection without sending an exit status; whether what it was \
         running finished is not known\n"
    );
}

/// The agent's reply stopped in the middle of a line: the line `logout` adds starts on a line of its own.
#[test]
fn the_line_after_a_reply_cut_mid_line_starts_on_its_own_line() {
    let mut half = Vec::new();
    write_data(&mut half, Stream::Stderr, b"50%").unwrap();
    let (code, err, _) = logout(half);
    assert_eq!(code, 255);
    assert_eq!(
        err,
        "50%\nssh-broker: the agent closed the connection without sending an exit status; whether what it was \
         running finished is not known\n"
    );
}

#[test]
fn a_connection_that_breaks_after_a_frame_exits_254_and_says_so() {
    use std::io::Read as _;
    let mut half = Vec::new();
    write_data(&mut half, Stream::Stderr, b"partial\r\n").unwrap();
    let mut err = Vec::new();
    let Asked::Code(code) = logout_on(
        &mut half.as_slice().chain(Failing(std::io::ErrorKind::ConnectionReset)),
        &mut Vec::new(),
        &mut err,
    ) else {
        panic!("the agent sent a frame, so it was not unanswered");
    };
    assert_eq!(code, 254);
    let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
    assert_eq!(
        said(err),
        format!(
            "partial\r\nssh-broker: the connection to the agent failed (transport read failed: {reset}); whether what \
             it was running finished is not known\n"
        )
    );
}

// Which socket -----

/// What `connect_in` connected to, in order, and what it returned.
fn connected_in(
    integrity: Integrity,
    agent: Result<&'static str, &'static str>,
    request: Result<&'static str, &'static str>,
) -> (Vec<&'static str>, Result<&'static str, String>) {
    let tried = std::cell::RefCell::new(Vec::new());
    let result = connect_in(
        integrity,
        || {
            tried.borrow_mut().push("agent.sock");
            agent.map_err(|why| anyhow::anyhow!(why))
        },
        || {
            tried.borrow_mut().push("request.sock");
            request.map_err(|why| anyhow::anyhow!(why))
        },
        |e| e.to_string() == "nothing listens",
    );
    (tried.into_inner(), result.map_err(|e| e.to_string()))
}

/// Below High: the plain folder's `agent.sock` first (a standard account's agent has only that), then
/// `request.sock` (an agent at High has only that there), and when neither is there, the error that says so.
#[test]
fn logout_below_high_asks_agent_sock_when_it_is_there_then_request_sock_then_says_no_session() {
    // An agent below High is in the plain folder: the second socket is not tried.
    assert_eq!(
        connected_in(Integrity::Medium, Ok("the agent"), Ok("the requests")),
        (vec!["agent.sock"], Ok("the agent"))
    );
    // No agent there: an agent at High takes the request on its own socket.
    assert_eq!(
        connected_in(Integrity::Medium, Err("nothing listens"), Ok("the requests")),
        (vec!["agent.sock", "request.sock"], Ok("the requests"))
    );
    // Neither: the error is the absence, which `logout` says as "no session".
    assert_eq!(
        connected_in(Integrity::Medium, Err("nothing listens"), Err("nothing listens")),
        (vec!["agent.sock", "request.sock"], Err("nothing listens".to_owned()))
    );
}

/// An agent that is there and refuses this process is not an absent one: its refusal is the answer, and the
/// other socket is not asked in its place. The same for a request socket that refuses.
#[test]
fn a_socket_that_refuses_is_not_a_missing_agent() {
    assert_eq!(
        connected_in(Integrity::Medium, Err("Access is denied"), Ok("the requests")),
        (vec!["agent.sock"], Err("Access is denied".to_owned()))
    );
    assert_eq!(
        connected_in(Integrity::Medium, Err("nothing listens"), Err("Access is denied")),
        (vec!["agent.sock", "request.sock"], Err("Access is denied".to_owned()))
    );
}

/// At High the agent's own socket is the way: a process there can connect to it, and the request socket
/// is for those that cannot.
#[test]
fn logout_at_high_asks_agent_sock_only() {
    assert_eq!(
        connected_in(Integrity::High, Ok("the agent"), Ok("the requests")),
        (vec!["agent.sock"], Ok("the agent"))
    );
    assert_eq!(
        connected_in(Integrity::High, Err("nothing listens"), Ok("the requests")),
        (vec!["agent.sock"], Err("nothing listens".to_owned()))
    );
}

// the line when there is no agent -------------------------------------------------------------

/// A token that is not split, or a split one whose account has never had an agent at High here, has nothing
/// elsewhere to look for.
#[test]
fn an_account_with_no_agent_at_high_gets_the_plain_line() {
    assert_eq!(no_session_line(&Ok(Elevation::Full), &Ok(false)), NO_SESSION);
    assert_eq!(no_session_line(&Ok(Elevation::Standard), &Ok(false)), NO_SESSION);
}

/// A process at High asks the elevated folder, where it finds what it can reach: an elevated folder that holds
/// no agent is no reason to send it elsewhere.
#[test]
fn a_process_at_high_gets_the_plain_line_whatever_folders_there_are() {
    assert_eq!(no_session_line(&Ok(Elevation::Full), &Ok(true)), NO_SESSION);
    assert_eq!(
        no_session_line(&Ok(Elevation::Full), &Err(anyhow::anyhow!("access denied"))),
        NO_SESSION,
        "it does not look in the other folder, so a failure to look there is nothing to say"
    );
}

/// An administrator's unelevated process reaches an agent at High only on `request.sock`, which the agent may not
/// serve (it could not bind it), and finds no agent at all when none runs: the line is true of both, and says
/// where else to ask.
#[test]
fn an_administrators_unelevated_process_is_told_where_else_to_ask() {
    for elevated_folder in [Ok(false), Ok(true), Err(anyhow::anyhow!("access denied"))] {
        let line = no_session_line(&Ok(Elevation::Filtered), &elevated_folder);
        assert_eq!(
            line,
            format!(
                "ssh-broker: no session to end that this process can reach: {}.",
                crate::offer::text::ELEVATED_AGENT_LOOKS_ELSEWHERE
            ),
            "elevated folder: {elevated_folder:?}"
        );
        assert_eq!(line.lines().count(), 1, "{line}");
    }
}

/// An account that Windows splits without making it an administrator (Backup Operators) has an agent at High
/// too, and its unelevated token reads as `Standard`: what shows it is the elevated folder an agent at High made.
#[test]
fn an_unelevated_process_of_an_account_with_an_elevated_folder_is_told_where_else_to_ask() {
    assert_eq!(
        no_session_line(&Ok(Elevation::Standard), &Ok(true)),
        no_session_line(&Ok(Elevation::Filtered), &Ok(false))
    );
}

/// A process whose token reads as `Standard` cannot tell, when it could not look for the elevated folder, that its
/// account has no agent at High: the plain line, with a note that the session may be elsewhere.
#[test]
fn a_standard_process_that_could_not_look_for_the_elevated_folder_says_so() {
    let line = no_session_line(&Ok(Elevation::Standard), &Err(anyhow::anyhow!("access denied")));
    assert_eq!(
        line,
        format!(
            "{NO_SESSION} Note: {}, so the session may be elsewhere.",
            crate::offer::text::elevated_session_unchecked_clause("access denied")
        )
    );
    assert!(line.contains("could not be checked (access denied)"), "{line}");
    assert_eq!(line.lines().count(), 1, "{line}");
}

#[test]
fn the_elevated_folder_is_seen_only_when_the_profile_has_it() {
    // A short tag: the elevated folder's agent.sock has the longest path of the profile.
    let profile = crate::test_support::TempProfile::new("lo");
    assert!(
        !elevated_folder_exists(&profile.0).unwrap(),
        "no agent at High has been here"
    );

    let elevated = profile.location_at(Integrity::High);
    std::fs::create_dir_all(elevated.dir()).unwrap();
    assert!(elevated_folder_exists(&profile.0).unwrap());

    let gone = profile.0.join("nowhere");
    assert!(
        !elevated_folder_exists(&gone).unwrap(),
        "a profile that does not exist has none"
    );
}

/// A profile path too long for the elevated folder's `agent.sock` has no agent at High: that is an answer, not a
/// failure to look. A path the system refuses is a failure.
#[test]
fn a_profile_too_long_for_an_agent_at_high_has_none_and_one_that_cannot_be_looked_at_is_an_error() {
    let long = std::path::PathBuf::from(format!(r"C:\Users\{}", "x".repeat(80)));
    assert!(!elevated_folder_exists(&long).unwrap());

    // Nothing is created: a short name at the root of the temp directory's drive, so its length is no reason for
    // the refusal and the drive is one this machine has.
    let drive: std::path::PathBuf = std::env::temp_dir().components().take(2).collect();
    let unreadable = drive.join("a?b");
    let err = elevated_folder_exists(&unreadable).expect_err("the system refuses the name");
    assert!(format!("{err:#}").contains("a?b"), "{err:#}");
}

#[test]
fn a_token_whose_elevation_cannot_be_read_gets_the_plain_line_and_the_cause() {
    let line = no_session_line(&Err(anyhow::anyhow!("the token cannot be read")), &Ok(true));
    assert!(line.starts_with(NO_SESSION), "{line}");
    assert!(
        line.contains(&crate::offer::text::elevation_unreadable_clause(
            "the token cannot be read"
        )),
        "{line}"
    );
    assert_eq!(line.lines().count(), 1, "{line}");
}
