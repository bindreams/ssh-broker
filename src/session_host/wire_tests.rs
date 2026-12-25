//! Host tests of the messages between the agent and a session host.

use super::*;

fn value(value: u32) -> HandleValue {
    HandleValue::try_from(value).unwrap()
}

/// A start whose directory has a lone surrogate, which no `String` holds.
fn a_terminal() -> Request {
    Request::Start(Start {
        line: "héllo \"a  b\" \\".into(),
        cwd: Some(vec![0x43, 0x3A, 0x5C, 0xD800, 0x78]),
        ends: Ends::Terminal {
            cols: 120,
            rows: 30,
            input: value(0x24),
            output: value(0x1C8),
            handoff: Some(value(4)),
        },
    })
}

fn a_command() -> Request {
    Request::Start(Start {
        line: "cmd.exe /c exit 5".into(),
        cwd: None,
        ends: Ends::Pipes {
            stdin: value(8),
            stdout: value(12),
            stderr: value(i32::MAX as u32),
        },
    })
}

fn bytes_of(message: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_message(&mut bytes, message).unwrap();
    bytes
}

/// `payload` behind the length prefix `len`.
fn framed(len: u32, payload: &[u8]) -> Vec<u8> {
    [&len.to_le_bytes()[..], payload].concat()
}

fn read<T: serde::de::DeserializeOwned>(mut bytes: &[u8]) -> anyhow::Result<Option<T>> {
    read_message(&mut bytes)
}

#[test]
fn a_request_comes_back_as_it_was_sent() {
    for request in [
        a_terminal(),
        a_command(),
        Request::Resize {
            cols: u16::MAX,
            rows: 0,
        },
    ] {
        assert_eq!(read(&bytes_of(&request)).unwrap(), Some(request));
    }
}

#[test]
fn an_answer_comes_back_as_it_was_sent() {
    for answer in [
        Answer::Started {
            process: value(0x90),
            thread: value(0x94),
        },
        Answer::Failed(Failure::Program("not a program ✗".into())),
        Answer::Failed(Failure::Other(String::new())),
        Answer::Failed(Failure::Host("no console".into())),
    ] {
        assert_eq!(read(&bytes_of(&answer)).unwrap(), Some(answer));
    }
}

/// The agent falls back to another shell for a program at fault and to another token for a host at fault, so the kind
/// has to arrive, and what the user and the log are told is the cause.
#[test]
fn a_failed_start_is_the_same_error_at_the_agent_as_in_the_host() {
    let cause = || anyhow::anyhow!("access is denied").context("start it");
    for error in [
        StartError::Program(cause()),
        StartError::Other(cause()),
        StartError::Host(cause()),
    ] {
        let kind = std::mem::discriminant(&error);
        let answer = Answer::Failed(Failure::from(error));
        let Some(Answer::Failed(failure)) = read(&bytes_of(&answer)).unwrap() else {
            panic!("a failure did not come back as one")
        };
        let arrived = StartError::from(failure);
        assert_eq!(std::mem::discriminant(&arrived), kind, "{arrived:?}");
        assert_eq!(arrived.to_string(), "start it: access is denied");
    }
}

/// The pipe stays open after the start, so a reader takes one message and leaves the next.
#[test]
fn two_messages_back_to_back_are_read_one_at_a_time_and_then_the_end() {
    let resize = Request::Resize { cols: 80, rows: 24 };
    let bytes = [bytes_of(&a_terminal()), bytes_of(&resize)].concat();
    let mut pipe = &bytes[..];
    assert_eq!(read_message(&mut pipe).unwrap(), Some(a_terminal()));
    assert_eq!(read_message(&mut pipe).unwrap(), Some(resize));
    assert_eq!(read_message::<Request>(&mut pipe).unwrap(), None);
}

/// An agent that died while it wrote leaves a prefix: it must not start another line than the one it meant.
#[test]
fn a_message_cut_short_is_an_error_at_every_length_but_none() {
    let bytes = bytes_of(&a_terminal());
    assert_eq!(read::<Request>(&[]).unwrap(), None);
    for len in 1..bytes.len() {
        assert!(
            read::<Request>(&bytes[..len]).is_err(),
            "a prefix of {len} bytes was read"
        );
    }
}

#[test]
fn an_unknown_tag_and_bytes_after_the_message_are_errors() {
    assert!(read::<Request>(&framed(1, &[7])).is_err(), "an unknown tag was read");
    let resize = bytes_of(&Request::Resize { cols: 1, rows: 1 });
    let longer = [&resize[4..], &[0]].concat();
    let error = read::<Request>(&framed(longer.len() as u32, &longer)).unwrap_err();
    assert!(error.to_string().contains("1 bytes after"), "{error:#}");
}

/// A pipe that would be read past the length, or that ended there, could not tell the length was refused: the
/// reader must give up on the prefix alone.
#[test]
fn a_length_above_the_bound_is_refused_before_the_message_is_read() {
    struct PrefixOnly(std::io::Cursor<[u8; 4]>);
    impl std::io::Read for PrefixOnly {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(buf)?;
            assert!(n > 0, "the message was read after a refused length");
            Ok(n)
        }
    }
    for len in [MAX_MESSAGE as u32 + 1, u32::MAX] {
        let mut pipe = PrefixOnly(std::io::Cursor::new(len.to_le_bytes()));
        let error = read_message::<Request>(&mut pipe).unwrap_err();
        assert!(error.to_string().contains(&len.to_string()), "{error:#}");
    }
}

/// The bound is the size of the largest start there can be, so none is refused and nothing larger is taken.
#[test]
fn the_largest_start_is_exactly_the_bound_and_one_unit_more_is_refused() {
    let start = |line_units: usize| {
        Request::Start(Start {
            // Three bytes of UTF-8 for one unit of UTF-16, the most there is.
            line: "\u{FFFD}".repeat(line_units),
            cwd: Some(vec![0xFFFD; MAX_LINE_UNITS - 1]),
            ends: Ends::Terminal {
                cols: u16::MAX,
                rows: u16::MAX,
                input: value(i32::MAX as u32),
                output: value(i32::MAX as u32),
                handoff: Some(value(i32::MAX as u32)),
            },
        })
    };
    let largest = start(MAX_LINE_UNITS - 1);
    let bytes = bytes_of(&largest);
    assert_eq!(bytes.len(), 4 + MAX_MESSAGE);
    assert_eq!(read(&bytes).unwrap(), Some(largest));
    assert!(write_message(&mut Vec::new(), &start(MAX_LINE_UNITS)).is_err());
}

/// A value from the host is duplicated out of it. Zero is no handle, and the values above the positive 32-bit range
/// include the pseudo-handles, which would name the process or thread that asks and not the host's.
#[test]
fn a_value_that_is_no_real_handle_is_refused() {
    for refused in [0, 0x8000_0000, 0xFFFF_FFFE, u32::MAX] {
        assert!(HandleValue::try_from(refused).is_err(), "{refused:#x}");
        let mut payload = vec![0u8]; // `Answer::Started`
        payload.extend(postcard::to_stdvec(&(refused, 8u32)).unwrap());
        assert!(
            read::<Answer>(&framed(payload.len() as u32, &payload)).is_err(),
            "{refused:#x} was read from an answer"
        );
    }
    let mut payload = vec![0u8];
    payload.extend(postcard::to_stdvec(&(4u32, 8u32)).unwrap());
    assert_eq!(
        read(&framed(payload.len() as u32, &payload)).unwrap(),
        Some(Answer::Started {
            process: value(4),
            thread: value(8)
        }),
        "control: the same bytes with real handles are an answer"
    );
}
