//! Host tests for the step file's text and the values it holds. The real file, its lock and its access list are
//! reached by `tests/sshd_config_windows.rs`, which CI runs.
use super::*;

/// A creation time with the 100 ns resolution of a process's on Windows.
fn a_step() -> StepProcess {
    StepProcess::new(4242, UNIX_EPOCH + Duration::new(1_795_000_000, 123_456_700)).unwrap()
}

const GENERATION: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;

const STEP: &str = r"C:\ProgramData\ssh-broker\install-sshd.step";

#[test]
fn a_generation_is_written_as_32_lowercase_hex_digits_and_read_back() {
    for value in [0, 1, GENERATION, u128::MAX] {
        let text = Generation::from_u128(value).to_string();
        assert_eq!(text.len(), 32, "{text}");
        assert_eq!(text.parse::<Generation>().unwrap(), Generation::from_u128(value));
    }
    assert_eq!(
        Generation::from_u128(GENERATION).to_string(),
        "0123456789abcdeffedcba9876543210"
    );
}

/// The verb's argument is compared with the ticket as a value: a text that is not exactly what `install` writes is
/// no generation at all, and the verb is not run with it.
#[test]
fn a_text_that_is_not_32_lowercase_hex_digits_is_no_generation() {
    for text in [
        "",
        "0123456789abcdeffedcba987654321",
        "0123456789abcdeffedcba98765432100",
        "0123456789ABCDEFFEDCBA9876543210",
        "+123456789abcdeffedcba9876543210",
        " 0123456789abcdeffedcba987654321",
        "0123456789abcdeffedcba987654321g",
        "--------------------------------",
    ] {
        let err = text.parse::<Generation>().expect_err(text);
        assert!(
            format!("{err:#}").contains(&format!("{text:?}")),
            "names the text: {err:#}"
        );
    }
}

#[test]
fn a_step_file_is_read_back_as_it_was_written_whatever_it_holds() {
    for file in [
        StepFile::default(),
        StepFile {
            ticket: Some(Generation::from_u128(GENERATION)),
            record: None,
        },
        StepFile {
            ticket: None,
            record: Some(a_step()),
        },
        StepFile {
            ticket: Some(Generation::from_u128(GENERATION)),
            record: Some(a_step()),
        },
    ] {
        let text = file.render();
        assert_eq!(text.len(), LEN, "every write replaces the whole text: {text:?}");
        assert_eq!(
            StepFile::parse(Path::new(STEP), text.as_bytes()).unwrap(),
            file,
            "{text:?}"
        );
    }
}

#[test]
fn the_text_is_the_ticket_the_pid_and_the_creation_time_in_nanoseconds_with_dashes_for_what_is_not_there() {
    let full = StepFile {
        ticket: Some(Generation::from_u128(GENERATION)),
        record: Some(a_step()),
    };
    assert_eq!(
        full.render(),
        "0123456789abcdeffedcba9876543210 0000004242 01795000000123456700"
    );
    assert_eq!(
        StepFile::default().render(),
        "-------------------------------- ---------- --------------------"
    );
}

/// `install` makes the file empty, before any ticket.
#[test]
fn an_empty_file_holds_no_ticket_and_no_record() {
    assert_eq!(StepFile::parse(Path::new(STEP), b"").unwrap(), StepFile::default());
}

/// Only `install` and the verb write the file, a whole text at a time: any other text is an error, never a ticket
/// or a process to wait for.
#[test]
fn a_text_that_is_not_a_step_file_is_an_error_naming_it() {
    let good = "0123456789abcdeffedcba9876543210 0000004242 01795000000123456700";
    for text in [
        " ".to_owned(),
        good[..LEN - 1].to_owned(),
        format!("{good}\r\n"),
        good.replacen(' ', "-", 1),
        good.replace("0000004242", "----------"),
        good.replace("01795000000123456700", "--------------------"),
        good.replace("0000004242", "+000004242"),
        good.replace("0000004242", "4294967296"),
        good.replace("01795000000123456700", "1844674407370955161x"),
        good.replace("0123456789abcdef", "0123456789ABCDEF"),
        // A run of `-` that is not its field's width.
        format!("- {} {}", "-".repeat(41), "-".repeat(20)),
        format!(" {} {}", "-".repeat(42), "-".repeat(20)),
    ] {
        let err = StepFile::parse(Path::new(STEP), text.as_bytes()).expect_err(&text);
        assert!(
            format!("{err:#}").contains(&format!("{text:?}")),
            "names the text: {err:#}"
        );
    }
}

/// The error of a file that does not parse names the file, what it holds and why; the verb, which has no one to tell
/// how to remove it, says only that.
#[test]
fn a_step_file_that_does_not_parse_is_named_by_what_it_holds() {
    let err = StepFile::parse(Path::new(STEP), b"x").unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        "C:\\ProgramData\\ssh-broker\\install-sshd.step holds \"x\", which is not what the step file holds (it is \
         not 64 characters)"
    );
}

/// Every later `install` reads the file first, so one that does not parse would stop them all: `install`'s error
/// says how to clear it without cutting a run of the step short.
#[test]
fn install_says_how_to_remove_a_step_file_that_does_not_parse_safely() {
    let err = with_removal_advice(StepFile::parse(Path::new(STEP), b"x").unwrap_err());
    assert_eq!(
        format!("{err:#}"),
        "C:\\ProgramData\\ssh-broker\\install-sshd.step holds \"x\", which is not what the step file holds (it is \
         not 64 characters). Remove it once no `install-sshd` process runs: `Get-CimInstance Win32_Process -Filter \
         \"Name = 'ssh-broker.exe'\" | Select-Object ProcessId, CommandLine` in an elevated PowerShell lists none \
         whose command line has `install-sshd`. Then run `install` again"
    );
}

#[test]
fn a_creation_time_the_file_cannot_hold_is_no_step_process() {
    for started in [
        UNIX_EPOCH - Duration::from_nanos(100),
        UNIX_EPOCH + Duration::from_secs(100_000_000_000),
    ] {
        assert!(StepProcess::new(1, started).is_err(), "{started:?}");
    }
    let last = UNIX_EPOCH + Duration::new(99_999_999_999, 999_999_900);
    assert_eq!(StepProcess::new(1, last).unwrap().started(), last);
}
