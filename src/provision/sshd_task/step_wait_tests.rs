//! Host tests for both sides of the step file, over a stand-in for one hold of its lock that answers each read with
//! what the test states and logs every call and the release. The real file, lock and task are reached by
//! `tests/sshd_config_windows.rs`, which CI runs; the wait for a recorded process is `procwait_tests`.
use super::*;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::time::UNIX_EPOCH;

/// Longer than any test takes: a bound that does not expire.
const NO_BOUND: Duration = Duration::from_secs(3600);

const OURS: Generation = Generation::from_u128(0xaa);
const OTHER: Generation = Generation::from_u128(0xbb);

fn process(pid: u32) -> StepProcess {
    StepProcess::new(pid, UNIX_EPOCH).unwrap()
}

/// The verb's own process.
fn me() -> StepProcess {
    process(4242)
}

/// The process an earlier run recorded.
fn earlier() -> StepProcess {
    process(1111)
}

fn file(ticket: Option<Generation>, record: Option<StepProcess>) -> StepFile {
    StepFile { ticket, record }
}

/// What a write wrote, for the log.
fn describe(file: &StepFile) -> String {
    let ticket = match file.ticket {
        Some(g) if g == OURS => "ours",
        Some(g) if g == OTHER => "other",
        Some(_) => "unknown",
        None => "none",
    };
    let record = file.record.map_or("none".to_owned(), |p| p.pid().to_string());
    format!("write ticket {ticket}, record {record}")
}

type Events = RefCell<Vec<String>>;

fn log(events: &Events, event: &str) {
    events.borrow_mut().push(event.to_owned());
}

/// What the error file holds, as its read answers: no file, by default.
type Kept = Result<Option<&'static str>, &'static str>;

/// One hold of the lock: its read answers `content`, or fails with `read`; its write answers `write`, its keeping of
/// an error `keep` and its read of the error file `kept`; each is logged, and so is the release. A write is kept in
/// `written`, when there is one, for the test to hand on.
struct Held<'a> {
    events: &'a Events,
    content: StepFile,
    read: Result<(), &'static str>,
    write: Result<(), &'static str>,
    written: Option<&'a Cell<Option<StepFile>>>,
    keep: Result<(), &'static str>,
    kept: Kept,
}

impl<'a> Held<'a> {
    /// The hold with the defaults; set a field on it rather than build one with `..Held::of(..)`, whose temporary
    /// would be dropped, and log a release, at once.
    fn of(events: &'a Events, content: StepFile) -> Held<'a> {
        Held {
            events,
            content,
            read: Ok(()),
            write: Ok(()),
            written: None,
            keep: Ok(()),
            kept: Ok(None),
        }
    }
}

fn fails(cause: &'static str) -> anyhow::Error {
    anyhow::anyhow!("{cause}")
}

impl HeldStepFile for Held<'_> {
    fn read(&mut self) -> anyhow::Result<StepFile> {
        log(self.events, "read");
        self.read.map_err(fails)?;
        Ok(self.content)
    }

    fn write(&mut self, file: &StepFile) -> anyhow::Result<()> {
        log(self.events, &describe(file));
        if let Some(written) = self.written {
            written.set(Some(*file));
        }
        self.write.map_err(fails)
    }

    fn keep_error(&mut self, text: &str) -> anyhow::Result<()> {
        log(self.events, &format!("keep error {text}"));
        self.keep.map_err(fails)
    }

    fn kept_error(&mut self) -> anyhow::Result<Option<String>> {
        log(self.events, "read error");
        self.kept.map(|text| text.map(str::to_owned)).map_err(fails)
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        log(self.events, "unlock");
    }
}

/// One look of a wait: whether another holds the lock when it is asked for (the verb, while it runs), and what the
/// file holds once it is taken.
struct Look {
    held: bool,
    content: StepFile,
}

/// The lock over `looks`, one per call; a call past them fails the test, and so does a look not taken. Every hold
/// reads `kept` of the error file.
struct Script<'a> {
    events: &'a Events,
    looks: RefCell<VecDeque<Look>>,
    kept: Kept,
}

impl<'a> Script<'a> {
    fn new(events: &'a Events, looks: Vec<Look>) -> Script<'a> {
        Script::kept(events, looks, Ok(None))
    }

    fn kept(events: &'a Events, looks: Vec<Look>, kept: Kept) -> Script<'a> {
        Script {
            events,
            looks: RefCell::new(looks.into()),
            kept,
        }
    }

    fn lock(&self, on_wait: &mut dyn FnMut()) -> anyhow::Result<Held<'a>> {
        let look = self
            .looks
            .borrow_mut()
            .pop_front()
            .expect("the wait looked past the script");
        if look.held {
            log(self.events, "lock held");
            on_wait();
        }
        log(self.events, "lock");
        let mut held = Held::of(self.events, look.content);
        held.kept = self.kept;
        Ok(held)
    }

    fn assert_read_to_its_end(&self) {
        assert!(self.looks.borrow().is_empty(), "the script was not read to its end");
    }
}

/// The wait for a recorded process: logs it, and says it runs when `running` holds the process's pid.
fn gone<'a>(
    events: &'a Events,
    running: &'a [u32],
) -> impl FnMut(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()> {
    move |process, on_running| {
        log(events, &format!("gone? {}", process.pid()));
        if running.contains(&process.pid()) {
            on_running();
            log(events, &format!("waited for {}", process.pid()));
        }
        Ok(())
    }
}

// the verb's turn =====

/// The verb that finds its own generation waits for the recorded process to be gone, then clears the ticket and
/// records itself in one write, before the step, and lets go of the lock only once the step has returned: a wait that
/// takes the lock finds the step over.
#[test]
fn the_run_whose_generation_is_the_ticket_waits_for_the_recorded_process_then_takes_it_and_does_the_step() {
    let events = Events::default();
    take_turn(
        || Ok(Some(Held::of(&events, file(Some(OURS), Some(earlier()))))),
        OURS,
        || Ok(me()),
        gone(&events, &[1111]),
        || {
            log(&events, "step");
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        events.into_inner(),
        [
            "read",
            "gone? 1111",
            "waited for 1111",
            "write ticket none, record 4242",
            "step",
            "unlock"
        ]
    );
}

/// A run of an earlier generation, or one that begins after the taker or `install` cleared the ticket, does no step
/// and leaves the ticket as it found it, but runs the installed exe until it exits: it waits for the recorded process
/// to be gone and records itself, so the record is always the last process that may hold the exe.
#[test]
fn a_late_run_waits_for_the_recorded_process_and_records_itself_and_does_nothing() {
    for (ticket, written) in [
        (Some(OTHER), "write ticket other, record 4242"),
        (None, "write ticket none, record 4242"),
    ] {
        let events = Events::default();
        take_turn(
            || Ok(Some(Held::of(&events, file(ticket, Some(earlier()))))),
            OURS,
            || Ok(me()),
            gone(&events, &[1111]),
            || panic!("no step is run without the ticket"),
        )
        .unwrap();
        assert_eq!(
            events.into_inner(),
            ["read", "gone? 1111", "waited for 1111", written, "unlock"],
            "{ticket:?}"
        );
    }
}

/// A late run that came after the taker is what a later `install`'s wait finds recorded, and waits for.
#[test]
fn a_later_install_waits_for_a_late_run_that_came_after_the_taker() {
    let events = Events::default();
    let written = Cell::new(None);
    take_turn(
        || {
            let mut held = Held::of(&events, file(None, Some(earlier())));
            held.written = Some(&written);
            Ok(Some(held))
        },
        OURS,
        || Ok(me()),
        gone(&events, &[]),
        || panic!("no step is run without the ticket"),
    )
    .unwrap();
    let left = written.get().expect("the late run wrote the file");

    let events = Events::default();
    let look = Look {
        held: false,
        content: left,
    };
    earlier_wait(look, &[4242], &events).unwrap();
    assert_eq!(
        events.into_inner(),
        ["lock", "read", "gone? 4242", "waiting", "waited for 4242", "unlock"]
    );
}

#[test]
fn with_no_step_file_the_verb_does_nothing() {
    take_turn::<Held>(
        || Ok(None),
        OURS,
        || panic!("the verb's own process is looked up only under the lock"),
        |_, _| panic!("no process is waited for without the file"),
        || panic!("no step is run without the file"),
    )
    .unwrap();
}

/// Nobody reads the verb's own output, so each failure from the moment it holds the lock is kept in the error file,
/// with the verb's generation, before the lock is let go of: `install`, which reads it under the lock, never reads
/// it half written or before it is there. Each row is where the run fails, and what it did before. A run whose read
/// fails cannot tell whose ticket the file holds, so it keeps its error. A run that is not recorded runs no step
/// (`install` would not wait for its process), and one whose recorded process cannot be waited for writes nothing to
/// the step file (that process may still hold the exe).
#[test]
fn a_run_that_fails_holding_the_lock_keeps_its_error_with_its_generation_before_it_lets_go() {
    #[derive(PartialEq)]
    enum At {
        Read,
        Me,
        Gone,
        Write,
        Step,
    }
    let rows: [(At, &str, &[&str]); 5] = [
        (At::Read, "access denied", &["read"]),
        (At::Me, "its own process cannot be opened", &["read"]),
        (
            At::Gone,
            "the recorded process cannot be waited for",
            &["read", "gone? 1111"],
        ),
        (
            At::Write,
            "disk full",
            &["read", "gone? 1111", "write ticket none, record 4242"],
        ),
        (
            At::Step,
            "the report cannot be created",
            &["read", "gone? 1111", "write ticket none, record 4242", "step"],
        ),
    ];
    for (at, cause, before) in rows {
        let events = Events::default();
        let result = take_turn(
            || {
                let mut held = Held::of(&events, file(Some(OURS), Some(earlier())));
                held.read = if at == At::Read { Err(cause) } else { Ok(()) };
                held.write = if at == At::Write { Err(cause) } else { Ok(()) };
                Ok(Some(held))
            },
            OURS,
            || if at == At::Me { Err(fails(cause)) } else { Ok(me()) },
            |process, _| {
                log(&events, &format!("gone? {}", process.pid()));
                if at == At::Gone { Err(fails(cause)) } else { Ok(()) }
            },
            || {
                log(&events, "step");
                assert!(at == At::Step, "no step is run after a failure");
                Err(fails(cause))
            },
        );
        assert_eq!(format!("{:#}", result.unwrap_err()), cause, "{cause}");
        let mut expected: Vec<String> = before.iter().map(|e| (*e).to_owned()).collect();
        expected.push(format!("keep error {OURS} {cause}"));
        expected.push("unlock".to_owned());
        assert_eq!(events.into_inner(), expected, "{cause}");
    }
}

/// A run whose generation is not the ticket it read does nothing, so a failure after that read changes nothing: it
/// keeps no error, and the error file still holds what the run of `install`'s own generation kept.
#[test]
fn a_run_that_fails_after_reading_another_generation_s_ticket_keeps_no_error() {
    #[derive(PartialEq)]
    enum At {
        Me,
        Gone,
        Write,
    }
    for ticket in [Some(OTHER), None] {
        for (at, cause) in [
            (At::Me, "its own process cannot be opened"),
            (At::Gone, "the recorded process cannot be waited for"),
            (At::Write, "disk full"),
        ] {
            let events = Events::default();
            let result = take_turn(
                || {
                    let mut held = Held::of(&events, file(ticket, Some(earlier())));
                    held.write = if at == At::Write { Err(cause) } else { Ok(()) };
                    Ok(Some(held))
                },
                OURS,
                || if at == At::Me { Err(fails(cause)) } else { Ok(me()) },
                |_, _| if at == At::Gone { Err(fails(cause)) } else { Ok(()) },
                || panic!("no step is run without the ticket"),
            );
            assert_eq!(format!("{:#}", result.unwrap_err()), cause, "{ticket:?}: {cause}");
            let events = events.into_inner();
            assert!(
                !events.iter().any(|e| e.starts_with("keep error")),
                "{ticket:?}: {cause}: {events:?}"
            );
        }
    }
}

/// A run that cannot keep its error says both errors, for whoever reads its exit.
#[test]
fn a_run_that_cannot_keep_its_error_names_both() {
    let events = Events::default();
    let result = take_turn(
        || {
            let mut held = Held::of(&events, file(Some(OURS), Some(earlier())));
            held.keep = Err("the error file is not there");
            Ok(Some(held))
        },
        OURS,
        || Ok(me()),
        |_, _| anyhow::bail!("access denied"),
        || panic!("no step is run before the recorded process is gone"),
    );
    assert_eq!(
        format!("{:#}", result.unwrap_err()),
        "keep the step's error (access denied): the error file is not there"
    );
}

// install's ticket =====

#[test]
fn install_s_ticket_replaces_any_other_and_keeps_the_record() {
    let events = Events::default();
    issue_ticket(Held::of(&events, file(Some(OTHER), Some(earlier()))), OURS).unwrap();
    assert_eq!(
        events.into_inner(),
        ["read", "write ticket ours, record 1111", "unlock"]
    );
}

/// A start that failed may still have queued the run: a ticket no run has taken is cleared, so that run changes
/// nothing, and the record stays.
#[test]
fn a_ticket_no_run_has_taken_is_withdrawn_and_the_record_kept() {
    let events = Events::default();
    let outcome = withdraw_ticket(Held::of(&events, file(Some(OURS), Some(earlier()))), OURS).unwrap();
    assert!(
        matches!(
            outcome,
            WithdrawOutcome::Withdrawn {
                error: KeptError::Nothing
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(
        events.into_inner(),
        ["read", "write ticket none, record 1111", "read error", "unlock"]
    );
}

/// A run of this generation that failed before it took the ticket kept its error, which the withdrawal reads in the
/// same hold; another generation's is not this run's.
#[test]
fn a_withdrawal_carries_the_error_the_run_of_its_generation_kept() {
    let ours = format!("{OURS} access denied");
    let other = format!("{OTHER} access denied");
    for (kept, quoted) in [(ours.as_str(), Some("access denied")), (other.as_str(), None)] {
        let events = Events::default();
        let mut held = Held::of(&events, file(Some(OURS), None));
        held.kept = Ok(Some(kept.to_owned().leak()));
        let outcome = withdraw_ticket(held, OURS).unwrap();
        let WithdrawOutcome::Withdrawn { error } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(quoted_of(&error), quoted, "{kept}");
    }
}

/// A run took the ticket before the withdrawal got the lock: it did the step, and nothing is written.
#[test]
fn a_ticket_a_run_has_taken_is_not_withdrawn() {
    let events = Events::default();
    let outcome = withdraw_ticket(Held::of(&events, file(None, Some(me()))), OURS).unwrap();
    assert!(matches!(outcome, WithdrawOutcome::Taken), "{outcome:?}");
    assert_eq!(events.into_inner(), ["read", "unlock"]);
}

/// After `install` wrote its ticket, a file with neither the ticket nor a record cannot be: a run that takes the ticket
/// records itself in the same write. It is an error, never a taken ticket.
#[test]
fn a_withdrawal_that_finds_neither_ticket_nor_record_is_an_error() {
    let events = Events::default();
    let result = withdraw_ticket(Held::of(&events, file(None, None)), OURS);
    assert!(matches!(result, Err(WaitError::Held { .. })), "{result:?}");
    assert_eq!(
        events.into_inner(),
        ["read", "read error", "unlock"],
        "nothing is written"
    );
}

/// A withdrawal that fails holding the lock reads, in that hold, the error the run of its generation kept, and its
/// failure carries it: `install` quotes it after saying the task may still run. Each row is where it fails.
#[test]
fn a_withdrawal_that_fails_holding_the_lock_carries_the_error_the_run_of_its_generation_kept() {
    #[derive(PartialEq)]
    enum At {
        Read,
        Taken,
        Write,
    }
    let rows = [
        (At::Read, file(Some(OURS), Some(earlier())), "access denied"),
        (
            At::Taken,
            file(None, None),
            "the step file holds neither the ticket this install wrote nor the record of a run that took it",
        ),
        (At::Write, file(Some(OURS), Some(earlier())), "disk full"),
    ];
    for (at, content, cause) in rows {
        let events = Events::default();
        let mut held = Held::of(&events, content);
        held.kept = Ok(Some(format!("{OURS} the report cannot be created").leak()));
        held.read = if at == At::Read { Err(cause) } else { Ok(()) };
        held.write = if at == At::Write { Err(cause) } else { Ok(()) };
        let result = withdraw_ticket(held, OURS);
        let Err(WaitError::Held { cause: e, error }) = result else {
            panic!("{cause}: {result:?}");
        };
        assert_eq!(format!("{e:#}"), cause);
        assert_eq!(quoted_of(&error), Some("the report cannot be created"), "{cause}");
        let events = events.into_inner();
        assert_eq!(
            events.iter().rev().nth(1).map(String::as_str),
            Some("read error"),
            "{cause}: {events:?}"
        );
    }
}

// install's own wait =====

/// The error text of a kept error, `None` for none; an unreadable file fails the test.
fn quoted_of(error: &KeptError) -> Option<&str> {
    match error {
        KeptError::Nothing => None,
        KeptError::Kept(text) => Some(text),
        KeptError::Unreadable(e) => panic!("the error file was read: {e:#}"),
    }
}

fn own_wait(
    bound: Duration,
    looks: Vec<Look>,
    running: &[u32],
    report: bool,
    events: &Events,
) -> Result<WaitOutcome, WaitError> {
    own_wait_kept(bound, looks, running, report, Ok(None), events)
}

/// [`own_wait`] over an error file that holds `kept`.
fn own_wait_kept(
    bound: Duration,
    looks: Vec<Look>,
    running: &[u32],
    report: bool,
    kept: Kept,
    events: &Events,
) -> Result<WaitOutcome, WaitError> {
    let script = Script::kept(events, looks, kept);
    let outcome = wait_for_step(
        OURS,
        bound,
        Instant::now,
        |on_wait| script.lock(on_wait),
        gone(events, running),
        || {
            log(events, if report { "report present" } else { "report absent" });
            Ok(report)
        },
        || log(events, "pause"),
    );
    script.assert_read_to_its_end();
    outcome
}

/// The ticket is still there until the verb takes it; the lock is let go of before each pause, so the verb can
/// take it. Once the verb holds it, the wait waits for it, then for its process, and reads the report.
#[test]
fn a_run_that_takes_the_ticket_is_waited_for_until_its_process_is_gone_and_its_report_read() {
    let events = Events::default();
    let looks = vec![
        Look {
            held: false,
            content: file(Some(OURS), Some(earlier())),
        },
        Look {
            held: true,
            content: file(None, Some(me())),
        },
    ];
    let outcome = own_wait(NO_BOUND, looks, &[4242], true, &events).unwrap();
    assert!(
        matches!(
            outcome,
            WaitOutcome::Ended {
                error: KeptError::Nothing
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(
        events.into_inner(),
        [
            "lock",
            "read",
            "gone? 1111",
            "unlock",
            "pause",
            "lock held",
            "lock",
            "read",
            "gone? 4242",
            "waited for 4242",
            "read error",
            "report present",
            "unlock",
        ]
    );
}

#[test]
fn a_run_that_took_the_ticket_and_left_no_report_ended_without_it() {
    let events = Events::default();
    let looks = vec![Look {
        held: false,
        content: file(None, Some(me())),
    }];
    let outcome = own_wait(Duration::ZERO, looks, &[], false, &events).unwrap();
    assert!(
        matches!(
            outcome,
            WaitOutcome::EndedWithoutReport {
                error: KeptError::Nothing
            }
        ),
        "{outcome:?}"
    );
}

/// The bound is the failure bound of the task's launch: once it has passed, the ticket is withdrawn under the lock,
/// so a run that begins later changes nothing. The record stays, and the report is not read.
#[test]
fn a_ticket_no_run_has_taken_for_the_bound_is_withdrawn() {
    let events = Events::default();
    let looks = vec![Look {
        held: false,
        content: file(Some(OURS), Some(earlier())),
    }];
    let outcome = own_wait(Duration::ZERO, looks, &[], true, &events).unwrap();
    assert!(
        matches!(
            outcome,
            WaitOutcome::Withdrawn {
                bound: Duration::ZERO,
                error: KeptError::Nothing
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(
        events.into_inner(),
        [
            "lock",
            "read",
            "gone? 1111",
            "write ticket none, record 1111",
            "read error",
            "unlock"
        ]
    );
}

/// The error the run of this generation kept is read in the hold that decides each end, and carried by it: under the
/// lock, so it is never half written, and never missed by a run that failed holding it.
#[test]
fn each_end_of_the_wait_carries_the_error_the_run_of_its_generation_kept() {
    let kept: Kept = Ok(Some(format!("{OURS} the report cannot be created").leak()));
    let ends = [
        ("ended", file(None, Some(me())), true),
        ("ended without a report", file(None, Some(me())), false),
        ("withdrawn", file(Some(OURS), None), true),
    ];
    for (end, content, report) in ends {
        let events = Events::default();
        let looks = vec![Look { held: false, content }];
        let outcome = own_wait_kept(Duration::ZERO, looks, &[], report, kept, &events).unwrap();
        let error = match (&outcome, end) {
            (WaitOutcome::Ended { error }, "ended")
            | (WaitOutcome::EndedWithoutReport { error }, "ended without a report")
            | (WaitOutcome::Withdrawn { error, .. }, "withdrawn") => error,
            _ => panic!("{end}: {outcome:?}"),
        };
        assert_eq!(quoted_of(error), Some("the report cannot be created"), "{end}");
        let events = events.into_inner();
        assert!(events.contains(&"read error".to_owned()), "{end}: {events:?}");
    }
}

/// What the error file holds is quoted only when it is the run of this generation's: an earlier run's error, the
/// empty file `install` makes, no file, a text that is no kept error, and the generation of a write cut short before
/// or after the space after it are none.
#[test]
fn an_error_that_is_not_the_run_of_this_generation_s_is_not_carried() {
    let other = format!("{OTHER} an earlier run's error");
    let ours = OURS.to_string();
    let ours_and_space = format!("{OURS} ");
    let cut_short = [Some(ours.as_str()), Some(&ours[..10]), Some(ours_and_space.as_str())];
    let not_kept = [Some(other.as_str()), Some(""), None, Some("an earlier run's error")];
    for kept in not_kept.into_iter().chain(cut_short) {
        let events = Events::default();
        let looks = vec![Look {
            held: false,
            content: file(None, Some(me())),
        }];
        let held: Kept = Ok(kept.map(|text| &*text.to_owned().leak()));
        let outcome = own_wait_kept(NO_BOUND, looks, &[], true, held, &events).unwrap();
        assert!(
            matches!(
                outcome,
                WaitOutcome::Ended {
                    error: KeptError::Nothing
                }
            ),
            "{kept:?}: {outcome:?}"
        );
    }
}

/// An error file that cannot be read does not undo what the hold decided: the end stands, and carries the failure.
#[test]
fn an_error_file_that_cannot_be_read_is_carried_by_the_end_it_does_not_change() {
    let events = Events::default();
    let looks = vec![Look {
        held: false,
        content: file(None, Some(me())),
    }];
    let outcome = own_wait_kept(NO_BOUND, looks, &[], false, Err("access denied"), &events).unwrap();
    let WaitOutcome::EndedWithoutReport {
        error: KeptError::Unreadable(e),
    } = outcome
    else {
        panic!("{outcome:?}");
    };
    assert_eq!(format!("{e:#}"), "access denied");
}

/// The bound is for a run that never takes the ticket, not for one that holds the lock or has taken it: a zero
/// bound does not cut the wait for a run that is under way.
#[test]
fn a_run_under_way_is_waited_for_whatever_the_bound() {
    let events = Events::default();
    let looks = vec![Look {
        held: true,
        content: file(None, Some(me())),
    }];
    let outcome = own_wait(Duration::ZERO, looks, &[4242], true, &events).unwrap();
    assert!(matches!(outcome, WaitOutcome::Ended { .. }), "{outcome:?}");
}

#[test]
fn an_untaken_ticket_is_looked_at_again_with_no_count_of_looks() {
    let events = Events::default();
    let mut looks: Vec<Look> = (0..1000)
        .map(|_| Look {
            held: false,
            content: file(Some(OURS), None),
        })
        .collect();
    looks.push(Look {
        held: false,
        content: file(None, Some(me())),
    });
    let outcome = own_wait(NO_BOUND, looks, &[], true, &events).unwrap();
    assert!(matches!(outcome, WaitOutcome::Ended { .. }), "{outcome:?}");
    let events = events.into_inner();
    assert_eq!(events.iter().filter(|e| *e == "pause").count(), 1000);
    assert!(
        events.windows(2).all(|pair| pair[1] != "pause" || pair[0] == "unlock"),
        "the lock is let go of before each pause: {events:?}"
    );
}

/// The bound is counted from the start of the wait, not from each look: on a clock that moves a second each time it is
/// read, looks that together pass a bound of 3 s end in the withdrawal at the third look.
#[test]
fn looks_that_together_pass_the_bound_end_in_the_withdrawal() {
    let events = Events::default();
    let looks = (0..3)
        .map(|_| Look {
            held: false,
            content: file(Some(OURS), None),
        })
        .collect();
    let script = Script::new(&events, looks);
    let start = Instant::now();
    let reads = Cell::new(0);
    let outcome = wait_for_step(
        OURS,
        Duration::from_secs(3),
        || {
            reads.set(reads.get() + 1);
            start + Duration::from_secs(reads.get())
        },
        |on_wait| script.lock(on_wait),
        gone(&events, &[]),
        || panic!("no run took the ticket"),
        || log(&events, "pause"),
    )
    .unwrap();
    script.assert_read_to_its_end();
    assert!(
        matches!(outcome, WaitOutcome::Withdrawn { bound, .. } if bound == Duration::from_secs(3)),
        "{outcome:?}"
    );
    assert_eq!(events.into_inner().iter().filter(|e| *e == "pause").count(), 2);
}

/// After `install` wrote its ticket, a file with neither the ticket nor a record cannot be: a run that takes the ticket
/// records itself in the same write. It is an error, never an end, and no report is read.
#[test]
fn a_look_that_finds_neither_ticket_nor_record_is_an_error_and_never_an_end() {
    let events = Events::default();
    let looks = vec![Look {
        held: false,
        content: file(None, None),
    }];
    let result = own_wait(NO_BOUND, looks, &[], true, &events);
    assert!(matches!(result, Err(WaitError::Held { .. })), "{result:?}");
    assert_eq!(events.into_inner(), ["lock", "read", "read error", "unlock"]);
}

/// Without the lock the error file is not read: the failure carries no kept error.
#[test]
fn a_lock_that_cannot_be_taken_is_an_error_and_never_an_end() {
    let result = wait_for_step::<Held>(
        OURS,
        NO_BOUND,
        Instant::now,
        |_| anyhow::bail!("access denied"),
        |_, _| panic!("no process is waited for without the file"),
        || panic!("no report is read without the file"),
        || panic!("nothing is paused for"),
    );
    let Err(WaitError::Lock(e)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(format!("{e:#}"), "access denied");
}

#[test]
fn a_recorded_process_whose_wait_fails_is_an_error_and_the_ticket_is_not_decided() {
    let events = Events::default();
    let result = wait_for_step(
        OURS,
        Duration::ZERO,
        Instant::now,
        |_| Ok(Held::of(&events, file(Some(OURS), Some(earlier())))),
        |_, _| anyhow::bail!("access denied"),
        || panic!("no report is read"),
        || panic!("nothing is paused for"),
    );
    assert!(matches!(result, Err(WaitError::Held { .. })), "{result:?}");
    assert_eq!(
        events.into_inner(),
        ["read", "read error", "unlock"],
        "nothing is written"
    );
}

/// A wait that fails holding the lock reads, in that hold, the error the run of its generation kept, and its failure
/// carries it: `install` quotes it after saying the task may still run. Each row is where the wait fails.
#[test]
fn a_wait_that_fails_holding_the_lock_carries_the_error_the_run_of_its_generation_kept() {
    #[derive(PartialEq)]
    enum At {
        Read,
        Gone,
        Taken,
        Report,
        Withdraw,
    }
    let rows = [
        (At::Read, file(Some(OURS), Some(earlier())), "access denied"),
        (
            At::Gone,
            file(Some(OURS), Some(earlier())),
            "the recorded process cannot be waited for",
        ),
        (
            At::Taken,
            file(None, None),
            "the step file holds neither the ticket this install wrote nor the record of a run that took it",
        ),
        (At::Report, file(None, Some(me())), "the report cannot be looked at"),
        (At::Withdraw, file(Some(OURS), Some(earlier())), "disk full"),
    ];
    let kept: Kept = Ok(Some(format!("{OURS} the report cannot be created").leak()));
    for (at, content, cause) in rows {
        let events = Events::default();
        let result = wait_for_step(
            OURS,
            Duration::ZERO,
            Instant::now,
            |_| {
                let mut held = Held::of(&events, content);
                held.kept = kept;
                held.read = if at == At::Read { Err(cause) } else { Ok(()) };
                held.write = if at == At::Withdraw { Err(cause) } else { Ok(()) };
                Ok(held)
            },
            |_, _| if at == At::Gone { Err(fails(cause)) } else { Ok(()) },
            || if at == At::Report { Err(fails(cause)) } else { Ok(true) },
            || panic!("nothing is paused for"),
        );
        let Err(WaitError::Held { cause: e, error }) = result else {
            panic!("{cause}: {result:?}");
        };
        assert_eq!(format!("{e:#}"), cause);
        assert_eq!(quoted_of(&error), Some("the report cannot be created"), "{cause}");
        let events = events.into_inner();
        assert_eq!(
            events.iter().rev().nth(1).map(String::as_str),
            Some("read error"),
            "{cause}: {events:?}"
        );
    }
}

// the wait for an earlier install's run =====

fn earlier_wait(look: Look, running: &[u32], events: &Events) -> anyhow::Result<()> {
    let script = Script::new(events, vec![look]);
    let result = wait_for_earlier_step(|on_wait| script.lock(on_wait), gone(events, running), &mut || {
        log(events, "waiting")
    });
    script.assert_read_to_its_end();
    result
}

/// A run that holds the lock is waited for, then its process; the wait is said once. A ticket is withdrawn, so a
/// run that begins after this wait changes nothing.
#[test]
fn an_earlier_run_under_way_is_said_once_and_waited_for_and_a_ticket_is_withdrawn() {
    let events = Events::default();
    let look = Look {
        held: true,
        content: file(Some(OTHER), Some(earlier())),
    };
    earlier_wait(look, &[1111], &events).unwrap();
    assert_eq!(
        events.into_inner(),
        [
            "lock held",
            "waiting",
            "lock",
            "read",
            "gone? 1111",
            "waited for 1111",
            "write ticket none, record 1111",
            "unlock",
        ]
    );
}

/// The process of the last run outlives its hold of the lock by its exit, and runs the installed exe until then.
#[test]
fn the_process_of_the_last_run_is_waited_for_after_it_let_go_of_the_lock() {
    let events = Events::default();
    let look = Look {
        held: false,
        content: file(None, Some(earlier())),
    };
    earlier_wait(look, &[1111], &events).unwrap();
    assert_eq!(
        events.into_inner(),
        ["lock", "read", "gone? 1111", "waiting", "waited for 1111", "unlock"]
    );
}

#[test]
fn with_no_run_left_nothing_is_said_or_written() {
    for record in [None, Some(earlier())] {
        let events = Events::default();
        let look = Look {
            held: false,
            content: file(None, record),
        };
        earlier_wait(look, &[], &events).unwrap();
        let events = events.into_inner();
        assert!(!events.contains(&"waiting".to_owned()), "{events:?}");
        assert!(!events.iter().any(|e| e.starts_with("write")), "{events:?}");
    }
}

/// The ticket of an `install` that was ended between registering the task and its run's turn: the run, when it
/// begins, finds no ticket.
#[test]
fn an_untaken_ticket_of_an_ended_install_is_withdrawn() {
    let events = Events::default();
    let look = Look {
        held: false,
        content: file(Some(OTHER), None),
    };
    earlier_wait(look, &[], &events).unwrap();
    assert_eq!(
        events.into_inner(),
        ["lock", "read", "write ticket none, record none", "unlock"]
    );
}
