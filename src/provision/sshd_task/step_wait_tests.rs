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

/// One hold of the lock: its read answers `content`, its write answers `write`; both are logged, and so is the
/// release. A write is kept in `written`, when there is one, for the test to hand on.
struct Held<'a> {
    events: &'a Events,
    content: StepFile,
    write: Result<(), &'static str>,
    written: Option<&'a Cell<Option<StepFile>>>,
}

impl<'a> Held<'a> {
    fn of(events: &'a Events, content: StepFile) -> Held<'a> {
        Held {
            events,
            content,
            write: Ok(()),
            written: None,
        }
    }
}

impl HeldStepFile for Held<'_> {
    fn read(&mut self) -> anyhow::Result<StepFile> {
        log(self.events, "read");
        Ok(self.content)
    }

    fn write(&mut self, file: &StepFile) -> anyhow::Result<()> {
        log(self.events, &describe(file));
        if let Some(written) = self.written {
            written.set(Some(*file));
        }
        self.write.map_err(|cause| anyhow::anyhow!("{cause}"))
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

/// The lock over `looks`, one per call; a call past them fails the test, and so does a look not taken.
struct Script<'a> {
    events: &'a Events,
    looks: RefCell<VecDeque<Look>>,
}

impl<'a> Script<'a> {
    fn new(events: &'a Events, looks: Vec<Look>) -> Script<'a> {
        Script {
            events,
            looks: RefCell::new(looks.into()),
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
        Ok(Held::of(self.events, look.content))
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
        me(),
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
            me(),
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
            Ok(Some(Held {
                written: Some(&written),
                ..Held::of(&events, file(None, Some(earlier())))
            }))
        },
        OURS,
        me(),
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
        me(),
        |_, _| panic!("no process is waited for without the file"),
        || panic!("no step is run without the file"),
    )
    .unwrap();
}

/// The step runs only once the run is recorded: otherwise `install` would not wait for its process.
#[test]
fn a_run_that_cannot_record_itself_does_no_step() {
    let events = Events::default();
    let result = take_turn(
        || {
            Ok(Some(Held {
                write: Err("disk full"),
                ..Held::of(&events, file(Some(OURS), None))
            }))
        },
        OURS,
        me(),
        gone(&events, &[]),
        || panic!("no step is run without the record"),
    );
    assert!(result.is_err());
}

/// A recorded process that cannot be waited for may still hold the exe: the run does not replace its record, and so
/// does no step.
#[test]
fn a_run_whose_recorded_process_cannot_be_waited_for_writes_nothing_and_does_no_step() {
    let events = Events::default();
    let result = take_turn(
        || Ok(Some(Held::of(&events, file(Some(OURS), Some(earlier()))))),
        OURS,
        me(),
        |_, _| anyhow::bail!("access denied"),
        || panic!("no step is run before the recorded process is gone"),
    );
    assert!(result.is_err());
    assert_eq!(events.into_inner(), ["read", "unlock"], "nothing is written");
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
    let outcome = withdraw_ticket(Held::of(&events, file(Some(OURS), Some(earlier())))).unwrap();
    assert_eq!(outcome, WithdrawOutcome::Withdrawn);
    assert_eq!(
        events.into_inner(),
        ["read", "write ticket none, record 1111", "unlock"]
    );
}

/// A run took the ticket before the withdrawal got the lock: it did the step, and nothing is written.
#[test]
fn a_ticket_a_run_has_taken_is_not_withdrawn() {
    let events = Events::default();
    let outcome = withdraw_ticket(Held::of(&events, file(None, Some(me())))).unwrap();
    assert_eq!(outcome, WithdrawOutcome::Taken);
    assert_eq!(events.into_inner(), ["read", "unlock"]);
}

/// After `install` wrote its ticket, a file with neither the ticket nor a record cannot be: a run that takes the ticket
/// records itself in the same write. It is an error, never a taken ticket.
#[test]
fn a_withdrawal_that_finds_neither_ticket_nor_record_is_an_error() {
    let events = Events::default();
    let result = withdraw_ticket(Held::of(&events, file(None, None)));
    assert!(result.is_err(), "{result:?}");
    assert_eq!(events.into_inner(), ["read", "unlock"], "nothing is written");
}

// install's own wait =====

fn own_wait(
    bound: Duration,
    looks: Vec<Look>,
    running: &[u32],
    report: bool,
    events: &Events,
) -> anyhow::Result<WaitOutcome> {
    let script = Script::new(events, looks);
    let outcome = wait_for_step(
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
    assert_eq!(
        own_wait(NO_BOUND, looks, &[4242], true, &events).unwrap(),
        WaitOutcome::Ended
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
    assert_eq!(
        own_wait(Duration::ZERO, looks, &[], false, &events).unwrap(),
        WaitOutcome::EndedWithoutReport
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
    assert_eq!(
        own_wait(Duration::ZERO, looks, &[], true, &events).unwrap(),
        WaitOutcome::Withdrawn { bound: Duration::ZERO }
    );
    assert_eq!(
        events.into_inner(),
        ["lock", "read", "gone? 1111", "write ticket none, record 1111", "unlock"]
    );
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
    assert_eq!(
        own_wait(Duration::ZERO, looks, &[4242], true, &events).unwrap(),
        WaitOutcome::Ended
    );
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
    assert_eq!(
        own_wait(NO_BOUND, looks, &[], true, &events).unwrap(),
        WaitOutcome::Ended
    );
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
    assert_eq!(
        outcome,
        WaitOutcome::Withdrawn {
            bound: Duration::from_secs(3)
        }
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
    assert!(result.is_err(), "{result:?}");
    assert_eq!(events.into_inner(), ["lock", "read", "unlock"]);
}

#[test]
fn a_lock_that_cannot_be_taken_is_an_error_and_never_an_end() {
    let result = wait_for_step::<Held>(
        NO_BOUND,
        Instant::now,
        |_| anyhow::bail!("access denied"),
        |_, _| panic!("no process is waited for without the file"),
        || panic!("no report is read without the file"),
        || panic!("nothing is paused for"),
    );
    assert!(result.is_err());
}

#[test]
fn a_recorded_process_whose_wait_fails_is_an_error_and_the_ticket_is_not_decided() {
    let events = Events::default();
    let result = wait_for_step(
        Duration::ZERO,
        Instant::now,
        |_| Ok(Held::of(&events, file(Some(OURS), Some(earlier())))),
        |_, _| anyhow::bail!("access denied"),
        || panic!("no report is read"),
        || panic!("nothing is paused for"),
    );
    assert!(result.is_err());
    assert_eq!(events.into_inner(), ["read", "unlock"], "nothing is written");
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
