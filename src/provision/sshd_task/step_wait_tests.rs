//! Host tests for the wait for a run of the sshd step, over a script of what the machine shows: whether the report
//! is there and whether a process of the step holds the step's lock. The real report and lock are reached by
//! `tests/sshd_config_windows.rs`, which CI runs.
use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;

/// Longer than any test takes: a bound that does not expire.
const NO_BOUND: Duration = Duration::from_secs(3600);

/// What one read finds: whether the report is there, and whether the step's lock is held.
#[derive(Debug, Clone, Copy)]
struct Seen {
    report: bool,
    held: bool,
}

/// The task has not launched the step: no report, the lock free.
const NOTHING: Seen = Seen {
    report: false,
    held: false,
};

/// The step's process holds the lock and has not created the report yet.
const STARTING: Seen = Seen {
    report: false,
    held: true,
};

/// The step's process holds the lock and has created the report.
const WRITING: Seen = Seen {
    report: true,
    held: true,
};

/// The step has written its report and its process has let go of the lock.
const DONE: Seen = Seen {
    report: true,
    held: false,
};

/// Each state for both reads of one look: what the machine shows does not change within it.
fn looks(states: &[Seen]) -> Vec<Seen> {
    states.iter().flat_map(|seen| [*seen, *seen]).collect()
}

/// The wait over `reads`: every read, of the report or of the lock, takes the next state, so a test can make the
/// machine change between the two reads of a look. A read past the script fails the test. The events are the
/// calls, in order; a held lock is waited for until it is free, which the next read then shows.
fn run_wait(bound: Duration, reads: Vec<Seen>, events: &RefCell<Vec<String>>) -> anyhow::Result<WaitOutcome> {
    let log = |e: &str| events.borrow_mut().push(e.to_owned());
    let reads = RefCell::new(VecDeque::from(reads));
    let next = || reads.borrow_mut().pop_front().expect("the wait read past the script");
    let outcome = wait_for_step(
        bound,
        || {
            let report = next().report;
            log(if report { "report present" } else { "report absent" });
            Ok(report)
        },
        |on_held| {
            if next().held {
                log("lock held");
                on_held();
                log("lock waited for");
            } else {
                log("lock free");
            }
            Ok(())
        },
        || log("pause"),
        &mut || log("waiting"),
    );
    assert!(
        reads.borrow().is_empty(),
        "the script was not read to its end: {:?}",
        reads.borrow()
    );
    outcome
}

#[test]
fn a_step_that_has_not_started_then_runs_then_reports_has_not_ended_until_it_lets_go_of_its_lock() {
    // The look right after the task was started finds nothing: the Task Scheduler lists a run, and creates its
    // process, only after `Run` has returned.
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(NO_BOUND, looks(&[NOTHING, STARTING, DONE]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        [
            "report absent",
            "lock free",
            "waiting",
            "pause",
            "report absent",
            "lock held",
            "lock waited for",
            "report present",
            "lock free",
        ]
    );
}

#[test]
fn a_report_with_the_lock_free_is_the_end_and_nothing_is_waited_for() {
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(Duration::ZERO, looks(&[DONE]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(events.into_inner(), ["report present", "lock free"]);
}

#[test]
fn a_report_whose_step_still_holds_the_lock_is_the_end_once_the_lock_is_free() {
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(NO_BOUND, looks(&[WRITING]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        ["report present", "lock held", "waiting", "lock waited for"]
    );
}

#[test]
fn no_report_and_a_free_lock_for_the_whole_bound_is_nothing_seen_and_not_an_end() {
    // With a zero bound the first look that finds neither is past it. The expiry is the failure bound of an
    // external event that may never come, and says nothing of what the task does afterwards.
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(Duration::ZERO, looks(&[NOTHING]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::NothingSeen { bound: Duration::ZERO });
    assert_eq!(events.into_inner(), ["report absent", "lock free", "waiting"]);
}

#[test]
fn a_step_that_takes_the_lock_between_the_read_of_the_report_and_the_try_of_the_lock_is_waited_for() {
    // The step's process takes the lock and creates the report between the two reads of the first look. Read in
    // this order, the look finds the lock held and waits for it; read the other way round it would find the lock
    // free and then a report, and end while the step runs.
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(NO_BOUND, vec![NOTHING, WRITING, DONE, DONE], &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        [
            "report absent",
            "lock held",
            "waiting",
            "lock waited for",
            "report present",
            "lock free",
        ]
    );
}

#[test]
fn a_step_that_has_not_started_is_looked_at_again_with_no_count_of_looks() {
    let events = RefCell::new(Vec::new());
    let mut states = vec![NOTHING; 1000];
    states.extend([STARTING, DONE]);
    let outcome = run_wait(NO_BOUND, looks(&states), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    let events = events.into_inner();
    assert_eq!(events.iter().filter(|e| *e == "pause").count(), 1000);
    assert_eq!(
        &events[events.len() - 5..],
        [
            "report absent",
            "lock held",
            "lock waited for",
            "report present",
            "lock free"
        ]
    );
}

#[test]
fn a_running_step_is_waited_for_with_no_bound_however_long_the_bound_is_past() {
    // The bound is for a step that never launches, not for one that runs: a zero bound does not cut the wait for
    // its lock.
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(Duration::ZERO, looks(&[STARTING, DONE]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
}

/// A process of the step that lets go of its lock before it has created the report (it could not create it, or
/// it was ended) has run and ended, and the step runs only once the report is there: the wait says so at once, not
/// after the bound.
#[test]
fn a_step_seen_holding_its_lock_that_let_go_with_no_report_has_ended_without_one_at_once() {
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(Duration::ZERO, looks(&[STARTING, NOTHING]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::EndedWithoutReport);
    assert_eq!(
        events.into_inner(),
        [
            "report absent",
            "lock held",
            "waiting",
            "lock waited for",
            "report absent",
            "lock free",
        ]
    );
}

#[test]
fn a_step_seen_after_looks_that_found_nothing_and_gone_with_no_report_has_ended_without_one() {
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(NO_BOUND, looks(&[NOTHING, STARTING, NOTHING]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::EndedWithoutReport);
    assert_eq!(events.into_inner().iter().filter(|e| *e == "pause").count(), 1);
}

#[test]
fn a_lock_that_cannot_be_tried_is_an_error_and_is_not_looked_past() {
    let mut looked = 0;
    let result = wait_for_step(
        NO_BOUND,
        || {
            looked += 1;
            Ok(false)
        },
        |_| anyhow::bail!("the lock file cannot be opened"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
    assert_eq!(looked, 1);
}

#[test]
fn a_report_whose_presence_cannot_be_told_is_an_error_and_never_an_end() {
    let result = wait_for_step(
        NO_BOUND,
        || anyhow::bail!("access denied"),
        |_| panic!("no lock is tried after a report that cannot be told"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
}

#[test]
fn a_lock_that_fails_after_a_report_is_an_error_and_never_an_end() {
    let result = wait_for_step(
        NO_BOUND,
        || Ok(true),
        |_| anyhow::bail!("the wait for the lock failed"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
}
