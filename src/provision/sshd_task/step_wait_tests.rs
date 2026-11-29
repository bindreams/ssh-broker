//! Host tests for the wait for a run of the sshd step, over a script of what the machine shows: whether the report
//! is there and which processes of the step are live. The real report and processes are reached by
//! `tests/sshd_config_windows.rs`, which CI runs.
use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;

/// Longer than any test takes: a bound that does not expire.
const NO_BOUND: Duration = Duration::from_secs(3600);

/// What one read finds: whether the report is there, and the pids of the step's live processes.
#[derive(Debug, Clone)]
struct Seen {
    report: bool,
    processes: Vec<u32>,
}

/// The task has not launched the step: no report, no process.
const NOTHING: Seen = Seen {
    report: false,
    processes: Vec::new(),
};

/// The step's process `pid` runs and has not created the report yet.
fn starting(pid: u32) -> Seen {
    Seen {
        report: false,
        processes: vec![pid],
    }
}

/// The step's process `pid` runs and has created the report.
fn writing(pid: u32) -> Seen {
    Seen {
        report: true,
        processes: vec![pid],
    }
}

/// The step has written its report and its process has exited.
const DONE: Seen = Seen {
    report: true,
    processes: Vec::new(),
};

/// Each state for both reads of one look: what the machine shows does not change within it.
fn looks(states: &[Seen]) -> Vec<Seen> {
    states.iter().flat_map(|seen| [seen.clone(), seen.clone()]).collect()
}

/// The wait over `reads`: every read, of the report or of the processes, takes the next state (the last one
/// repeats), so a test can make the machine change between the two reads of a look. The events are the calls, in
/// order.
fn run_wait(bound: Duration, reads: Vec<Seen>, events: &RefCell<Vec<String>>) -> anyhow::Result<WaitOutcome> {
    let log = |e: &str| events.borrow_mut().push(e.to_owned());
    let reads = RefCell::new(VecDeque::from(reads));
    let next = || {
        let mut reads = reads.borrow_mut();
        if reads.len() > 1 {
            reads.pop_front().unwrap()
        } else {
            reads.front().cloned().expect("the script states at least one read")
        }
    };
    wait_for_step(
        bound,
        || {
            let report = next().report;
            log(if report { "report present" } else { "report absent" });
            Ok(report)
        },
        || {
            let processes = next().processes;
            log(&format!("scan {processes:?}"));
            Ok(processes)
        },
        |pids| {
            log(&format!("wait {pids:?}"));
            Ok(())
        },
        || log("pause"),
        &mut || log("waiting"),
    )
}

#[test]
fn a_step_that_has_not_started_then_runs_then_reports_has_not_ended_until_its_process_has_exited() {
    // The look right after the task was started finds nothing: the Task Scheduler lists a run, and creates its
    // process, only after `Run` has returned.
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(NO_BOUND, looks(&[NOTHING, starting(7), DONE]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        [
            "report absent",
            "scan []",
            "waiting",
            "pause",
            "report absent",
            "scan [7]",
            "wait [7]",
            "report present",
            "scan []",
        ]
    );
}

#[test]
fn a_report_with_no_process_of_the_step_is_the_end_and_nothing_is_waited_for() {
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(Duration::ZERO, looks(&[DONE]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(events.into_inner(), ["report present", "scan []"]);
}

#[test]
fn a_report_whose_step_still_runs_is_not_the_end_until_its_process_has_exited() {
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(NO_BOUND, looks(&[writing(7), DONE]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        [
            "report present",
            "scan [7]",
            "waiting",
            "wait [7]",
            "report present",
            "scan []"
        ]
    );
}

#[test]
fn no_report_and_no_process_for_the_whole_bound_is_never_launched_and_not_an_end() {
    // With a zero bound the first look that finds neither is past it. The expiry is the failure bound of an
    // external event that may never come, and says nothing of what the task does afterwards.
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(Duration::ZERO, looks(&[NOTHING]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::NeverLaunched { bound: Duration::ZERO });
    assert_eq!(events.into_inner(), ["report absent", "scan []", "waiting"]);
}

#[test]
fn a_process_that_starts_between_the_read_of_the_report_and_the_scan_is_waited_for() {
    // The step's process starts and creates the report between the two reads of the first look. Read in this
    // order, the look finds a process to wait for; read the other way round it would find no process and then a
    // report, and end while the step runs.
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(NO_BOUND, vec![NOTHING, writing(7), DONE], &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        [
            "report absent",
            "scan [7]",
            "waiting",
            "wait [7]",
            "report present",
            "scan []"
        ]
    );
}

#[test]
fn a_step_that_has_not_started_is_looked_at_again_with_no_count_of_looks() {
    let events = RefCell::new(Vec::new());
    let mut states: Vec<Seen> = (0..1000).map(|_| NOTHING).collect();
    states.push(starting(7));
    states.push(DONE);
    let outcome = run_wait(NO_BOUND, looks(&states), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    let events = events.into_inner();
    assert_eq!(events.iter().filter(|e| *e == "pause").count(), 1000);
    assert_eq!(
        &events[events.len() - 5..],
        ["report absent", "scan [7]", "wait [7]", "report present", "scan []"]
    );
}

#[test]
fn a_running_step_is_waited_for_with_no_bound_however_long_the_bound_is_past() {
    // The bound is for a step that never launches, not for one that runs: a zero bound does not cut the wait for
    // its process.
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(Duration::ZERO, looks(&[starting(7), DONE]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
}

/// A process of the step that exits before it has created the report (it could not create it, or it was ended)
/// leaves no report: that is not an end, and the bound runs again from the next look.
#[test]
fn a_step_whose_process_exited_without_a_report_has_not_ended() {
    let events = RefCell::new(Vec::new());
    let outcome = run_wait(Duration::ZERO, looks(&[starting(7), NOTHING]), &events).unwrap();
    assert_eq!(outcome, WaitOutcome::NeverLaunched { bound: Duration::ZERO });
    assert_eq!(
        events.into_inner(),
        [
            "report absent",
            "scan [7]",
            "waiting",
            "wait [7]",
            "report absent",
            "scan []"
        ]
    );
}

#[test]
fn a_wait_that_fails_is_an_error_and_is_not_looked_past() {
    let mut looked = 0;
    let result = wait_for_step(
        NO_BOUND,
        || {
            looked += 1;
            Ok(false)
        },
        || Ok(vec![7]),
        |_| anyhow::bail!("the wait failed"),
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
        || -> anyhow::Result<Vec<u32>> { panic!("no scan follows a report that cannot be told") },
        |_| panic!("nothing is waited for"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
}

#[test]
fn a_scan_that_fails_is_an_error_and_never_an_end() {
    let result = wait_for_step(
        NO_BOUND,
        || Ok(true),
        || -> anyhow::Result<Vec<u32>> { anyhow::bail!("a process of the step cannot be read") },
        |_| panic!("nothing is waited for"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
}
