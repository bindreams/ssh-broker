//! Host tests for the wait for a run of the sshd step, over a script of what the machine shows: whether there is a
//! record of the step's process, whether that process runs, and whether the report is there. The real record,
//! process and report are reached by `tests/sshd_config_windows.rs`, which CI runs.
use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::time::UNIX_EPOCH;

/// Longer than any test takes: a bound that does not expire.
const NO_BOUND: Duration = Duration::from_secs(3600);

/// The step's process the record names.
const STEP: StepProcess = StepProcess {
    pid: 4242,
    started: UNIX_EPOCH,
};

/// What the process the record names is when the wait looks at it.
#[derive(Debug, Clone, Copy)]
enum Process {
    /// It runs; the wait for it returns when it has exited.
    Running,
    /// It has exited, or the pid names a process created at another time.
    Gone,
}

/// What the machine shows: the looks at the record (`None`: no record) until one finds it, what the process it
/// names is, and whether the report is there once that process is gone.
struct Script {
    records: Vec<Option<StepProcess>>,
    process: Process,
    report: bool,
}

/// The wait over `script`. A look past the script fails the test, and so does a script not read to its end. The
/// events are the calls, in order.
fn run_wait(bound: Duration, script: Script, events: &RefCell<Vec<String>>) -> anyhow::Result<WaitOutcome> {
    let log = |e: &str| events.borrow_mut().push(e.to_owned());
    let records = RefCell::new(VecDeque::from(script.records));
    let outcome = wait_for_step(
        bound,
        || {
            let record = records
                .borrow_mut()
                .pop_front()
                .expect("the wait looked past the script");
            log(if record.is_some() {
                "record present"
            } else {
                "record absent"
            });
            Ok(record)
        },
        |process, running| {
            assert_eq!(*process, STEP, "the process waited for is the one the record names");
            match script.process {
                Process::Running => {
                    log("process running");
                    running();
                    log("process exited");
                }
                Process::Gone => log("process gone"),
            }
            Ok(())
        },
        || {
            log(if script.report {
                "report present"
            } else {
                "report absent"
            });
            Ok(script.report)
        },
        || log("pause"),
        &mut || log("waiting"),
    );
    assert!(
        records.borrow().is_empty(),
        "the script was not read to its end: {:?}",
        records.borrow()
    );
    outcome
}

#[test]
fn a_step_that_has_not_started_then_runs_has_ended_once_its_process_has_exited_and_its_report_is_read_after() {
    // The look right after the task was started finds no record: the Task Scheduler creates the run's process only
    // after `Run` has returned.
    let events = RefCell::new(Vec::new());
    let script = Script {
        records: vec![None, Some(STEP)],
        process: Process::Running,
        report: true,
    };
    let outcome = run_wait(NO_BOUND, script, &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        [
            "record absent",
            "waiting",
            "pause",
            "record present",
            "process running",
            "process exited",
            "report present",
        ]
    );
}

#[test]
fn a_recorded_process_that_is_gone_with_its_report_there_is_the_end_and_nothing_is_waited_for() {
    let events = RefCell::new(Vec::new());
    let script = Script {
        records: vec![Some(STEP)],
        process: Process::Gone,
        report: true,
    };
    let outcome = run_wait(Duration::ZERO, script, &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        ["record present", "process gone", "report present"]
    );
}

/// A process of the step that is gone with no report (it could not create it, or it was ended) has run and
/// ended, and the step runs only once the report is there: the wait says so at once, not after the bound.
#[test]
fn a_recorded_process_that_is_gone_with_no_report_has_ended_without_one_at_once() {
    let events = RefCell::new(Vec::new());
    let script = Script {
        records: vec![Some(STEP)],
        process: Process::Running,
        report: false,
    };
    let outcome = run_wait(Duration::ZERO, script, &events).unwrap();
    assert_eq!(outcome, WaitOutcome::EndedWithoutReport);
    assert_eq!(
        events.into_inner(),
        [
            "record present",
            "process running",
            "waiting",
            "process exited",
            "report absent"
        ]
    );
}

#[test]
fn no_record_for_the_whole_bound_is_nothing_seen_and_not_an_end() {
    // With a zero bound the first look that finds no record is past it. The expiry is the failure bound of an
    // external event that may never come, and says nothing of what the task does afterwards.
    let events = RefCell::new(Vec::new());
    let script = Script {
        records: vec![None],
        process: Process::Gone,
        report: true,
    };
    let outcome = run_wait(Duration::ZERO, script, &events).unwrap();
    assert_eq!(outcome, WaitOutcome::NothingSeen { bound: Duration::ZERO });
    assert_eq!(
        events.into_inner(),
        ["record absent", "waiting"],
        "neither the process nor the report is looked at without a record"
    );
}

#[test]
fn a_step_that_has_not_started_is_looked_at_again_with_no_count_of_looks() {
    let events = RefCell::new(Vec::new());
    let mut records = vec![None; 1000];
    records.push(Some(STEP));
    let script = Script {
        records,
        process: Process::Running,
        report: true,
    };
    let outcome = run_wait(NO_BOUND, script, &events).unwrap();
    assert_eq!(outcome, WaitOutcome::Ended);
    let events = events.into_inner();
    assert_eq!(events.iter().filter(|e| *e == "pause").count(), 1000);
    assert_eq!(events.iter().filter(|e| *e == "waiting").count(), 1, "said once");
}

#[test]
fn a_running_step_is_waited_for_with_no_bound_however_long_the_bound_is_past() {
    // The bound is for a step that never launches, not for one that runs: a zero bound does not cut the wait for
    // its process.
    let events = RefCell::new(Vec::new());
    let script = Script {
        records: vec![Some(STEP)],
        process: Process::Running,
        report: true,
    };
    assert_eq!(run_wait(Duration::ZERO, script, &events).unwrap(), WaitOutcome::Ended);
}

#[test]
fn a_record_that_cannot_be_read_is_an_error_and_is_not_looked_past() {
    let result = wait_for_step(
        NO_BOUND,
        || anyhow::bail!("access denied"),
        |_, _| panic!("no process is waited for without a record"),
        || panic!("no report is read without a record"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
}

#[test]
fn a_wait_for_the_process_that_fails_is_an_error_and_the_report_is_not_read() {
    let result = wait_for_step(
        NO_BOUND,
        || Ok(Some(STEP)),
        |_, _| anyhow::bail!("open process 4242"),
        || panic!("no report is read before the process is gone"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
}

#[test]
fn a_report_whose_presence_cannot_be_told_is_an_error_and_never_an_end() {
    let result = wait_for_step(
        NO_BOUND,
        || Ok(Some(STEP)),
        |_, _| Ok(()),
        || anyhow::bail!("access denied"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
}
