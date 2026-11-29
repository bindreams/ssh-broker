//! Host tests for the wait for a run of the sshd step, over a script of what the Task Scheduler says of the task
//! at each look and whether the report is there. The real task is reached by `tests/sshd_config_windows.rs`, which
//! CI runs.
use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;

/// Longer than any test takes: a bound that does not expire.
const NO_BOUND: Duration = Duration::from_secs(3600);

/// `LastTaskResult` of a run whose action's exe is missing (`ERROR_FILE_NOT_FOUND`).
const EXE_MISSING: u32 = 0x8007_0002;

/// What the task reads at each look (`None`: not registered), and whether the report is there when it is read.
struct Script {
    looks: Vec<Option<RunState>>,
    report: bool,
}

/// The wait over `script`. A look past the script fails the test, and so does a script not read to its end. The
/// events are the calls, in order.
fn run_wait(bound: Duration, script: Script, events: &RefCell<Vec<String>>) -> anyhow::Result<WaitOutcome> {
    let log = |e: &str| events.borrow_mut().push(e.to_owned());
    let looks = RefCell::new(VecDeque::from(script.looks));
    let outcome = wait_for_step(
        bound,
        || {
            let look = looks.borrow_mut().pop_front().expect("the wait looked past the script");
            log(match look {
                None => "not registered",
                Some(RunState::Queued) => "queued",
                Some(RunState::Running) => "running",
                Some(RunState::Ready { .. }) => "ready",
                Some(RunState::Disabled) => "disabled",
                Some(RunState::Unknown) => "unknown",
            });
            Ok(look)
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
        looks.borrow().is_empty(),
        "the script was not read to its end: {:?}",
        looks.borrow()
    );
    outcome
}

#[test]
fn a_running_run_has_ended_once_the_task_reads_ready_and_its_report_is_read_after() {
    let events = RefCell::new(Vec::new());
    let script = Script {
        looks: vec![Some(RunState::Running), Some(RunState::Ready { last_result: 0 })],
        report: true,
    };
    assert_eq!(run_wait(NO_BOUND, script, &events).unwrap(), WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        ["running", "waiting", "pause", "ready", "report present"]
    );
}

/// The Task Scheduler marks the run running before `Run` returns, and ready only after its process has exited:
/// a task that reads ready with no report right after `Run` (its exe is missing) has ended without it, at once.
#[test]
fn a_task_that_reads_ready_with_no_report_right_after_run_has_ended_without_it_at_once() {
    let events = RefCell::new(Vec::new());
    let script = Script {
        looks: vec![Some(RunState::Ready {
            last_result: EXE_MISSING,
        })],
        report: false,
    };
    assert_eq!(
        run_wait(Duration::ZERO, script, &events).unwrap(),
        WaitOutcome::EndedWithoutReport {
            last_result: EXE_MISSING
        }
    );
    assert_eq!(events.into_inner(), ["ready", "report absent"]);
}

#[test]
fn a_task_that_reads_ready_with_its_report_there_has_ended_and_nothing_is_waited_for() {
    let events = RefCell::new(Vec::new());
    let script = Script {
        looks: vec![Some(RunState::Ready { last_result: 0 })],
        report: true,
    };
    assert_eq!(run_wait(Duration::ZERO, script, &events).unwrap(), WaitOutcome::Ended);
    assert_eq!(events.into_inner(), ["ready", "report present"]);
}

/// The `install` that registered the task removes it only once its run has ended.
#[test]
fn a_task_that_is_not_registered_has_no_run_to_wait_for() {
    let events = RefCell::new(Vec::new());
    let script = Script {
        looks: vec![None],
        report: false,
    };
    assert_eq!(run_wait(Duration::ZERO, script, &events).unwrap(), WaitOutcome::Ended);
    assert_eq!(events.into_inner(), ["not registered"]);
}

#[test]
fn a_task_that_reads_queued_for_the_whole_bound_is_still_queued_and_not_an_end() {
    // With a zero bound the first queued look is past it. The expiry is the failure bound of an external event
    // that may never come, and says nothing of what the task does afterwards.
    let events = RefCell::new(Vec::new());
    let script = Script {
        looks: vec![Some(RunState::Queued)],
        report: true,
    };
    assert_eq!(
        run_wait(Duration::ZERO, script, &events).unwrap(),
        WaitOutcome::StillQueued { bound: Duration::ZERO }
    );
    assert_eq!(
        events.into_inner(),
        ["queued", "waiting"],
        "the report is not read while a run is queued"
    );
}

#[test]
fn a_queued_run_that_starts_is_waited_for_until_the_task_reads_ready() {
    let events = RefCell::new(Vec::new());
    let script = Script {
        looks: vec![
            Some(RunState::Queued),
            Some(RunState::Running),
            Some(RunState::Ready { last_result: 0 }),
        ],
        report: true,
    };
    assert_eq!(run_wait(NO_BOUND, script, &events).unwrap(), WaitOutcome::Ended);
    assert_eq!(
        events.into_inner(),
        [
            "queued",
            "waiting",
            "pause",
            "running",
            "pause",
            "ready",
            "report present"
        ]
    );
}

#[test]
fn a_running_run_is_looked_at_again_with_no_bound_and_no_count_of_looks() {
    // The bound is for a run that is never started, not for one that runs: a zero bound does not cut the wait.
    let events = RefCell::new(Vec::new());
    let mut looks = vec![Some(RunState::Running); 1000];
    looks.push(Some(RunState::Ready { last_result: 0 }));
    let script = Script { looks, report: true };
    assert_eq!(run_wait(Duration::ZERO, script, &events).unwrap(), WaitOutcome::Ended);
    let events = events.into_inner();
    assert_eq!(events.iter().filter(|e| *e == "pause").count(), 1000);
    assert_eq!(events.iter().filter(|e| *e == "waiting").count(), 1, "said once");
}

/// A disabled task, or one whose state the service does not know, does not say whether a run of it has ended.
#[test]
fn a_task_that_reads_disabled_or_unknown_is_an_error_and_never_an_end() {
    for state in [RunState::Disabled, RunState::Unknown] {
        let events = RefCell::new(Vec::new());
        let script = Script {
            looks: vec![Some(state)],
            report: true,
        };
        let err = run_wait(NO_BOUND, script, &events).unwrap_err();
        assert!(format!("{err:#}").contains("whether a run of it has ended"), "{err:#}");
        assert_eq!(events.into_inner().len(), 1, "nothing but the look: {state:?}");
    }
}

#[test]
fn a_state_that_cannot_be_read_is_an_error_and_is_not_looked_past() {
    let result = wait_for_step(
        NO_BOUND,
        || anyhow::bail!("access denied"),
        || panic!("no report is read without the task's state"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
}

#[test]
fn a_report_whose_presence_cannot_be_told_is_an_error_and_never_an_end() {
    let result = wait_for_step(
        NO_BOUND,
        || Ok(Some(RunState::Ready { last_result: 0 })),
        || anyhow::bail!("access denied"),
        || panic!("nothing is paused for"),
        &mut || {},
    );
    assert!(result.is_err());
}
