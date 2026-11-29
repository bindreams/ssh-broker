//! Host tests for the order of the hand-over and every sentence of it, over a stand-in for the task and the
//! report. The real Task Scheduler is measured by `tests/sshd_config_windows.rs`, which CI runs.
use super::*;
use crate::provision::sshd_config::LineKind;
use crate::provision::sshd_task::{KeptError, REPORT_END, WithdrawOutcome, write_lines};
use crate::test_support::{FakeSshdTask, TaskLog};
use std::cell::RefCell;
use std::rc::Rc;

const REPORT: &str = r"C:\ProgramData\ssh-broker\install-sshd.log";
const EXE: &str = r"C:\ProgramData\ssh-broker\ssh-broker.exe";
const TASK: &str = "ssh-broker-install-sshd";

const STEP_LINE: &str = "Setting up sshd to accept SSH_BROKER_ELEVATION; sshd may be restarted, and a connection over SSH may drop \
     now. What the step does is written to C:\\ProgramData\\ssh-broker\\install-sshd.log...";

/// What is said of a report that has no closing line, which says both things it can mean and that the lines the
/// step had written follow, whether or not there are any.
const NO_CLOSING_LINE: &str = "the report of the task ssh-broker-install-sshd has no closing line: the task was ended \
     before its step finished, or a line of the report could not be written. Check sshd at this PC: `sc query \
     sshd`; start it with `net start sshd` if it is stopped. The lines the step had written, if any, follow.";

const ADD_BY_HAND: &str = "add `AcceptEnv SSH_BROKER_ELEVATION` above the first `Match` in \
     C:\\ProgramData\\ssh\\sshd_config, then run `ssh-broker install` again, which restarts sshd";

fn new_log() -> TaskLog {
    Rc::new(RefCell::new(Vec::new()))
}

/// The text of a report that the step closed, as the verb writes it: the lines, then the closing line.
fn closed(lines: &[(LineKind, &str)]) -> String {
    let mut out = Vec::new();
    write_lines(&mut out, |say| {
        for (kind, text) in lines {
            say(*kind, text);
        }
    })
    .unwrap();
    String::from_utf8(out).unwrap()
}

/// The text of a report that the step did not close: what [`closed`] writes, without its closing line.
fn unclosed(lines: &[(LineKind, &str)]) -> String {
    closed(lines)
        .strip_suffix(&format!("{REPORT_END}\r\n"))
        .expect("a closed report ends with its closing line")
        .to_owned()
}

fn run(fake: &mut FakeSshdTask) -> TaskLog {
    let log = Rc::clone(&fake.log);
    hand_over(fake, Path::new(REPORT), Path::new(EXE), &mut |stream, line| {
        log.borrow_mut().push(format!("said {stream:?}: {line}"))
    });
    log
}

/// What was said, in order, as `Out: <line>` or `Err: <line>`.
fn said(log: &TaskLog) -> Vec<String> {
    log.borrow()
        .iter()
        .filter_map(|entry| entry.strip_prefix("said ").map(str::to_owned))
        .collect()
}

fn calls(log: &TaskLog) -> Vec<String> {
    log.borrow()
        .iter()
        .filter_map(|entry| entry.strip_prefix("task: ").map(str::to_owned))
        .collect()
}

// the order =====

#[test]
fn the_task_is_registered_run_waited_for_read_and_removed_in_that_order_and_its_warning_is_said() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(closed(&[
        (LineKind::Note, "a note"),
        (LineKind::Warning, "a warning"),
        (LineKind::Note, "sshd restarted; it accepts SSH_BROKER_ELEVATION"),
    ]));
    let log = run(&mut fake);
    assert_eq!(
        *log.borrow(),
        [
            "task: register",
            "task: run",
            &format!("said Out: {STEP_LINE}"),
            "task: wait",
            "task: report",
            "said Err: a warning",
            "task: remove",
        ]
    );
}

#[test]
fn the_step_line_is_said_after_the_task_is_started_and_before_anything_waits_for_it() {
    // A stop of `install` that comes after this line leaves the task running to its end: the line is what a
    // caller that ends `install` waits for.
    let log = new_log();
    let log = run(&mut FakeSshdTask::new(&log));
    let log = log.borrow();
    let at = |entry: &str| log.iter().position(|e| e == entry).unwrap();
    assert!(at("task: run") < at(&format!("said Out: {STEP_LINE}")));
    assert!(at(&format!("said Out: {STEP_LINE}")) < at("task: wait"));
}

/// The step line promises only what is true in the session a person gets when they reconnect, which is
/// unelevated: there `doctor` does not judge the sshd row, so the line does not send them to it.
#[test]
fn the_step_line_names_the_report_and_begins_with_the_prefix_a_waiting_caller_looks_for() {
    let line = step_line(Path::new(REPORT));
    assert_eq!(line, STEP_LINE);
    assert!(line.starts_with(HANDED_OVER_PREFIX));
}

// what is said of the report =====

#[test]
fn a_warning_of_the_step_is_said_on_stderr_and_a_note_is_not_said() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(closed(&[
        (
            LineKind::Note,
            "sshd was started before sshd_config was last changed, so it has not read it",
        ),
        (LineKind::Warning, ADD_BY_HAND),
        (LineKind::Note, "restarting sshd"),
    ]));
    let log = run(&mut fake);
    assert_eq!(said(&log), [format!("Out: {STEP_LINE}"), format!("Err: {ADD_BY_HAND}")]);
    assert_eq!(calls(&log).last().unwrap(), "remove");
}

#[test]
fn a_warning_of_several_lines_is_said_in_every_line() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(closed(&[(
        LineKind::Warning,
        "sshd rejects the edited copy: line 1\nline 2",
    )]));
    let log = run(&mut fake);
    assert_eq!(
        said(&log)[1..],
        ["Err: sshd rejects the edited copy: line 1", "Err: line 2"]
    );
}

#[test]
fn the_closing_line_is_not_said() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(closed(&[(LineKind::Warning, "a warning")]));
    let log = run(&mut fake);
    assert!(
        said(&log).iter().all(|line| !line.contains(REPORT_END)),
        "the closing line is for the reader of the report, not for the person"
    );
}

#[test]
fn a_run_that_has_nothing_to_change_says_only_the_step_line() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(closed(&[]));
    let log = run(&mut fake);
    assert_eq!(said(&log), [format!("Out: {STEP_LINE}")]);
    assert_eq!(calls(&log).last().unwrap(), "remove");
}

#[test]
fn a_run_with_only_notes_says_only_the_step_line() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(closed(&[
        (LineKind::Note, "restarting sshd"),
        (LineKind::Note, "sshd restarted; it accepts SSH_BROKER_ELEVATION"),
    ]));
    let log = run(&mut fake);
    assert_eq!(said(&log), [format!("Out: {STEP_LINE}")]);
}

/// The lines of a report that stopped are what the step had written, so they are shown with the warnings, every
/// line in its order, after the warning that the report has no closing line.
#[test]
fn a_report_without_its_closing_line_is_said_whole_after_the_warning_that_it_has_none() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(unclosed(&[
        (LineKind::Note, "restarting sshd"),
        (LineKind::Note, "a note"),
        (LineKind::Warning, "sshd could not be started (access denied)\nline 2"),
    ]));
    let log = run(&mut fake);
    assert_eq!(
        said(&log)[1..],
        [
            format!("Err: {NO_CLOSING_LINE}"),
            "Err: restarting sshd".to_owned(),
            "Err: a note".to_owned(),
            "Err: sshd could not be started (access denied)".to_owned(),
            "Err: line 2".to_owned(),
        ]
    );
    assert_eq!(calls(&log), ["register", "run", "wait", "report", "remove"]);
}

#[test]
fn a_report_with_its_closing_line_is_said_by_its_warnings_alone_even_when_it_has_notes() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(closed(&[(LineKind::Note, "a note"), (LineKind::Warning, "a warning")]));
    let log = run(&mut fake);
    assert_eq!(said(&log)[1..], ["Err: a warning"]);
}

#[test]
fn an_incomplete_report_with_no_line_says_the_task_had_said_nothing() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(String::new());
    let log = run(&mut fake);
    assert_eq!(
        said(&log)[1..],
        [
            format!("Err: {NO_CLOSING_LINE}"),
            "Err: the task ssh-broker-install-sshd had said nothing".to_owned(),
        ]
    );
    assert_eq!(calls(&log), ["register", "run", "wait", "report", "remove"]);
}

// what goes wrong =====

#[test]
fn a_task_that_cannot_be_registered_is_said_to_have_changed_nothing_and_nothing_is_run() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.register = Err("access denied");
    let log = run(&mut fake);
    assert_eq!(
        said(&log),
        [
            "Err: sshd was not set up to accept SSH_BROKER_ELEVATION: the task ssh-broker-install-sshd could not be \
             registered: access denied. Nothing of sshd's was changed; `ssh-broker elevate` works without it."
        ],
        "a step that was not handed over says no step line"
    );
    assert_eq!(
        calls(&log),
        ["register"],
        "nothing was run, and there is nothing to remove"
    );
}

#[test]
fn a_task_that_cannot_be_started_is_said_so_and_removed_and_says_no_step_line() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.run = Err("the task is disabled");
    let log = run(&mut fake);
    assert_eq!(
        said(&log),
        [
            "Err: sshd was not set up to accept SSH_BROKER_ELEVATION: the task ssh-broker-install-sshd could not be \
             started: the task is disabled. Nothing of sshd's was changed; `ssh-broker elevate` works without it."
        ]
    );
    assert_eq!(
        calls(&log),
        ["register", "run", "withdraw", "remove"],
        "the turn of a run the start may still have queued is withdrawn before anything is said"
    );
}

/// A start that failed may still have queued the run, and that run took its turn before the withdrawal: it did the
/// step, so the hand-over goes on as for a started run, and the start's error is not said.
#[test]
fn a_task_whose_start_failed_but_whose_run_took_its_turn_is_waited_for_and_its_report_said() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.run = Err("the RPC server is unavailable");
    fake.withdraw = Ok(WithdrawOutcome::Taken);
    fake.report = Ok(closed(&[(LineKind::Warning, "a warning")]));
    let log = run(&mut fake);
    assert_eq!(
        *log.borrow(),
        [
            "task: register",
            "task: run",
            "task: withdraw",
            &format!("said Out: {STEP_LINE}"),
            "task: wait",
            "task: report",
            "said Err: a warning",
            "task: remove",
        ]
    );
}

/// A start that failed and a turn that could not be withdrawn leave a run that may still do the step: both errors
/// are said, with what a failed wait says of the task, which is left registered.
#[test]
fn a_task_whose_start_failed_and_whose_turn_cannot_be_withdrawn_names_both_errors() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.run = Err("the RPC server is unavailable");
    fake.withdraw = Err(("access denied", None));
    let log = run(&mut fake);
    assert_eq!(said(&log), [not_withdrawn_said()]);
    assert_eq!(calls(&log), ["register", "run", "withdraw"]);
}

/// What is said of a start that failed and a turn that could not be withdrawn.
fn not_withdrawn_said() -> String {
    format!(
        "Err: the task {TASK} could not be started (the RPC server is unavailable) and its turn could not be \
         withdrawn (access denied); it may still run. Its report is {REPORT}. The next install waits for the task's \
         run to end and then replaces the task. End and remove the task (`schtasks /End /TN {TASK}`, then `schtasks \
         /Delete /TN {TASK} /F`, elevated) when it is not wanted; if the step has started meanwhile, ending it can \
         leave sshd stopped. Check sshd at this PC: `sc query sshd`; start it with `net start sshd` if it is stopped."
    )
}

/// A withdrawal that fails holding the step file's lock read the error the run of this generation kept in that hold:
/// it is quoted after the warning that the task may still run, and the task stays.
#[test]
fn a_withdrawal_that_fails_holding_the_lock_says_the_error_the_run_kept_after_it_may_still_run() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.run = Err("the RPC server is unavailable");
    fake.withdraw = Err(("access denied", Some(KeptError::Kept(KEPT.to_owned()))));
    let log = run(&mut fake);
    assert_eq!(
        said(&log),
        [not_withdrawn_said(), format!("Err: the step's error: {KEPT}")]
    );
    assert_eq!(calls(&log), ["register", "run", "withdraw"]);
}

/// The withdrawal waits while a run holds the step file's lock: the step line is said before that wait, once, and the
/// hand-over goes on as for a started run when that run had taken the turn.
#[test]
fn a_withdrawal_that_waits_for_a_run_says_the_step_line_once_before_it_waits() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.run = Err("the RPC server is unavailable");
    fake.withdraw_waits = true;
    fake.withdraw = Ok(WithdrawOutcome::Taken);
    fake.report = Ok(closed(&[(LineKind::Warning, "a warning")]));
    let log = run(&mut fake);
    assert_eq!(
        *log.borrow(),
        [
            "task: register",
            "task: run",
            "task: withdraw",
            &format!("said Out: {STEP_LINE}"),
            "task: withdraw waited",
            "task: wait",
            "task: report",
            "said Err: a warning",
            "task: remove",
        ]
    );
}

/// The run that held the lock was not this task's run with its turn: the turn is withdrawn, and the step line said
/// while waiting is followed by the warning that nothing was set up.
#[test]
fn a_withdrawal_that_waited_and_withdrew_the_turn_says_the_step_was_not_set_up() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.run = Err("the task is disabled");
    fake.withdraw_waits = true;
    let log = run(&mut fake);
    assert_eq!(
        said(&log),
        [
            format!("Out: {STEP_LINE}"),
            "Err: sshd was not set up to accept SSH_BROKER_ELEVATION: the task ssh-broker-install-sshd could not be \
             started: the task is disabled. Nothing of sshd's was changed; `ssh-broker elevate` works without it."
                .to_owned(),
        ]
    );
    assert_eq!(
        calls(&log),
        ["register", "run", "withdraw", "withdraw waited", "remove"]
    );
}

/// What is said of a task that could not be removed: it runs nothing by itself, and the next install replaces it.
const NOT_REMOVED: &str = "Err: the task ssh-broker-install-sshd could not be removed (access denied); it has no \
     trigger and runs nothing by itself, and the next install replaces it.";

#[test]
fn a_task_that_cannot_be_started_and_cannot_be_removed_says_both() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.run = Err("the task is disabled");
    fake.remove = Err("access denied");
    let log = run(&mut fake);
    let said = said(&log);
    assert_eq!(said.len(), 2, "{said:#?}");
    assert_eq!(said[1], NOT_REMOVED);
}

/// The wait ends with the report there, so what is said is only that it could not be read.
#[test]
fn a_report_that_cannot_be_read_is_said_and_the_task_is_still_removed() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Err("access denied");
    let log = run(&mut fake);
    assert_eq!(
        said(&log).last().unwrap(),
        &format!(
            "Err: the report of the task ssh-broker-install-sshd, {REPORT}, could not be read (access denied). \
             Whether sshd accepts SSH_BROKER_ELEVATION and is running is not known: `{EXE} doctor`, run \
             elevated by an administrator, says whether sshd accepts it, and `sc query sshd` shows whether sshd runs"
        )
    );
    assert_eq!(calls(&log), ["register", "run", "wait", "report", "remove"]);
}

const KEPT: &str = "open C:\\ProgramData\\ssh-broker\\install-sshd.step: access denied";

/// The verb's error, which only its own file keeps (the task's run has no one to tell), is quoted last, after the
/// warning of each end that may come of a run that failed, and the task is removed.
#[test]
fn the_error_the_run_kept_is_said_after_the_warning_of_each_end_that_did_not_set_sshd_up() {
    type End = fn(&mut FakeSshdTask);
    let ends: [(&str, End); 5] = [
        ("withdrawn at the bound", |fake| {
            fake.wait = Ok(WaitOutcome::Withdrawn {
                bound: std::time::Duration::from_secs(60),
                error: KeptError::Kept(KEPT.to_owned()),
            })
        }),
        ("withdrawn after a failed start", |fake| {
            fake.run = Err("the task is disabled");
            fake.withdraw = Ok(WithdrawOutcome::Withdrawn {
                error: KeptError::Kept(KEPT.to_owned()),
            });
        }),
        ("without a report", |fake| {
            fake.wait = Ok(WaitOutcome::EndedWithoutReport {
                error: KeptError::Kept(KEPT.to_owned()),
            })
        }),
        ("an incomplete report", |fake| {
            fake.wait = Ok(WaitOutcome::Ended {
                error: KeptError::Kept(KEPT.to_owned()),
            });
            fake.report = Ok(unclosed(&[(LineKind::Note, "restarting sshd")]));
        }),
        ("an unreadable report", |fake| {
            fake.wait = Ok(WaitOutcome::Ended {
                error: KeptError::Kept(KEPT.to_owned()),
            });
            fake.report = Err("access denied");
        }),
    ];
    for (end, set) in ends {
        let log = new_log();
        let mut fake = FakeSshdTask::new(&log);
        set(&mut fake);
        let log = run(&mut fake);
        let said = said(&log);
        let quoted = format!("Err: the step's error: {KEPT}");
        assert_eq!(said.last(), Some(&quoted), "{end}: {said:#?}");
        assert_eq!(
            said.iter().filter(|line| **line == quoted).count(),
            1,
            "{end}: {said:#?}"
        );
        assert!(said[said.len() - 2].starts_with("Err: "), "{end}: {said:#?}");
        assert_eq!(calls(&log).last().unwrap(), "remove", "{end}");
    }
}

/// A run that ended with its report closed did its step: an error the outcome carries is not said.
#[test]
fn a_run_whose_report_is_complete_says_no_error() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.wait = Ok(WaitOutcome::Ended {
        error: KeptError::Kept(KEPT.to_owned()),
    });
    let log = run(&mut fake);
    assert_eq!(said(&log), [format!("Out: {STEP_LINE}")]);
}

#[test]
fn an_error_of_the_step_that_cannot_be_read_is_said_so() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.wait = Ok(WaitOutcome::EndedWithoutReport {
        error: KeptError::Unreadable(std::rc::Rc::new(anyhow::anyhow!("access denied"))),
    });
    let log = run(&mut fake);
    assert_eq!(
        said(&log).last().unwrap(),
        "Err: the step's error could not be read (access denied)"
    );
}

#[test]
fn a_task_that_cannot_be_removed_is_said_after_the_warnings_of_its_report() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.report = Ok(closed(&[(LineKind::Warning, "a warning")]));
    fake.remove = Err("access denied");
    let log = run(&mut fake);
    let said = said(&log);
    assert_eq!(
        said[said.len() - 2],
        "Err: a warning",
        "the report's last warning stays the line before"
    );
    assert_eq!(said.last().unwrap(), NOT_REMOVED);
}

/// A ticket no run took within the bound was withdrawn, so a run that begins later changes nothing: it is said as a
/// step that was not set up, by what was seen, and the task is removed.
#[test]
fn a_run_withdrawn_at_the_bound_is_said_to_change_nothing_and_the_task_is_removed() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.wait = Ok(WaitOutcome::Withdrawn {
        bound: std::time::Duration::from_secs(60),
        error: KeptError::Nothing,
    });
    let log = run(&mut fake);
    assert_eq!(
        said(&log),
        [
            format!("Out: {STEP_LINE}"),
            format!(
                "Err: sshd was not set up to accept SSH_BROKER_ELEVATION: no run of the task {TASK} took its turn \
                 within 60 s of the task being started; its turn was withdrawn, so a run that starts later changes \
                 nothing. Nothing of sshd's was changed; `ssh-broker elevate` works without it."
            )
        ]
    );
    assert_eq!(calls(&log), ["register", "run", "wait", "remove"], "no report is read");
}

/// A run that ended before it created its report ran no step: it is said as a step that was not set up, and the
/// task, which will run nothing more, is removed.
#[test]
fn a_run_that_ended_without_its_report_is_said_to_have_changed_nothing_and_the_task_is_removed() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.wait = Ok(WaitOutcome::EndedWithoutReport {
        error: KeptError::Nothing,
    });
    let log = run(&mut fake);
    assert_eq!(
        said(&log),
        [
            format!("Out: {STEP_LINE}"),
            format!(
                "Err: sshd was not set up to accept SSH_BROKER_ELEVATION: the run of the task {TASK} ended without \
                 creating its report, {REPORT}, and its step runs only once the report is there. Nothing of sshd's \
                 was changed; `ssh-broker elevate` works without it."
            )
        ]
    );
    assert_eq!(calls(&log), ["register", "run", "wait", "remove"]);
}

/// A wait that fails leaves the task registered: the warning says what the next install does with it and how to
/// end and remove it.
#[test]
fn a_wait_that_fails_leaves_the_task_and_says_it_may_still_run_and_how_to_remove_it() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.wait = Err(("the Task Scheduler did not answer", None));
    let log = run(&mut fake);
    assert_eq!(said(&log).last().unwrap(), &may_still_run_said());
    assert_eq!(calls(&log), ["register", "run", "wait"]);
}

/// What is said of a wait that failed because the Task Scheduler did not answer.
fn may_still_run_said() -> String {
    format!(
        "Err: waiting for the task {TASK} failed (the Task Scheduler did not answer); it may still run. Its report is \
         {REPORT}. The next install waits for the task's run to end and then replaces the task. End and remove the \
         task (`schtasks /End /TN {TASK}`, then `schtasks /Delete /TN {TASK} /F`, elevated) when it is not wanted; if \
         the step has started meanwhile, ending it can leave sshd stopped. Check sshd at this PC: `sc query sshd`; \
         start it with `net start sshd` if it is stopped."
    )
}

/// A wait that fails holding the step file's lock read the error the run of this generation kept in that hold: it is
/// quoted after the warning that the task may still run, and the task stays.
#[test]
fn a_wait_that_fails_holding_the_lock_says_the_error_the_run_kept_after_it_may_still_run() {
    let log = new_log();
    let mut fake = FakeSshdTask::new(&log);
    fake.wait = Err((
        "the Task Scheduler did not answer",
        Some(KeptError::Kept(KEPT.to_owned())),
    ));
    let log = run(&mut fake);
    let said = said(&log);
    assert_eq!(
        said[said.len() - 2..],
        [may_still_run_said(), format!("Err: the step's error: {KEPT}")],
        "{said:#?}"
    );
    assert_eq!(calls(&log), ["register", "run", "wait"]);
}
