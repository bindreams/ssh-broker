//! provision::sshd_task::step_wait — the wait for a run of the sshd step, over what the machine shows.

use std::time::{Duration, Instant};

use super::record::StepProcess;
use crate::provision::schtasks::WaitOutcome;

/// Return once the run of the sshd step has ended, or proved it never will run the step.
///
/// The verb records its process (its pid and creation time) before it creates the report, and the task's
/// registration deletes both. Each look calls `recorded`:
///
/// - a record: `gone` returns once the process it names is gone, and calls the function it is handed, before it
///   waits, when the process runs; it is waited for with no bound. Then `reported` is called, once: a report is
///   [`WaitOutcome::Ended`]; none means the process ended before it created the report, so it ran no step,
///   [`WaitOutcome::EndedWithoutReport`]. The report is read only once the process is gone, so what it says is
///   all the step will say;
/// - no record: the Task Scheduler creates the run's process only after `Run` has returned, so this is looked at
///   again after `pause`, the pause between two looks (its expiry proves nothing, so it is no bound). That is
///   waiting for an external event that may never come: once looks have found no record for `bound`, counted from
///   the first, the wait is [`WaitOutcome::NothingSeen`], which proves nothing of what the task does afterwards.
///
/// `waiting` is called once, on the first look that finds the run not ended.
pub fn wait_for_step(
    bound: Duration,
    mut recorded: impl FnMut() -> anyhow::Result<Option<StepProcess>>,
    gone: impl FnOnce(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()>,
    reported: impl FnOnce() -> anyhow::Result<bool>,
    mut pause: impl FnMut(),
    waiting: &mut dyn FnMut(),
) -> anyhow::Result<WaitOutcome> {
    let mut said = false;
    let mut say_waiting = || {
        if !std::mem::replace(&mut said, true) {
            waiting();
        }
    };
    let mut nothing_since: Option<Instant> = None;
    let process = loop {
        if let Some(process) = recorded()? {
            break process;
        }
        say_waiting();
        let since = *nothing_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= bound {
            return Ok(WaitOutcome::NothingSeen { bound });
        }
        pause();
    };
    gone(&process, &mut say_waiting)?;
    Ok(if reported()? {
        WaitOutcome::Ended
    } else {
        WaitOutcome::EndedWithoutReport
    })
}

#[cfg(test)]
#[path = "step_wait_tests.rs"]
mod step_wait_tests;
