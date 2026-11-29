//! provision::sshd_task::step_wait — the wait for a run of the sshd step, over what the Task Scheduler says of the
//! task.

use std::time::{Duration, Instant};

use crate::provision::schtasks::{RunState, WaitOutcome};

/// Return once the task's run of the sshd step has ended, or has read queued for the failure bound.
///
/// Each look calls `state`, the task's state (`None`: not registered). The service marks a run running before
/// `Run` returns and before the run's process exists, and ready only once that process has exited (measured on
/// Windows 10.0.26100, for a SYSTEM task):
///
/// - not registered: [`WaitOutcome::Ended`]. The `install` that registered the task removes it only once its run
///   has ended;
/// - ready: the run is over, and `reported` is called, once: a report is [`WaitOutcome::Ended`]; none means the run
///   ended before it created the report, so it ran no step, [`WaitOutcome::EndedWithoutReport`] with the task's
///   last result. The report is read only once the run is over, so what it says is all the step will say;
/// - running: looked at again after `pause`, the pause between two looks (its expiry proves nothing, so it is no
///   bound), with no bound;
/// - queued: looked at again after `pause`. That is waiting for an external event that may never come: once looks
///   have read queued for `bound`, counted from the first queued look since the run was last seen running, the
///   wait is [`WaitOutcome::StillQueued`], which proves nothing of what the task does afterwards;
/// - disabled or unknown: an error, since that does not say whether a run has ended.
///
/// `waiting` is called once, on the first look that finds the run queued or running.
pub fn wait_for_step(
    bound: Duration,
    mut state: impl FnMut() -> anyhow::Result<Option<RunState>>,
    reported: impl FnOnce() -> anyhow::Result<bool>,
    mut pause: impl FnMut(),
    waiting: &mut dyn FnMut(),
) -> anyhow::Result<WaitOutcome> {
    let mut said = false;
    let mut queued_since: Option<Instant> = None;
    loop {
        match state()? {
            None => return Ok(WaitOutcome::Ended),
            Some(RunState::Ready { last_result }) => {
                return Ok(if reported()? {
                    WaitOutcome::Ended
                } else {
                    WaitOutcome::EndedWithoutReport { last_result }
                });
            }
            Some(RunState::Running) => {
                queued_since = None;
                if !std::mem::replace(&mut said, true) {
                    waiting();
                }
            }
            Some(RunState::Queued) => {
                if !std::mem::replace(&mut said, true) {
                    waiting();
                }
                let since = *queued_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= bound {
                    return Ok(WaitOutcome::StillQueued { bound });
                }
            }
            Some(RunState::Disabled) => {
                anyhow::bail!("the task is disabled, which does not say whether a run of it has ended")
            }
            Some(RunState::Unknown) => {
                anyhow::bail!("the task's state is unknown, which does not say whether a run of it has ended")
            }
        }
        pause();
    }
}

#[cfg(test)]
#[path = "step_wait_tests.rs"]
mod step_wait_tests;
