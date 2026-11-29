//! provision::sshd_task::step_wait — the wait for a run of the sshd step, over what the machine shows.

use std::time::{Duration, Instant};

use crate::provision::schtasks::WaitOutcome;

/// Return once the run of the sshd step has ended: its report is there and no process of the step is live.
///
/// The report is the proof that the run launched: the task's registration deletes it, and the verb creates it
/// before anything else. The Task Scheduler lists a run, and creates its process, only after `Run` has returned, so
/// a look that finds neither is no end: it is looked at again after `pause`, the pause between two looks (its
/// expiry proves nothing, so it is no bound). That is waiting for an external event that may never come: once
/// looks have found neither for `bound`, counted from the first such look since a process was last waited for, the
/// wait is [`WaitOutcome::NeverLaunched`], which proves nothing of what the task does afterwards. A live process
/// of the step is waited for by `wait`, with no bound.
///
/// Each look calls `reported` before `live`: a process that starts and creates the report between the two is
/// found by `live`, where the other order would find no process, then the report, and end while the step runs.
/// `waiting` is called once, on the first look that finds the run not ended.
pub fn wait_for_step<P>(
    bound: Duration,
    mut reported: impl FnMut() -> anyhow::Result<bool>,
    mut live: impl FnMut() -> anyhow::Result<Vec<P>>,
    mut wait: impl FnMut(Vec<P>) -> anyhow::Result<()>,
    mut pause: impl FnMut(),
    waiting: &mut dyn FnMut(),
) -> anyhow::Result<WaitOutcome> {
    let mut unseen_since: Option<Instant> = None;
    let mut said = false;
    loop {
        let report = reported()?;
        let processes = live()?;
        if report && processes.is_empty() {
            return Ok(WaitOutcome::Ended);
        }
        if !std::mem::replace(&mut said, true) {
            waiting();
        }
        if !processes.is_empty() {
            unseen_since = None;
            wait(processes)?;
            continue;
        }
        let since = *unseen_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= bound {
            return Ok(WaitOutcome::NeverLaunched { bound });
        }
        pause();
    }
}

#[cfg(test)]
#[path = "step_wait_tests.rs"]
mod step_wait_tests;
