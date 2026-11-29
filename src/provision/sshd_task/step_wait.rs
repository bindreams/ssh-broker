//! provision::sshd_task::step_wait — the wait for a run of the sshd step, over what the machine shows.

use std::time::{Duration, Instant};

use crate::provision::schtasks::WaitOutcome;

/// Return once the run of the sshd step has ended, or proved it never will run the step.
///
/// The verb holds the step's lock from before it creates the report until it exits, and the task's registration
/// deletes the report. Each look calls `reported`, then `unlocked`, which waits until the lock is free and lets go
/// of it at once, and calls the function it is handed, before it waits, when it finds the lock held:
///
/// - a report: the run has ended once the lock is free, [`WaitOutcome::Ended`];
/// - no report and the lock held: the step's process runs; once the lock is free it is looked at again;
/// - no report and the lock free, after a look that found it held: the process ran and ended before it created the
///   report, so it ran no step, [`WaitOutcome::EndedWithoutReport`];
/// - no report and the lock free, and never held: the Task Scheduler creates the run's process only after `Run`
///   has returned, so this is looked at again after `pause`, the pause between two looks (its expiry proves
///   nothing, so it is no bound). That is waiting for an external event that may never come: once looks have
///   found this for `bound`, counted from the first, the wait is [`WaitOutcome::NothingSeen`], which proves nothing
///   of what the task does afterwards.
///
/// The report is read before the lock is tried: a process that takes the lock and creates the report between the
/// two is found holding it, where the other order would find the lock free, then the report, and end while the
/// step runs. A held lock is waited for with no bound. `waiting` is called once, on the first look that finds the
/// run not ended.
pub fn wait_for_step(
    bound: Duration,
    mut reported: impl FnMut() -> anyhow::Result<bool>,
    mut unlocked: impl FnMut(&mut dyn FnMut()) -> anyhow::Result<()>,
    mut pause: impl FnMut(),
    waiting: &mut dyn FnMut(),
) -> anyhow::Result<WaitOutcome> {
    let mut said = false;
    let mut say_waiting = || {
        if !std::mem::replace(&mut said, true) {
            waiting();
        }
    };
    let mut seen = false;
    let mut nothing_since: Option<Instant> = None;
    loop {
        let report = reported()?;
        let mut held = false;
        unlocked(&mut || {
            held = true;
            say_waiting();
        })?;
        if report {
            return Ok(WaitOutcome::Ended);
        }
        if held {
            seen = true;
            continue;
        }
        if seen {
            return Ok(WaitOutcome::EndedWithoutReport);
        }
        say_waiting();
        let since = *nothing_since.get_or_insert_with(Instant::now);
        if since.elapsed() >= bound {
            return Ok(WaitOutcome::NothingSeen { bound });
        }
        pause();
    }
}

#[cfg(test)]
#[path = "step_wait_tests.rs"]
mod step_wait_tests;
