//! provision::sshd_task::step_wait — the two sides of the step file ([`super::step_file`]): the verb's turn, and
//! `install`'s ticket and its waits for a run of the sshd step.
//!
//! Every read and write is made holding the file's lock, and the verb holds it from before it takes the ticket until
//! its step has returned. Its process outlives that hold by its exit, and runs the installed exe until then, so a
//! wait that holds the lock also waits for the process the file records, that of the last run that took the lock, to
//! be gone.

use std::time::{Duration, Instant};

use super::step_file::{Generation, HeldStepFile, StepFile, StepProcess};

/// The verb's turn, as the run of `generation`, whose process is `me`. `lock` takes the step file's lock, waiting
/// for it with no bound; `None`: there is no step file, and nothing is done. Holding it, every run waits for the
/// process the file records to be gone (`gone`, with no bound), then records itself, so the record is always the last
/// process that may hold the installed exe. The run whose ticket is `generation` clears it in that same write, then
/// runs `step`; any other run leaves the ticket as it found it. A record that cannot be waited for or written runs no
/// step: `install` would not wait for it.
pub fn take_turn<H: HeldStepFile>(
    lock: impl FnOnce() -> anyhow::Result<Option<H>>,
    generation: Generation,
    me: StepProcess,
    gone: impl FnOnce(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()>,
    step: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let Some(mut held) = lock()? else {
        return Ok(());
    };
    let file = held.read()?;
    if let Some(process) = &file.record {
        gone(process, &mut || {})?;
    }
    let ours = file.ticket == Some(generation);
    held.write(&StepFile {
        ticket: if ours { None } else { file.ticket },
        record: Some(me),
    })?;
    if ours {
        step()?;
    }
    drop(held);
    Ok(())
}

/// `install`'s ticket, written holding the lock `held`: `generation` may run the step. The record stays.
pub fn issue_ticket(mut held: impl HeldStepFile, generation: Generation) -> anyhow::Result<()> {
    let file = held.read()?;
    held.write(&StepFile {
        ticket: Some(generation),
        ..file
    })
}

/// How [`withdraw_ticket`] went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithdrawOutcome {
    /// No run had taken the ticket, and it was cleared: a run that begins later changes nothing.
    Withdrawn,
    /// A run had taken the ticket; its process may not be gone yet.
    Taken,
}

/// How [`wait_for_step`] went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    /// A run took the ticket, its process is gone, and the report is there.
    Ended,
    /// A run took the ticket and its process is gone, and there is no report: it ended before it created the
    /// report, and the step runs only once the report is there, so nothing of sshd's was changed.
    EndedWithoutReport,
    /// No run had taken the ticket `bound` after the task was started, and it was withdrawn: a run that begins
    /// later changes nothing.
    Withdrawn { bound: Duration },
}

/// `install`'s withdrawal of its ticket, holding the lock `held`, after a start of the task that failed but may still
/// have queued the run. The record stays.
pub fn withdraw_ticket(mut held: impl HeldStepFile) -> anyhow::Result<WithdrawOutcome> {
    let file = held.read()?;
    if file.ticket.is_none() {
        ensure_taken_by_a_run(&file)?;
        return Ok(WithdrawOutcome::Taken);
    }
    held.write(&StepFile { ticket: None, ..file })?;
    Ok(WithdrawOutcome::Withdrawn)
}

/// `install`'s wait for the run it started, right after the start. Each look takes the lock with `lock`, waiting
/// while the verb holds it, reads the file, and waits for the process it records with `gone` (with no bound). Then:
///
/// - the ticket was taken: the run has ended. `reported` is called once: `true` is [`WaitOutcome::Ended`]; `false`
///   means the run ended before it created the report, so it ran no step, [`WaitOutcome::EndedWithoutReport`];
/// - the ticket is still there: the lock is let go of, and the file looked at again after `pause`, the pause between
///   two looks (its expiry proves nothing, so it is no bound). That is waiting for an external event that may never
///   come, the task's launch of the run: once `bound` has passed on the clock `now` since the wait began, the ticket
///   is withdrawn under the lock, [`WaitOutcome::Withdrawn`], and a run that begins later changes nothing.
pub fn wait_for_step<H: HeldStepFile>(
    bound: Duration,
    mut now: impl FnMut() -> Instant,
    mut lock: impl FnMut(&mut dyn FnMut()) -> anyhow::Result<H>,
    mut gone: impl FnMut(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()>,
    reported: impl FnOnce() -> anyhow::Result<bool>,
    mut pause: impl FnMut(),
) -> anyhow::Result<WaitOutcome> {
    let since = now();
    loop {
        let (mut held, file) = after_last_process(&mut lock, &mut gone, &mut || {})?;
        if file.ticket.is_none() {
            ensure_taken_by_a_run(&file)?;
            return Ok(if reported()? {
                WaitOutcome::Ended
            } else {
                WaitOutcome::EndedWithoutReport
            });
        }
        if now().duration_since(since) >= bound {
            held.write(&StepFile { ticket: None, ..file })?;
            return Ok(WaitOutcome::Withdrawn { bound });
        }
        drop(held);
        pause();
    }
}

/// The wait of a later `install`, under the install lock, for the run of an earlier one: the lock taken with `lock`,
/// waiting while a run holds it; the process the file records waited for with `gone` (with no bound); then a ticket
/// no run has taken withdrawn, so a run that begins later changes nothing. `waiting` is called once, on the first
/// of the two waits that finds something to wait for.
pub fn wait_for_earlier_step<H: HeldStepFile>(
    lock: impl FnOnce(&mut dyn FnMut()) -> anyhow::Result<H>,
    gone: impl FnOnce(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()>,
    waiting: &mut dyn FnMut(),
) -> anyhow::Result<()> {
    let mut said = false;
    let (mut held, file) = after_last_process(lock, gone, &mut || {
        if !std::mem::replace(&mut said, true) {
            waiting();
        }
    })?;
    if file.ticket.is_some() {
        held.write(&StepFile { ticket: None, ..file })?;
    }
    Ok(())
}

/// The step file, read holding its lock (taken with `lock`, which calls `waiting` before it waits) once the process
/// it records is gone (`gone`, which calls `waiting` before it waits).
fn after_last_process<H: HeldStepFile>(
    lock: impl FnOnce(&mut dyn FnMut()) -> anyhow::Result<H>,
    gone: impl FnOnce(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()>,
    waiting: &mut dyn FnMut(),
) -> anyhow::Result<(H, StepFile)> {
    let mut held = lock(waiting)?;
    let file = held.read()?;
    if let Some(process) = &file.record {
        gone(process, waiting)?;
    }
    Ok((held, file))
}

/// Check a `file` that no longer holds the ticket `install` wrote: a run takes the ticket and records itself in one
/// write, so the file must hold a record.
fn ensure_taken_by_a_run(file: &StepFile) -> anyhow::Result<()> {
    anyhow::ensure!(
        file.record.is_some(),
        "the step file holds neither the ticket this install wrote nor the record of a run that took it"
    );
    Ok(())
}

#[cfg(test)]
#[path = "step_wait_tests.rs"]
mod step_wait_tests;
