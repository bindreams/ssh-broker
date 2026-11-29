//! provision::sshd_task::step_wait — the two sides of the step file ([`super::step_file`]): the verb's turn, and
//! `install`'s ticket and its waits for a run of the sshd step.
//!
//! Every read and write is made holding the file's lock, and the verb holds it from before it takes the ticket until
//! its step has returned. Its process outlives that hold by its exit, and runs the installed exe until then, so a
//! wait that holds the lock also waits for the process the file records, that of the last run that took the lock, to
//! be gone.

use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::Context;

use super::step_file::{Generation, HeldStepFile, StepFile, StepProcess};

/// The verb's turn, as the run of `generation`. `lock` takes the step file's lock, waiting for it with no bound;
/// `None`: there is no step file, and nothing is done. Holding it, every run reads the file, looks up its own process
/// (`me`), waits for the process the file records to be gone (`gone`, with no bound), then records itself, so the
/// record is always the last process that may hold the installed exe. The run whose ticket is `generation` clears it
/// in that same write, then runs `step`; any other run leaves the ticket as it found it. A record that cannot be
/// waited for or written runs no step: `install` would not wait for it.
///
/// Nobody reads the verb's output, so each failure from the moment it holds the lock is kept in the error file, with
/// `generation`, before the lock is let go of; `install` reads it under the lock. A failure to take the lock is kept
/// nowhere, and neither is one after the run has read a ticket that is not `generation`: that run does nothing, and
/// the file keeps the error of the run `install` waits for. A run whose read fails cannot tell whose ticket the file
/// holds, so it keeps its error, which replaces the one there even when the run is not the one `install` waits for.
pub fn take_turn<H: HeldStepFile>(
    lock: impl FnOnce() -> anyhow::Result<Option<H>>,
    generation: Generation,
    me: impl FnOnce() -> anyhow::Result<StepProcess>,
    gone: impl FnOnce(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()>,
    step: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let Some(mut held) = lock()? else {
        return Ok(());
    };
    match turn(&mut held, generation, me, gone, step) {
        Ok(()) => Ok(()),
        Err(TurnError::Stale(e)) => Err(e),
        Err(TurnError::Kept(e)) => {
            held.keep_error(&format!("{generation} {e:#}"))
                .with_context(|| format!("keep the step's error ({e:#})"))?;
            drop(held);
            Err(e)
        }
    }
}

/// How a failed [`turn`] is told apart: whether its error is kept.
enum TurnError {
    /// In the read of the step file, or in the run whose generation is the ticket.
    Kept(anyhow::Error),
    /// In a run whose generation is not the ticket, which does nothing.
    Stale(anyhow::Error),
}

/// [`take_turn`] once the lock is held.
fn turn(
    held: &mut impl HeldStepFile,
    generation: Generation,
    me: impl FnOnce() -> anyhow::Result<StepProcess>,
    gone: impl FnOnce(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()>,
    step: impl FnOnce() -> anyhow::Result<()>,
) -> Result<(), TurnError> {
    let file = held.read().map_err(TurnError::Kept)?;
    let ours = file.ticket == Some(generation);
    let failed: fn(anyhow::Error) -> TurnError = if ours { TurnError::Kept } else { TurnError::Stale };
    let me = me().map_err(failed)?;
    if let Some(process) = &file.record {
        gone(process, &mut || {}).map_err(failed)?;
    }
    held.write(&StepFile {
        ticket: if ours { None } else { file.ticket },
        record: Some(me),
    })
    .map_err(failed)?;
    if ours {
        step().map_err(failed)?;
    }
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

/// The error the run of `install`'s own generation kept, as `install` read it in the hold that decided how its wait
/// or withdrawal went.
#[derive(Debug, Clone)]
pub enum KeptError {
    /// The error file holds no error of this generation.
    Nothing,
    /// The whole chain of the run's error.
    Kept(String),
    /// The error file could not be read.
    Unreadable(Rc<anyhow::Error>),
}

/// How [`withdraw_ticket`] went.
#[derive(Debug, Clone)]
pub enum WithdrawOutcome {
    /// No run had taken the ticket, and it was cleared: a run that begins later changes nothing. A run that failed
    /// before it took the ticket kept `error`.
    Withdrawn { error: KeptError },
    /// A run had taken the ticket; its process may not be gone yet.
    Taken,
}

/// How [`wait_for_step`] went; `error` is what the run kept, if it failed.
#[derive(Debug, Clone)]
pub enum WaitOutcome {
    /// A run took the ticket, its process is gone, and the report is there.
    Ended { error: KeptError },
    /// A run took the ticket and its process is gone, and there is no report: it ended before it created the
    /// report, and the step runs only once the report is there, so nothing of sshd's was changed.
    EndedWithoutReport { error: KeptError },
    /// No run had taken the ticket `bound` after the task was started, and it was withdrawn: a run that begins
    /// later changes nothing.
    Withdrawn { bound: Duration, error: KeptError },
}

/// How [`wait_for_step`] or [`withdraw_ticket`] failed.
#[derive(Debug)]
pub enum WaitError {
    /// The step file's lock could not be taken, so the error file was not read.
    Lock(anyhow::Error),
    /// A look or write failed holding the lock; `error` is what the run of `install`'s generation kept, read in that
    /// hold.
    Held { cause: anyhow::Error, error: KeptError },
}

/// `install`'s withdrawal of the ticket `generation`, holding the lock `held`, after a start of the task that failed
/// but may still have queued the run. The record stays. A failure carries the error the run of `generation` kept, read
/// in the same hold ([`WaitError::Held`]).
pub fn withdraw_ticket(mut held: impl HeldStepFile, generation: Generation) -> Result<WithdrawOutcome, WaitError> {
    match clear_ticket(&mut held) {
        Ok(true) => Ok(WithdrawOutcome::Withdrawn {
            error: kept_error(&mut held, generation),
        }),
        Ok(false) => Ok(WithdrawOutcome::Taken),
        Err(cause) => Err(WaitError::Held {
            cause,
            error: kept_error(&mut held, generation),
        }),
    }
}

/// [`withdraw_ticket`]'s read and write: `false` when a run had taken the ticket, and nothing was written.
fn clear_ticket(held: &mut impl HeldStepFile) -> anyhow::Result<bool> {
    let file = held.read()?;
    if file.ticket.is_none() {
        ensure_taken_by_a_run(&file)?;
        return Ok(false);
    }
    held.write(&StepFile { ticket: None, ..file })?;
    Ok(true)
}

/// The error the run of `generation` kept, read holding the lock `held`. The error file holds `<generation> <error>`
/// as the verb wrote it last; anything else (another generation's, the empty file `install` makes, a write cut short
/// before the error) is not this run's.
fn kept_error(held: &mut impl HeldStepFile, generation: Generation) -> KeptError {
    match held.kept_error() {
        Ok(text) => match text
            .as_deref()
            .and_then(|text| text.strip_prefix(&format!("{generation} ")))
        {
            Some(error) if !error.is_empty() => KeptError::Kept(error.to_owned()),
            _ => KeptError::Nothing,
        },
        Err(e) => KeptError::Unreadable(Rc::new(e)),
    }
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
///
/// The hold that decides the end also reads the error the run of `generation` kept, which the end carries; so does
/// a hold in which the wait fails, whose failure carries it ([`WaitError::Held`]).
pub fn wait_for_step<H: HeldStepFile>(
    generation: Generation,
    bound: Duration,
    mut now: impl FnMut() -> Instant,
    mut lock: impl FnMut(&mut dyn FnMut()) -> anyhow::Result<H>,
    mut gone: impl FnMut(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()>,
    reported: impl FnOnce() -> anyhow::Result<bool>,
    mut pause: impl FnMut(),
) -> Result<WaitOutcome, WaitError> {
    let since = now();
    loop {
        let mut held = lock(&mut || {}).map_err(WaitError::Lock)?;
        let file = match last_process_gone(&mut held, &mut gone, &mut || {}) {
            Ok(file) => file,
            Err(cause) => {
                let error = kept_error(&mut held, generation);
                return Err(WaitError::Held { cause, error });
            }
        };
        if file.ticket.is_none() {
            let error = kept_error(&mut held, generation);
            return match ensure_taken_by_a_run(&file).and_then(|()| reported()) {
                Ok(true) => Ok(WaitOutcome::Ended { error }),
                Ok(false) => Ok(WaitOutcome::EndedWithoutReport { error }),
                Err(cause) => Err(WaitError::Held { cause, error }),
            };
        }
        if now().duration_since(since) >= bound {
            let withdrawn = held.write(&StepFile { ticket: None, ..file });
            let error = kept_error(&mut held, generation);
            return match withdrawn {
                Ok(()) => Ok(WaitOutcome::Withdrawn { bound, error }),
                Err(cause) => Err(WaitError::Held { cause, error }),
            };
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
    let file = last_process_gone(&mut held, gone, waiting)?;
    Ok((held, file))
}

/// The step file, read holding its lock `held`, once the process it records is gone (`gone`, which calls `waiting`
/// before it waits).
fn last_process_gone(
    held: &mut impl HeldStepFile,
    gone: impl FnOnce(&StepProcess, &mut dyn FnMut()) -> anyhow::Result<()>,
    waiting: &mut dyn FnMut(),
) -> anyhow::Result<StepFile> {
    let file = held.read()?;
    if let Some(process) = &file.record {
        gone(process, waiting)?;
    }
    Ok(file)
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
