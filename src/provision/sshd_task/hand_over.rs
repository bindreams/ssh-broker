//! provision::sshd_task::hand_over — `install`'s side of the sshd step: the task's registration, its start, the
//! wait for it, and what is said of the report it wrote.

use std::path::Path;

use super::step_file::Generation;
use super::{KeptError, Report, WaitError, WaitOutcome, WithdrawOutcome};
use crate::provision::schtasks::{INSTALL_SSHD_TASK, end_and_remove_install_sshd_task};
use crate::provision::sshd_config::CHECK_SSHD;
use crate::provision::{Say, Stream};

/// What the hand-over needs of the Task Scheduler and the report.
pub trait SshdTask {
    /// Register the task, replacing a copy an earlier `install` left behind, with a fresh ticket for its run, and
    /// clear the report of an earlier run. Returns the generation of the ticket.
    fn register(&mut self) -> anyhow::Result<Generation>;
    /// Start the task and return without waiting for it.
    fn run(&mut self) -> anyhow::Result<()>;
    /// Withdraw the ticket `generation` after a [`run`](SshdTask::run) that failed (see
    /// [`withdraw_ticket`](super::withdraw_ticket)), taking the step file's lock; `on_wait` is called once before it
    /// waits for a run that holds it.
    fn withdraw(&mut self, generation: Generation, on_wait: &mut dyn FnMut()) -> Result<WithdrawOutcome, WaitError>;
    /// Wait for the run of `generation` that [`run`](SshdTask::run) started to end (see
    /// [`wait_for_step`](super::wait_for_step)).
    fn wait(&mut self, generation: Generation) -> Result<WaitOutcome, WaitError>;
    /// The report the verb wrote.
    fn report(&mut self) -> anyhow::Result<String>;
    /// Delete the task.
    fn remove(&mut self) -> anyhow::Result<()>;
}

/// Beginning of the line that says the step is the task's; a caller that ends `install` once the step is the task's
/// waits for it.
pub const HANDED_OVER_PREFIX: &str = "Setting up sshd to accept SSH_BROKER_ELEVATION";

/// The step line: what is about to happen to sshd, that a connection over SSH may drop, and where what the step
/// does is written. It is all the person has while the task runs and when the connection drops, so it names the
/// `report`. It does not name `doctor`: after a dropped connection the person reconnects unelevated, where
/// `doctor` does not judge the sshd row.
pub fn step_line(report: &Path) -> String {
    format!(
        "{HANDED_OVER_PREFIX}; sshd may be restarted, and a connection over SSH may drop now. What the step does is \
         written to {}...",
        report.display()
    )
}

/// Hand the sshd step to the task, wait for it, and say on `say` what a person needs of it. `exe` is the installed
/// exe, `report` the file the task writes.
///
/// The step line (stdout) is said right after the task is started and before the wait, so an `install` ended from
/// there on leaves the step to the task. When the run has ended, each warning of the report is said on
/// stderr, and the task is removed; the notes of the report stay in the report.
///
/// A start that fails may still have queued the run, so the run's ticket is withdrawn first. If a run had already
/// taken it, the hand-over goes on as for a start that worked, without the start's error. A withdrawal that finds a
/// run holding the step file says the step line before it waits for it.
///
/// Its own failures are warnings on stderr and never fail `install`. When it cannot tell the run has ended (a failed
/// wait or withdrawal), the task stays registered and the warning says how to end and remove it; otherwise the task
/// is removed. The warning of a run that changed nothing, or whose report has no closing line or cannot be read, and
/// that of a wait or withdrawal that failed holding the step file's lock, is followed by the error the run of this
/// `install`'s generation kept, if it kept one.
pub fn hand_over(task: &mut dyn SshdTask, report: &Path, exe: &Path, say: &mut Say<'_>) {
    let generation = match task.register() {
        Ok(generation) => generation,
        Err(e) => {
            say(
                Stream::Err,
                &not_set_up(&format!("the task {INSTALL_SSHD_TASK} could not be registered: {e:#}")),
            );
            return;
        }
    };
    let mut step_said = false;
    if let Err(start) = task.run() {
        // The start may have queued the run all the same; a run that took its turn first did the step.
        let withdrawn = task.withdraw(generation, &mut || {
            say(Stream::Out, &step_line(report));
            step_said = true;
        });
        match withdrawn {
            Ok(WithdrawOutcome::Withdrawn { error }) => {
                say(
                    Stream::Err,
                    &not_set_up(&format!("the task {INSTALL_SSHD_TASK} could not be started: {start:#}")),
                );
                say_step_error(&error, say);
                remove(task, say);
                return;
            }
            Ok(WithdrawOutcome::Taken) => {}
            Err(failed) => {
                let (WaitError::Lock(withdraw) | WaitError::Held { cause: withdraw, .. }) = &failed;
                say(
                    Stream::Err,
                    &may_still_run(
                        &format!(
                            "the task {INSTALL_SSHD_TASK} could not be started ({start:#}) and its turn could not be \
                             withdrawn ({withdraw:#})"
                        ),
                        report,
                    ),
                );
                if let WaitError::Held { error, .. } = &failed {
                    say_step_error(error, say);
                }
                return;
            }
        }
    }
    if !step_said {
        say(Stream::Out, &step_line(report));
    }
    let mut warn = |text: &str| say(Stream::Err, text);

    let error = match task.wait(generation) {
        Ok(WaitOutcome::Ended { error }) => error,
        Ok(WaitOutcome::EndedWithoutReport { error }) => {
            warn(&not_set_up(&format!(
                "the run of the task {INSTALL_SSHD_TASK} ended without creating its report, {}, and its step runs \
                 only once the report is there",
                report.display()
            )));
            say_step_error(&error, say);
            remove(task, say);
            return;
        }
        Ok(WaitOutcome::Withdrawn { bound, error }) => {
            warn(&not_set_up(&format!(
                "no run of the task {INSTALL_SSHD_TASK} took its turn within {} s of the task being started; its turn \
                 was withdrawn, so a run that starts later changes nothing",
                bound.as_secs()
            )));
            say_step_error(&error, say);
            remove(task, say);
            return;
        }
        Err(failed) => {
            let (WaitError::Lock(e) | WaitError::Held { cause: e, .. }) = &failed;
            warn(&may_still_run(
                &format!("waiting for the task {INSTALL_SSHD_TASK} failed ({e:#})"),
                report,
            ));
            if let WaitError::Held { error, .. } = &failed {
                say_step_error(error, say);
            }
            return;
        }
    };

    // A process that ends before the step (a panic, `schtasks /End`) leaves no closing line.
    match task.report() {
        Ok(text) => {
            let report_read = Report::parse(&text);
            if report_read.complete {
                for text in report_read.warnings() {
                    warn(text);
                }
            } else {
                warn(&format!(
                    "the report of the task {INSTALL_SSHD_TASK} has no closing line: the task was ended before its \
                     step finished, or a line of the report could not be written. {CHECK_SSHD} The lines the step \
                     had written, if any, follow."
                ));
                if report_read.lines.is_empty() {
                    warn(&format!("the task {INSTALL_SSHD_TASK} had said nothing"));
                }
                for line in &report_read.lines {
                    warn(&line.text);
                }
                say_step_error(&error, say);
            }
        }
        // The wait ended with the report there.
        Err(e) => {
            warn(&format!(
                "the report of the task {INSTALL_SSHD_TASK}, {}, could not be read ({e:#}). Whether sshd accepts \
                 SSH_BROKER_ELEVATION and is running is not known: `{} doctor`, run elevated by an administrator, \
                 says whether sshd accepts it, and `sc query sshd` shows whether sshd runs",
                report.display(),
                exe.display()
            ));
            say_step_error(&error, say);
        }
    }
    remove(task, say);
}

/// The error the run kept, if it kept one, on stderr after the warning of what came of the run.
fn say_step_error(error: &KeptError, say: &mut Say<'_>) {
    match error {
        KeptError::Nothing => {}
        KeptError::Kept(error) => say(Stream::Err, &format!("the step's error: {error}")),
        KeptError::Unreadable(e) => say(Stream::Err, &format!("the step's error could not be read ({e:#})")),
    }
}

/// What becomes of a task left registered and its run (see `flow::wait_for_earlier_sshd_step`).
const NEXT_INSTALL_REPLACES_IT: &str = "The next install waits for the task's run to end and then replaces the task.";

/// The warning of a task left registered because whether its run will end, or has, is not known (`why`, what
/// failed): it may still run, and writes `report`.
fn may_still_run(why: &str, report: &Path) -> String {
    format!(
        "{why}; it may still run. Its report is {}. {NEXT_INSTALL_REPLACES_IT} End and remove the task {} when it \
         is not wanted; if the step has started meanwhile, ending it can leave sshd stopped. {CHECK_SSHD}",
        report.display(),
        end_and_remove_install_sshd_task()
    )
}

/// The warning of a step that did not change sshd, `why` being what happened to the task.
fn not_set_up(why: &str) -> String {
    format!(
        "sshd was not set up to accept {}: {why}. Nothing of sshd's was changed; `ssh-broker elevate` works without \
         it.",
        crate::protocol::ElevationPolicy::VARIABLE
    )
}

fn remove(task: &mut dyn SshdTask, say: &mut Say<'_>) {
    if let Err(e) = task.remove() {
        say(
            Stream::Err,
            &format!(
                "the task {INSTALL_SSHD_TASK} could not be removed ({e:#}); it has no trigger and runs nothing by \
                 itself, and the next install replaces it."
            ),
        );
    }
}

#[cfg(test)]
#[path = "hand_over_tests.rs"]
mod hand_over_tests;
