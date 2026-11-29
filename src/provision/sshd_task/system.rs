//! provision::sshd_task::system — the Task Scheduler, the report file and the step's lock behind [`SshdTask`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;

use super::{SshdTask, hand_over, wait_for_step};
use crate::provision::Say;
use crate::provision::layout::Layout;
use crate::provision::schtasks::{INSTALL_SSHD_TASK, WaitOutcome, install_sshd_task_xml};
use crate::provision::taskscheduler;
use crate::provision::{install_lock, procwait};

/// The task's permissions: SYSTEM and Administrators full control, nobody else anything. The task runs code as
/// SYSTEM, so whoever can edit it can run code as SYSTEM.
const TASK_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Where the production report is.
pub fn report_path() -> PathBuf {
    Layout::production().install_sshd_report_path()
}

/// The Task Scheduler's task, run from `exe`, with its report at `report` and the step's lock at `lock`.
struct SystemTask<'a> {
    exe: &'a Path,
    report: &'a Path,
    lock: &'a Path,
}

impl SshdTask for SystemTask<'_> {
    fn register(&mut self) -> anyhow::Result<()> {
        // What an earlier run reported is not this run's: the report is the proof that this run launched.
        match std::fs::remove_file(self.report) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e)
                    .with_context(|| format!("remove the report of an earlier run, {}", self.report.display()));
            }
            _ => {}
        }
        let exe = self.exe.to_string_lossy();
        taskscheduler::register_system_task(INSTALL_SSHD_TASK, &install_sshd_task_xml(&exe), TASK_SDDL)
    }

    fn run(&mut self) -> anyhow::Result<()> {
        taskscheduler::run_task(INSTALL_SSHD_TASK)
    }

    fn wait(&mut self) -> anyhow::Result<WaitOutcome> {
        wait_for_sshd_step(self.report, self.lock, &mut || {})
    }

    fn report(&mut self) -> anyhow::Result<String> {
        let bytes = std::fs::read(self.report).with_context(|| format!("read {}", self.report.display()))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn remove(&mut self) -> anyhow::Result<()> {
        taskscheduler::delete_task(INSTALL_SSHD_TASK).map(drop)
    }
}

/// Hand `install`'s sshd step to the task that runs `exe` (the installed one), and say what it did on `say`.
/// See [`hand_over`].
pub fn hand_over_sshd_step(layout: &Layout, exe: &Path, say: &mut Say<'_>) {
    let report = layout.install_sshd_report_path();
    let lock = layout.install_sshd_lock_path();
    let mut task = SystemTask {
        exe,
        report: &report,
        lock: &lock,
    };
    hand_over(&mut task, &report, exe, say);
}

/// Wait for the run of the sshd step that the task was last started for: [`wait_for_step`] over the report at
/// `report` and the step's lock at `lock`, under the bound [`procwait::EXIT_BOUND`]. `waiting` is called once, on
/// the first look that finds the run not ended.
fn wait_for_sshd_step(report: &Path, lock: &Path, waiting: &mut dyn FnMut()) -> anyhow::Result<WaitOutcome> {
    wait_for_step(
        procwait::EXIT_BOUND,
        || {
            report
                .try_exists()
                .with_context(|| format!("tell whether the report {} is there", report.display()))
        },
        |on_held| install_lock::acquire(lock, on_held).map(drop),
        || std::thread::sleep(Duration::from_millis(procwait::BETWEEN_LOOKS.into())), // sleep-ok: the pause between two looks; its expiry proves nothing
        waiting,
    )
}

/// Wait for a run of the sshd step that an earlier `install` started, with the production report and lock:
/// [`wait_for_sshd_step`] while the task is registered. A task that is not registered has no run to wait
/// for: the `install` that registered it removed it once its run had ended.
pub fn wait_for_registered_sshd_step(waiting: &mut dyn FnMut()) -> anyhow::Result<WaitOutcome> {
    if taskscheduler::task_xml(INSTALL_SSHD_TASK)?.is_none() {
        return Ok(WaitOutcome::Ended);
    }
    let layout = Layout::production();
    wait_for_sshd_step(
        &layout.install_sshd_report_path(),
        &layout.install_sshd_lock_path(),
        waiting,
    )
}
