//! provision::sshd_task::system — the Task Scheduler, the step file and the report file behind [`SshdTask`], and the
//! verb's side of the step file.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;

use super::step_file::{Generation, HeldStepFile, StepFile, StepProcess, with_removal_advice};
use super::{
    SshdTask, WithdrawOutcome, hand_over, issue_ticket, take_turn, wait_for_earlier_step, wait_for_step,
    withdraw_ticket, write_report,
};
use crate::agent_lock::UserLock;
use crate::provision::Say;
use crate::provision::layout::Layout;
use crate::provision::procwait::{self, Process};
use crate::provision::schtasks::{INSTALL_SSHD_TASK, WaitOutcome, install_sshd_task_xml};
use crate::provision::sshd_config::LineKind;
use crate::provision::taskscheduler;

/// The task's permissions: SYSTEM and Administrators full control, nobody else anything. The task runs code as
/// SYSTEM, so whoever can edit it can run code as SYSTEM.
const TASK_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Where the production report is.
pub fn report_path() -> PathBuf {
    Layout::production().install_sshd_report_path()
}

/// The step file at `path`, held under its lock by `holder`; read and written through the handle that holds it.
struct LockedStepFile {
    lock: UserLock,
    path: PathBuf,
    holder: Holder,
}

/// Which side holds the step file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holder {
    /// `install`, which every later `install` repeats: a file that does not parse is said with how to remove it.
    Install,
    /// The verb, run by the task, which nobody reads at once.
    Verb,
}

impl LockedStepFile {
    /// `install`'s side: make the file private to SYSTEM and Administrators, or check that it is, then take its lock,
    /// waiting while another holds it (`on_wait` is called first, once). A file a standard user could open could be
    /// held by one for ever.
    fn ensure(path: &Path, on_wait: &mut dyn FnMut()) -> anyhow::Result<LockedStepFile> {
        crate::acl::ensure_admin_only_file(path)?;
        let file = open_existing(path)?.with_context(|| format!("{} was removed as it was opened", path.display()))?;
        LockedStepFile::lock(file, path, Holder::Install, on_wait)
    }

    /// The verb's side: the file `install` made, locked, or `None` if it is not there. It is never made here.
    fn existing(path: &Path) -> anyhow::Result<Option<LockedStepFile>> {
        match open_existing(path)? {
            Some(file) => LockedStepFile::lock(file, path, Holder::Verb, &mut || {}).map(Some),
            None => Ok(None),
        }
    }

    fn lock(file: File, path: &Path, holder: Holder, on_wait: &mut dyn FnMut()) -> anyhow::Result<LockedStepFile> {
        Ok(LockedStepFile {
            lock: UserLock::acquire_open(file, path, on_wait)?,
            path: path.to_owned(),
            holder,
        })
    }
}

/// `path` opened to read and write; `None` if there is no such file.
fn open_existing(path: &Path) -> anyhow::Result<Option<File>> {
    match std::fs::OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("open {}", path.display())),
    }
}

impl HeldStepFile for LockedStepFile {
    fn read(&mut self) -> anyhow::Result<StepFile> {
        let mut file: &File = self.lock.file();
        let mut text = Vec::new();
        file.seek(SeekFrom::Start(0))
            .and_then(|_| file.read_to_end(&mut text))
            .with_context(|| format!("read {}", self.path.display()))?;
        StepFile::parse(&self.path, &text).map_err(|e| match self.holder {
            Holder::Install => with_removal_advice(e),
            Holder::Verb => e,
        })
    }

    fn write(&mut self, step: &StepFile) -> anyhow::Result<()> {
        let text = step.render();
        let written = self
            .lock
            .file()
            .seek_write(text.as_bytes(), 0)
            .with_context(|| format!("write {}", self.path.display()))?;
        anyhow::ensure!(
            written == text.len(),
            "wrote {written} of the {} bytes of {}",
            text.len(),
            self.path.display()
        );
        Ok(())
    }
}

/// The Task Scheduler's task, run from `exe`, with its report at `report` and its step file at `step`.
struct SystemTask<'a> {
    exe: &'a Path,
    report: &'a Path,
    step: &'a Path,
}

impl SshdTask for SystemTask<'_> {
    fn register(&mut self) -> anyhow::Result<()> {
        // What an earlier run reported is not this run's.
        match std::fs::remove_file(self.report) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e)
                    .with_context(|| format!("remove the report of an earlier run, {}", self.report.display()));
            }
            _ => {}
        }
        let generation = Generation::from_u128(
            windows::core::GUID::new()
                .context("make the generation of the run")?
                .to_u128(),
        );
        issue_ticket(LockedStepFile::ensure(self.step, &mut || {})?, generation)?;
        let exe = self.exe.to_string_lossy();
        taskscheduler::register_system_task(INSTALL_SSHD_TASK, &install_sshd_task_xml(&exe, generation), TASK_SDDL)
    }

    fn run(&mut self) -> anyhow::Result<()> {
        taskscheduler::run_task(INSTALL_SSHD_TASK)
    }

    fn withdraw(&mut self, on_wait: &mut dyn FnMut()) -> anyhow::Result<WithdrawOutcome> {
        withdraw_ticket(LockedStepFile::ensure(self.step, on_wait)?)
    }

    fn wait(&mut self) -> anyhow::Result<WaitOutcome> {
        let report = self.report;
        wait_for_step(
            procwait::EXIT_BOUND,
            |on_wait| LockedStepFile::ensure(self.step, on_wait),
            wait_until_gone,
            || {
                report
                    .try_exists()
                    .with_context(|| format!("tell whether the report {} is there", report.display()))
            },
            || std::thread::sleep(Duration::from_millis(procwait::BETWEEN_LOOKS.into())), // sleep-ok: the pause between two looks; its expiry proves nothing
        )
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
    let step = layout.install_sshd_step_path();
    let mut task = SystemTask {
        exe,
        report: &report,
        step: &step,
    };
    hand_over(&mut task, &report, exe, say);
}

/// The wait for the run of an earlier `install`, over the production step file: see [`wait_for_earlier_step`].
pub fn wait_for_earlier_sshd_run(waiting: &mut dyn FnMut()) -> anyhow::Result<()> {
    let step = Layout::production().install_sshd_step_path();
    wait_for_earlier_step(
        |on_wait| LockedStepFile::ensure(&step, on_wait),
        wait_until_gone,
        waiting,
    )
}

/// The verb's side, the run of `generation`: [`take_turn`] over the production step file, whose step is `step`,
/// written to the production report ([`write_report`]).
pub fn run_sshd_step(generation: Generation, step: impl FnOnce(&mut dyn FnMut(LineKind, &str))) -> anyhow::Result<()> {
    let layout = Layout::production();
    let path = layout.install_sshd_step_path();
    take_turn(
        || LockedStepFile::existing(&path),
        generation,
        this_process()?,
        wait_until_gone,
        || write_report(&layout.install_sshd_report_path(), step),
    )
}

/// This process, as the step file records it.
fn this_process() -> anyhow::Result<StepProcess> {
    let pid = std::process::id();
    let process = Process::open(pid)?.with_context(|| format!("open this process ({pid})"))?;
    StepProcess::new(pid, process.started()?)
}

fn wait_until_gone(process: &StepProcess, running: &mut dyn FnMut()) -> anyhow::Result<()> {
    procwait::wait_until_gone(process.pid(), process.started(), running)
}

#[cfg(test)]
#[path = "system_tests.rs"]
mod system_tests;
