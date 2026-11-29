//! provision::sshd_task::system — the Task Scheduler, the step file and the report file behind [`SshdTask`], and the
//! verb's side of the step file.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;

use super::step_file::{Generation, HeldStepFile, StepFile, StepProcess, with_removal_advice};
use super::{
    SshdTask, WaitError, WaitOutcome, WithdrawOutcome, hand_over, issue_ticket, take_turn, wait_for_earlier_step,
    wait_for_step, withdraw_ticket, write_report,
};
use crate::agent_lock::UserLock;
use crate::provision::Say;
use crate::provision::layout::Layout;
use crate::provision::procwait::{self, Process};
use crate::provision::schtasks::{INSTALL_SSHD_TASK, install_sshd_task_xml};
use crate::provision::sshd_config::LineKind;
use crate::provision::taskscheduler;

/// The task's permissions: SYSTEM and Administrators full control, nobody else anything. The task runs code as
/// SYSTEM, so whoever can edit it can run code as SYSTEM.
const TASK_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Where the production report is.
pub fn report_path() -> PathBuf {
    Layout::production().install_sshd_report_path()
}

/// The step file at `path`, held under its lock by `holder`; read and written through the handle that holds it. The
/// error file at `error` is read and written only while it is held.
struct LockedStepFile {
    lock: UserLock,
    path: PathBuf,
    error: PathBuf,
    holder: Holder,
}

/// Which side holds the step file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holder {
    /// `install`: its error for a file that does not parse says how to remove it, since every later `install` would
    /// stop on it.
    Install,
    /// The verb, run by the task: nobody sees its error as it happens, so no advice is added.
    Verb,
}

impl LockedStepFile {
    /// `install`'s side before it writes its ticket: make the file private to SYSTEM and Administrators, or check
    /// that it is, then [`for_install`](LockedStepFile::for_install). A file a standard user could open could be held
    /// by one for ever.
    fn ensure(path: &Path, error: &Path, on_wait: &mut dyn FnMut()) -> anyhow::Result<LockedStepFile> {
        crate::acl::ensure_admin_only_file(path)?;
        LockedStepFile::for_install(path, error, on_wait)
    }

    /// `install`'s side of the file that is there: its lock, waiting while another holds it (`on_wait` is called
    /// first, once). A file that is not there is an error, and none is made.
    fn for_install(path: &Path, error: &Path, on_wait: &mut dyn FnMut()) -> anyhow::Result<LockedStepFile> {
        let file = open_existing(path)?.with_context(|| format!("{} is not there", path.display()))?;
        LockedStepFile::lock(file, path, error, Holder::Install, on_wait)
    }

    /// The verb's side: the file `install` made, locked, or `None` if it is not there. It is never made here.
    fn existing(path: &Path, error: &Path) -> anyhow::Result<Option<LockedStepFile>> {
        match open_existing(path)? {
            Some(file) => LockedStepFile::lock(file, path, error, Holder::Verb, &mut || {}).map(Some),
            None => Ok(None),
        }
    }

    fn lock(
        file: File,
        path: &Path,
        error: &Path,
        holder: Holder,
        on_wait: &mut dyn FnMut(),
    ) -> anyhow::Result<LockedStepFile> {
        Ok(LockedStepFile {
            lock: UserLock::acquire_open(file, path, on_wait)?,
            path: path.to_owned(),
            error: error.to_owned(),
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

    fn keep_error(&mut self, text: &str) -> anyhow::Result<()> {
        let path = &self.error;
        let file = open_existing(path)?.with_context(|| format!("{} is not there", path.display()))?;
        file.set_len(0).with_context(|| format!("empty {}", path.display()))?;
        let written = file
            .seek_write(text.as_bytes(), 0)
            .with_context(|| format!("write {}", path.display()))?;
        anyhow::ensure!(
            written == text.len(),
            "wrote {written} of the {} bytes of {}",
            text.len(),
            path.display()
        );
        Ok(())
    }

    fn kept_error(&mut self) -> anyhow::Result<Option<String>> {
        let path = &self.error;
        let Some(mut file) = open_existing(path)? else {
            return Ok(None);
        };
        let mut text = Vec::new();
        file.read_to_end(&mut text)
            .with_context(|| format!("read {}", path.display()))?;
        Ok(Some(String::from_utf8_lossy(&text).into_owned()))
    }
}

/// The Task Scheduler's task, run from `exe`, with its report at `report`, its step file at `step` and the error of
/// a failed run at `error`.
struct SystemTask<'a> {
    exe: &'a Path,
    report: &'a Path,
    step: &'a Path,
    error: &'a Path,
}

impl SshdTask for SystemTask<'_> {
    fn register(&mut self) -> anyhow::Result<Generation> {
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
        // The error file is made once and never removed: an earlier run's error is read only for its own generation.
        crate::acl::ensure_admin_only_file(self.error)?;
        issue_ticket(LockedStepFile::ensure(self.step, self.error, &mut || {})?, generation)?;
        let exe = self.exe.to_string_lossy();
        taskscheduler::register_system_task(INSTALL_SSHD_TASK, &install_sshd_task_xml(&exe, generation), TASK_SDDL)?;
        Ok(generation)
    }

    fn run(&mut self) -> anyhow::Result<()> {
        taskscheduler::run_task(INSTALL_SSHD_TASK)
    }

    fn withdraw(&mut self, generation: Generation, on_wait: &mut dyn FnMut()) -> Result<WithdrawOutcome, WaitError> {
        withdraw_ticket(
            LockedStepFile::for_install(self.step, self.error, on_wait).map_err(WaitError::Lock)?,
            generation,
        )
    }

    fn wait(&mut self, generation: Generation) -> Result<WaitOutcome, WaitError> {
        let report = self.report;
        wait_for_step(
            generation,
            procwait::EXIT_BOUND,
            Instant::now,
            |on_wait| LockedStepFile::for_install(self.step, self.error, on_wait),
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
    let error = layout.install_sshd_error_path();
    let mut task = SystemTask {
        exe,
        report: &report,
        step: &step,
        error: &error,
    };
    hand_over(&mut task, &report, exe, say);
}

/// The wait for the run of an earlier `install`, over the production step file: see [`wait_for_earlier_step`].
pub fn wait_for_earlier_sshd_run(waiting: &mut dyn FnMut()) -> anyhow::Result<()> {
    let layout = Layout::production();
    let (step, error) = (layout.install_sshd_step_path(), layout.install_sshd_error_path());
    wait_for_earlier_step(
        |on_wait| LockedStepFile::ensure(&step, &error, on_wait),
        wait_until_gone,
        waiting,
    )
}

/// The verb's side, the run of `generation`: [`take_turn`] over the production step file, whose step is `step`,
/// written to the production report ([`write_report`]). Its failure once it holds the step file's lock is kept in
/// the error file `install` made, for `install` to quote, unless the ticket it read is another generation's (it does
/// nothing then). A run that cannot open or lock the step file keeps no error:
/// it changed nothing of sshd's, `install`'s warning says so, and `install` run again starts a new run.
pub fn run_sshd_step(generation: Generation, step: impl FnOnce(&mut dyn FnMut(LineKind, &str))) -> anyhow::Result<()> {
    run_sshd_step_in(&Layout::production(), generation, step)
}

/// [`run_sshd_step`] in `layout`.
fn run_sshd_step_in(
    layout: &Layout,
    generation: Generation,
    step: impl FnOnce(&mut dyn FnMut(LineKind, &str)),
) -> anyhow::Result<()> {
    let (path, error) = (layout.install_sshd_step_path(), layout.install_sshd_error_path());
    take_turn(
        || LockedStepFile::existing(&path, &error),
        generation,
        this_process,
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
