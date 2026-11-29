//! Helpers shared by the unit tests on every host: the elevation policies a login can ask for, a closed standard
//! stream, a client's stderr without its line break, and the stand-in for the sshd step's task. The Windows-only helpers are in the `windows` submodule, re-exported here.

use crate::protocol::ElevationPolicy;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

pub const POLICIES: [ElevationPolicy; 4] = [
    ElevationPolicy::Never,
    ElevationPolicy::Prompt,
    ElevationPolicy::AutoApprove,
    ElevationPolicy::Always,
];

/// Every answer a login can give: each of the four policies, and none.
pub fn asked_policies() -> impl Iterator<Item = Option<ElevationPolicy>> {
    POLICIES.map(Some).into_iter().chain([None])
}

/// A standard stream that has been closed, as by a dropped SSH connection: every write and flush fails.
pub struct ClosedStream;

impl std::io::Write for ClosedStream {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
}

/// What a client of the agent wrote on `stderr`, without the line break before its own line (the last), which tests
/// that are not about that break leave alone.
pub fn said(stderr: impl Into<Vec<u8>>) -> String {
    let mut text = String::from_utf8(stderr.into()).unwrap();
    if let Some(at) = text.trim_end_matches('\n').rfind('\n') {
        text.remove(at);
    }
    text
}

/// What the stand-in task and the tests around it record, in order.
pub type TaskLog = std::rc::Rc<std::cell::RefCell<Vec<String>>>;

/// A stand-in for the Task Scheduler behind the sshd step: every call is pushed to `log` as `task: <call>`, and
/// each answer is what the test sets.
pub struct FakeSshdTask {
    pub log: TaskLog,
    pub register: Result<crate::provision::sshd_task::step_file::Generation, &'static str>,
    pub run: Result<(), &'static str>,
    /// A failure is as [`wait`](FakeSshdTask::wait)'s.
    pub withdraw: Result<crate::provision::sshd_task::WithdrawOutcome, FakeWaitFailure>,
    /// The withdrawal finds the step file's lock held, and waits for it (logged as `withdraw waited`).
    pub withdraw_waits: bool,
    pub wait: Result<crate::provision::sshd_task::WaitOutcome, FakeWaitFailure>,
    pub report: Result<String, &'static str>,
    pub remove: Result<(), &'static str>,
}

/// A failed withdrawal or wait of [`FakeSshdTask`]: the cause and, when it failed holding the lock, what the run kept
/// (`None`: it never held it).
pub type FakeWaitFailure = (&'static str, Option<crate::provision::sshd_task::KeptError>);

/// The failure `failure` states, as the task's withdrawal or wait returns it.
fn wait_error(failure: FakeWaitFailure) -> crate::provision::sshd_task::WaitError {
    use crate::provision::sshd_task::WaitError;
    let (cause, error) = failure;
    let cause = anyhow::anyhow!("{cause}");
    match error {
        None => WaitError::Lock(cause),
        Some(error) => WaitError::Held { cause, error },
    }
}

/// The generation [`FakeSshdTask::register`] answers by default, which its withdrawal and wait are handed back.
pub const FAKE_GENERATION: crate::provision::sshd_task::step_file::Generation =
    crate::provision::sshd_task::step_file::Generation::from_u128(0xaa);

impl FakeSshdTask {
    /// A task that works and whose step reported one note and closed its report.
    pub fn new(log: &TaskLog) -> FakeSshdTask {
        FakeSshdTask {
            log: std::rc::Rc::clone(log),
            register: Ok(FAKE_GENERATION),
            run: Ok(()),
            withdraw: Ok(crate::provision::sshd_task::WithdrawOutcome::Withdrawn {
                error: crate::provision::sshd_task::KeptError::Nothing,
            }),
            withdraw_waits: false,
            wait: Ok(crate::provision::sshd_task::WaitOutcome::Ended {
                error: crate::provision::sshd_task::KeptError::Nothing,
            }),
            report: Ok(format!(
                "sshd restarted; it accepts SSH_BROKER_ELEVATION\r\n{}\r\n",
                crate::provision::sshd_task::REPORT_END
            )),
            remove: Ok(()),
        }
    }

    fn call<T: Clone>(&self, name: &str, answer: &Result<T, &'static str>) -> anyhow::Result<T> {
        self.log.borrow_mut().push(format!("task: {name}"));
        answer.clone().map_err(|cause| anyhow::anyhow!("{cause}"))
    }

    /// The withdrawal and the wait are for the generation the registration answered.
    fn handed(&self, generation: crate::provision::sshd_task::step_file::Generation) {
        assert_eq!(
            Ok(generation),
            self.register,
            "the generation handed on is the one registered"
        );
    }
}

impl crate::provision::sshd_task::SshdTask for FakeSshdTask {
    fn register(&mut self) -> anyhow::Result<crate::provision::sshd_task::step_file::Generation> {
        self.call("register", &self.register)
    }
    fn run(&mut self) -> anyhow::Result<()> {
        self.call("run", &self.run)
    }
    fn withdraw(
        &mut self,
        generation: crate::provision::sshd_task::step_file::Generation,
        on_wait: &mut dyn FnMut(),
    ) -> Result<crate::provision::sshd_task::WithdrawOutcome, crate::provision::sshd_task::WaitError> {
        self.handed(generation);
        self.log.borrow_mut().push("task: withdraw".to_owned());
        let answer = self.withdraw.clone().map_err(wait_error);
        if self.withdraw_waits {
            on_wait();
            self.log.borrow_mut().push("task: withdraw waited".to_owned());
        }
        answer
    }
    fn wait(
        &mut self,
        generation: crate::provision::sshd_task::step_file::Generation,
    ) -> Result<crate::provision::sshd_task::WaitOutcome, crate::provision::sshd_task::WaitError> {
        self.handed(generation);
        self.log.borrow_mut().push("task: wait".to_owned());
        self.wait.clone().map_err(wait_error)
    }
    fn report(&mut self) -> anyhow::Result<String> {
        self.call("report", &self.report)
    }
    fn remove(&mut self) -> anyhow::Result<()> {
        self.call("remove", &self.remove)
    }
}

/// Input for a command's forwarder: ends at EOF, counts reads, and signals when dropped (the count is final then).
pub struct RecordedInput {
    data: std::io::Cursor<Vec<u8>>,
    dropped: std::sync::mpsc::Sender<()>,
    reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl RecordedInput {
    /// The input, the receiver that gets one message when it is dropped, and its read count.
    pub fn new(
        data: &[u8],
    ) -> (
        RecordedInput,
        std::sync::mpsc::Receiver<()>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (dropped, was_dropped) = std::sync::mpsc::channel();
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let input = RecordedInput {
            data: std::io::Cursor::new(data.to_vec()),
            dropped,
            reads: std::sync::Arc::clone(&reads),
        };
        (input, was_dropped, reads)
    }
}

impl std::io::Read for RecordedInput {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::io::Read::read(&mut self.data, buf)
    }
}

impl Drop for RecordedInput {
    fn drop(&mut self) {
        let _ = self.dropped.send(());
    }
}
