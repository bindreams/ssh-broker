//! Session on demand: the prompt path, the background agent and `logout`. Windows only;
//! **Elevated (CI only)**.
//!
//! These tests create throwaway local accounts, log them on and start processes under them. They
//! need an elevated administrator and refuse to run anywhere else, before they touch anything: run
//! them in CI, never on a workstation. Every test holds `machine::shared()` or
//! `machine::exclusive()` for as long as it touches machine-wide state.
#![cfg(windows)]

use ssh_broker::account::{self, AccountKind, LocalAccount};
use ssh_broker::logon::{self, LogonKind, LogonType};
use ssh_broker::userdir::{self, NoProfile};
use ssh_broker::winutil::OwnedHandle;
use windows::Win32::NetworkManagement::NetManagement::UF_ACCOUNTDISABLE;
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, TerminateProcess,
};

#[path = "common/account.rs"]
mod account_fixture;
#[path = "common/agent_conn.rs"]
mod agent_conn;
#[path = "common/bounded_wait.rs"]
mod bounded_wait;
#[path = "common/command_line_probe.rs"]
mod command_line_probe;
#[path = "common/desktop.rs"]
mod desktop;
#[path = "common/hard_errors.rs"]
mod hard_errors;
#[path = "common/job.rs"]
mod job;
#[path = "common/logon_session.rs"]
mod logon_session;
#[path = "common/machine.rs"]
mod machine;
#[path = "common/password.rs"]
mod password;
#[path = "common/process_list.rs"]
mod process_list;
#[path = "common/session_end.rs"]
mod session_end;
#[path = "common/stand_in.rs"]
mod stand_in;
#[path = "common/whoami_groups.rs"]
mod whoami_groups;

use account_fixture::Account;
use agent_conn::{AgentConn, BackgroundAgent, Finished};
use job::KillOnCloseJob;
use stand_in::file_signal::FileWaited;
use stand_in::{Kit, RealAgent, SeclogonGuard, start_shim, start_shim_as_service, start_shim_typing};
use whoami_groups::{TokenShown, logons_shown, token_shown};

/// The product's view of a fixture account.
fn account_of(account: &Account) -> LocalAccount {
    LocalAccount {
        name: account.name.clone(),
        sid: account.sid_text.clone(),
        kind: AccountKind::Local,
    }
}

// Account identity ---------------------------------------------------------------------------

/// Elevated (CI only).
/// Covers `userdir::profile_dir_of_token`.
#[test]
fn profile_dir_of_token_reports_no_profile_for_an_account_that_never_logged_on() {
    let _machine = machine::shared();
    let never = Account::create("nopro", false);
    let token = never.network_token();
    let err = userdir::profile_dir_of_token(token.0).unwrap_err();
    assert!(
        err.downcast_ref::<NoProfile>().is_some(),
        "an account without a profile must fail with NoProfile, got: {err:#}"
    );
}

/// Elevated (CI only).
/// Covers `account::account_named`.
#[test]
fn account_named_resolves_a_fixture_account_with_a_space_in_its_name() {
    let _machine = machine::shared();
    let name = format!("sb sp{:x}", std::process::id());
    let fixture = Account::create_named(&name, "Pw-Sp-Aa1!-x", false);
    let resolved = account::account_named(&name).unwrap();
    assert!(resolved.name.eq_ignore_ascii_case(&name), "{} != {name}", resolved.name);
    assert_eq!(resolved.sid, fixture.sid_text);
    assert_eq!(resolved.kind, AccountKind::Local);
}

// The logon call and what the shim sees of the agent it starts ---------------------------------

/// Elevated (CI only). The sshd shape: the shim is a network-logon token of a standard account in a
/// kill-on-close job. It starts the agent through the logon and learns that the agent serves from
/// the files it writes (the product's own `SocketWatch`), under that token; no named kernel object
/// is involved, because that token is refused every one.
/// Covers `logon::start_background_agent` and `SocketWatch` with the stand-in shim; the production
/// shim's own flow is covered only by `prompt_path_windows.rs`.
#[test]
fn a_network_token_shim_sees_the_agent_it_starts() {
    let _machine = machine::shared();
    let kit = Kit::new("rnet");
    let account = Account::create("rnet", true);
    let mut job = KillOnCloseJob::create();
    let shim = start_shim(&kit, &account, false, |shim| job.assign(shim.process.0));
    assert!(shim.result.starts_with("Ready"), "shim.result: {}", shim.result);
    assert_eq!(kit.agent_info("sid"), account.sid_text);
    assert_eq!(kit.agent_info("expect_user_matches"), "true");
    shim.process.wait();
    job.close();
}

/// Elevated (CI only). An administrator's shim runs at High integrity and starts the agent through a batch
/// logon: the agent runs elevated, and the shim learns that it serves from the files it writes.
/// Covers `logon::start_background_agent` (`Batch`) and `SocketWatch` with the stand-in shim; the production
/// shim's own flow is covered only by `prompt_path_windows.rs`.
#[test]
fn an_administrators_shim_sees_the_elevated_agent_it_starts() {
    let _machine = machine::shared();
    account_fixture::assert_elevated();
    let kit = Kit::new("radm");
    let account = Account::create("radm", true);
    account.make_administrator();
    let password = password::password(&account.password);
    let started = logon::start_background_agent(&account_of(&account), &password, &kit.exe, LogonKind::Batch)
        .unwrap_or_else(|e| panic!("logon failed: {e:?}"));
    assert_eq!(
        started.no_interactive_logon, None,
        "the logon says its hand-over failed"
    );
    let location = account.socket_location();
    stand_in::wait_for_serving_marker(&location, started.process.0);
    assert_eq!(
        kit.agent_info("elevated"),
        "true",
        "the agent started for an administrator runs with an elevated token"
    );
    assert_eq!(
        kit.agent_info("sid"),
        account.sid_text,
        "agent.error: {}",
        kit.read("agent.error")
    );
}

/// What `whoami /groups` shows in an unelevated session of `account`'s agent, which must be Medium and no
/// administrator's.
fn groups_of_an_unelevated_session(account: &Account) -> Finished {
    let mut session = AgentConn::connect(&account.socket_location(), &account.sid);
    session.start_exec("whoami.exe /groups");
    session.end_stdin();
    let done = session.read_to_end();
    let logs = || stand_in::read_logs(&account.socket_location());
    assert_eq!(done.exit, Some(0), "{}{}\n{}", done.stdout, done.stderr, logs());
    assert_eq!(
        token_shown(&done.stdout),
        TokenShown::new("Medium", "deny-only"),
        "{}",
        done.stdout
    );
    done
}

/// Elevated (CI only). The interactive logon arrives: the real agent that an administrator's shim starts runs the
/// unelevated sessions on it.
/// Covers `logon::start_background_agent` (`Batch`) and `logon_handover` between a shim's token and the real agent; the
/// production shim's own flow is covered only by `prompt_path_windows.rs`.
#[test]
fn the_agent_an_administrators_shim_starts_runs_unelevated_sessions_on_the_interactive_logon() {
    let _machine = machine::shared();
    account_fixture::assert_elevated();
    let kit = Kit::broker_with_helper("rhand");
    let account = Account::create("rhand", true);
    shim_logs_on_as(&kit, &account, LogonKind::Batch);
    let shim = start_shim(&kit, &account, false, |_| {});
    let shown = groups_of_an_unelevated_session(&account).stdout;
    assert_eq!(
        logons_shown(&shown),
        ["interactive"],
        "{shown}\nshim.result: {}\nshim.log:\n{}\nthe agent's log:\n{}",
        shim.result,
        kit.read("shim.log"),
        stand_in::read_logs(&account.socket_location())
    );
}

/// Elevated (CI only). An agent that is promised an interactive logon and gets none (the shim ended, or sent less than
/// a handle, or one that is not open here) serves all the same, its unelevated sessions on its own logon, and each of
/// them says so.
/// Covers the real agent's `agent::interactive`.
#[test]
fn an_agent_that_does_not_get_its_interactive_logon_serves_without_it() {
    let _machine = machine::shared();
    account_fixture::assert_elevated();
    let kit = Kit::copy_of_broker("rnohand");
    for (tag, sent) in [
        ("rnh0", &[][..]),
        ("rnh2", &[1, 2]),
        ("rnh4", &0x7FFF_FFF0u32.to_le_bytes()),
    ] {
        let account = Account::create(tag, true);
        account.make_administrator();
        let agent = RealAgent::start_awaiting_a_logon(&kit, &account, sent);
        stand_in::wait_for_serving_marker(&account.socket_location(), agent.process.process.0);
        let sessions = [(); 2].map(|()| groups_of_an_unelevated_session(&account));
        let logs = stand_in::read_logs(&account.socket_location());
        // The line without its reason, which is the agent's.
        let line = ssh_broker::offer::text::no_interactive_logon("");
        for Finished { stdout, stderr, .. } in &sessions {
            assert_eq!(logons_shown(stdout), ["network"], "{tag}: {stdout}\n{logs}");
            assert_eq!(stderr.matches(&line).count(), 1, "{tag}: {stderr}\n{logs}");
        }
        assert!(logs.contains("no interactive logon"), "{tag}: {logs}");
    }
}

/// Elevated (CI only). The interactive logon of an administrator is split by UAC, so the real agent
/// it starts has a filtered token and refuses to start: exit code 68, the record the shim reads.
/// Covers `agent_background::check_start` (`Refusal::Filtered`) through the real agent.
#[test]
fn an_agent_started_with_an_administrators_filtered_token_exits_68() {
    let _machine = machine::shared();
    account_fixture::assert_elevated();
    let kit = Kit::copy_of_broker("rf68");
    let account = Account::create("rf68", true);
    account.make_administrator();
    let password = password::password(&account.password);
    let started = logon::start_background_agent(&account_of(&account), &password, &kit.exe, LogonKind::Interactive)
        .unwrap_or_else(|e| panic!("logon failed: {e:?}"));
    // SAFETY: a valid process handle.
    let pid = unsafe { windows::Win32::System::Threading::GetProcessId(started.process.0) };
    let code = bounded_wait::wait_for_exit(
        started.process.0,
        pid,
        "the agent of an administrator's filtered token",
        bounded_wait::CHILD_EXIT_BOUND,
        &[],
    );
    assert_eq!(
        code,
        ssh_broker::agent_background::Refusal::Filtered.code() as u32,
        "the agent that refused ended with {code:#x}"
    );
}

/// Elevated (CI only). An account that may not log on as a batch job (a deny right here; an
/// administrator lacks the right only by policy) is told so by the logon: error 1385, which
/// `LogonFailure::right_not_granted` names, and no agent starts.
/// Covers `logon::log_on` through `logon::start_background_agent`.
#[test]
fn an_account_that_may_not_log_on_as_a_batch_job_gets_error_1385() {
    let _machine = machine::shared();
    account_fixture::assert_elevated();
    let kit = Kit::new("rbd");
    let account = Account::create("rbd", true);
    account.make_administrator();
    account.deny_batch_logon_right();
    let password = password::password(&account.password);
    let failure = logon::start_background_agent(&account_of(&account), &password, &kit.exe, LogonKind::Batch)
        .err()
        .expect("a denied batch logon must fail");
    assert!(failure.right_not_granted(), "{failure:?}");
}

/// An over-long password is refused by the batch logon, before it looks up the account, with the same
/// sentence `CreateProcessWithLogonW`'s refusal gets. Measured on `LogonUserW`: 257 units and up are
/// answered 206, 256 is read as a wrong password (1326). It names an account that does not exist, so it
/// changes nothing on the machine and runs anywhere.
/// Covers `logon::log_on` and `LogonFailure::from_win32` (206).
#[test]
fn an_over_long_password_on_the_batch_logon_is_told_it_is_too_long() {
    let nobody = LocalAccount {
        name: "no-such-account-for-a-long-password".into(),
        sid: "S-1-5-21-1-2-3-1".into(),
        kind: AccountKind::Local,
    };
    let at_the_limit = logon::log_on(&nobody, &password::password(&"a".repeat(256)), LogonType::Batch)
        .err()
        .expect("an unknown account cannot be logged on");
    assert_eq!(
        at_the_limit.code, 1326,
        "control: 256 units are not too long: {at_the_limit:?}"
    );
    let failure = logon::log_on(&nobody, &password::password(&"a".repeat(257)), LogonType::Batch)
        .err()
        .expect("an over-long password cannot be logged on");
    assert_eq!(failure.code, 206, "{failure:?}");
    assert_eq!(failure.reason, "the password is too long for Windows.");
}

/// The jobs of this test process, which every M3 case needs to be none: the case builds the caller's whole
/// chain of jobs itself, and a job the runner put the test in (nextest puts each test in one without
/// BREAKAWAY_OK, `cargo` puts what it runs in another, and the runner puts a step's processes in a third,
/// with no limits) holds the logon child and its probe whatever the case does, and never closes during the
/// test. So the M3 cases run from a one-shot scheduled task that starts this test binary
/// (`.github/workflows/ci.yaml`, "M3 tests outside any job"), and `nextest.toml` leaves them out. Returns
/// what was found, for the failure messages.
fn assert_test_process_is_in_no_job(case: &str) -> logon::CallerJob {
    let base = logon::CallerJob::of_this_process();
    assert_eq!(
        base,
        logon::CallerJob::NotInJob,
        "{case}: this test process is in a job ({base:?}), so the jobs the case builds are not the caller's whole \
         chain and nothing can be measured. Run the M3 cases from a process that is in no job (CI: a one-shot \
         scheduled task, see \"M3 tests outside any job\" in ci.yaml), not through nextest, cargo or a runner step: \
         `<test binary> m3_`"
    );
    base
}

/// Make the stand-in shim of `kit` log `account` on as `kind`: a batch logon is an administrator's, so the
/// account becomes one. The stand-in is told the logon, since the network token of the fixture account
/// does not say which one the real shim would pick.
fn shim_logs_on_as(kit: &Kit, account: &Account, kind: LogonKind) {
    if kind == LogonKind::Batch {
        account.make_administrator();
    }
    let name = match kind {
        LogonKind::Interactive => "interactive",
        LogonKind::Batch => "batch",
    };
    std::fs::write(kit.path("shim.logon"), name).unwrap();
}

/// What became of the logon child when its caller's job was closed.
enum M3Outcome {
    /// It acknowledged after the close.
    Survived,
    /// It was gone. `child` and `shim` are the exit codes of the logon child and of the caller (which
    /// the close certainly ended); `had_waited` says whether the child had recorded that it was
    /// waiting, which a process that ended by itself while waiting could not have skipped.
    Ended { child: u32, shim: u32, had_waited: bool },
}

/// The logons an M3 case runs under: an administrator's agent is started by the batch logon, anyone else's by
/// the interactive one, and each has to meet the caller's chain of jobs.
const M3_LOGONS: [LogonKind; 2] = [LogonKind::Interactive, LogonKind::Batch];

/// Run an M3 case under each of [`M3_LOGONS`] and hand each run to `check` with the label of the chain.
/// `jobs` makes the caller's chain afresh for each run. The batch run's account is an administrator.
fn m3_under_each_logon(tag: &str, chain: &str, jobs: impl Fn() -> Vec<KillOnCloseJob>, check: impl Fn(&M3Run, &str)) {
    for kind in M3_LOGONS {
        let tag = match kind {
            LogonKind::Interactive => tag.to_owned(),
            LogonKind::Batch => format!("{tag}b"),
        };
        let run = logon_child_after_the_callers_jobs_close(&tag, kind, jobs());
        check(&run, &format!("{chain} ({kind:?} logon)"));
    }
}

/// M3: the caller is a network-token process in `jobs`, outermost first (a chain of nested jobs when
/// there are several); it starts the logon child with `kind`, through the product's `start_background_agent`. The
/// child records that it is waiting; the jobs are closed, innermost first; then the child is told to
/// acknowledge. Both outcomes end the wait: it waits on the acknowledgement and on the child's exit.
///
/// Returns what became of the child, what the logon reported about its survival (`survival=...` in the
/// shim's report, the value the prompt path turns into a line for the user), and the child's job
/// membership as this test reads it from outside, before the jobs close.
fn logon_child_after_the_callers_jobs_close(tag: &str, kind: LogonKind, mut jobs: Vec<KillOnCloseJob>) -> M3Run {
    let base = assert_test_process_is_in_no_job(tag);
    let _machine = machine::shared();
    let kit = Kit::new(tag);
    let account = Account::create(tag, true);
    shim_logs_on_as(&kit, &account, kind);
    // The stand-in agent, once it is up, waits for the file `agent.go` and then writes `agent.ack`.
    std::fs::write(kit.path("agent.plan"), "").unwrap();

    // Started the way sshd starts a shell, so the shim's chain is the case's jobs and no more (the
    // Secondary Logon service adds a job of its own to what it starts).
    let shim = start_shim_as_service(&kit, &account, true, |shim| {
        // Suspended, before any job: the shim is in none, so the jobs assigned next are its whole chain.
        assert_eq!(
            logon::ChildJob::of_process(shim.process.0),
            logon::ChildJob::NotInJob,
            "{tag}: the shim was started in a job before the case put it in any, so the case's jobs are not its \
             whole chain"
        );
        for job in &jobs {
            job.assign(shim.process.0);
        }
    });
    assert!(shim.result.starts_with("Ready"), "shim.result: {}", shim.result);
    let reported = shim.result.clone();
    let agent_pid: u32 = kit.agent_info("pid").parse().unwrap();
    // SAFETY: a plain open by id; the handle is closed by `OwnedHandle`.
    let agent = OwnedHandle(
        unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                agent_pid,
            )
        }
        .unwrap_or_else(|e| panic!("open the logon child (pid {agent_pid}): {e}")),
    );
    // Close the job only once the child is waiting, so that nothing it does after the close is in doubt.
    match stand_in::file_signal::wait_for_file(
        &kit.path("agent.waiting"),
        Some(agent.0),
        Some(stand_in::SERVING_BOUND),
        "the logon child's record that it is waiting",
    ) {
        FileWaited::Appeared => {}
        FileWaited::ProcessEnded(code) => {
            panic!("the logon child (pid {agent_pid}) ended with {code:#x} before the job was closed")
        }
    }

    let membership = logon::ChildJob::of_process(agent.0);
    // Written by the shim before it reported; the probe, the caller's job and the claim are in it.
    let logon_log = kit.read("shim.log");

    if jobs.is_empty() {
        // No job holds the shim, so nothing ends it with a close: end it, as a connection that drops does.
        // SAFETY: a live process handle this test owns.
        unsafe { TerminateProcess(shim.process.process.0, 1) }.expect("end the shim");
    }
    for job in jobs.iter_mut().rev() {
        job.close();
    }
    // The close (or the end above) is what ends the shim; wait for that before the child is asked anything.
    let shim_code = shim.process.wait();

    stand_in::file_signal::publish(&kit.path("agent.go"), "go");
    match stand_in::file_signal::wait_for_file(
        &kit.path("agent.ack"),
        Some(agent.0),
        Some(stand_in::SERVING_BOUND),
        "the logon child's acknowledgement",
    ) {
        FileWaited::Appeared => M3Run {
            outcome: M3Outcome::Survived,
            reported,
            membership,
            base,
            logon_log,
        },
        FileWaited::ProcessEnded(child) => M3Run {
            outcome: M3Outcome::Ended {
                child,
                shim: shim_code,
                had_waited: kit.path("agent.waiting").is_file(),
            },
            reported,
            membership,
            base,
            logon_log,
        },
    }
}

/// What one M3 run measured.
struct M3Run {
    outcome: M3Outcome,
    /// The shim's report, which carries the logon's claim (`survival=...`).
    reported: String,
    /// Whether the child was in a job when the test looked, before any job closed.
    membership: logon::ChildJob,
    /// The jobs of the test process at the start of the case (none, or the case did not run).
    base: logon::CallerJob,
    /// The log lines of the logon in the shim: the caller's job, the probe's result, the claim.
    logon_log: String,
}

impl M3Run {
    /// Whether the child outlived its caller's jobs. A child that ended without having recorded that it
    /// was waiting ended by itself, which says nothing about the jobs: that is a failure of the run.
    fn survived(&self, chain: &str) -> bool {
        match &self.outcome {
            M3Outcome::Survived => true,
            M3Outcome::Ended { had_waited: true, .. } => false,
            M3Outcome::Ended {
                child,
                shim,
                had_waited: false,
            } => panic!(
                "{chain}: the logon child ended ({child:#x}; the caller's: {shim:#x}) without having recorded that it was waiting: {}",
                self.measured()
            ),
        }
    }

    /// Everything the run measured, for a failure message.
    fn measured(&self) -> String {
        let fate = match &self.outcome {
            M3Outcome::Survived => "the child survived its caller's jobs closing".to_string(),
            M3Outcome::Ended {
                child,
                shim,
                had_waited,
            } => format!(
                "the child ended with its caller's jobs: exit code {child:#x} (the caller's: {shim:#x}), it had recorded that it was waiting: {had_waited}"
            ),
        };
        format!(
            "measured: {fate}; the child's job membership before the close: {:?}; the test process's jobs at the start: {:?}; the logon reported: {}; the logon's log:
{}",
            self.membership, self.base, self.reported, self.logon_log
        )
    }

    /// The logon's claim, which the prompt path turns into a line for the user, is `expected`, and, where
    /// it is a claim about the outcome (`OutlivesConnection`, `EndsWithConnection`), it is what was
    /// measured. `MayEndWithConnection` claims nothing about the outcome, so the measurement is printed
    /// and not compared.
    fn assert_claim(&self, expected: logon::Survival, chain: &str) {
        use logon::Survival::{EndsWithConnection, MayEndWithConnection, OutlivesConnection};
        let claim = [OutlivesConnection, EndsWithConnection, MayEndWithConnection]
            .into_iter()
            .find(|claim| self.reported.contains(&format!("survival={claim:?}")))
            .unwrap_or_else(|| panic!("{chain}: the logon reported no survival: {}", self.measured()));
        assert_eq!(
            claim,
            expected,
            "{chain}: the logon's claim is not the one this chain calls for; {}",
            self.measured()
        );
        match claim {
            OutlivesConnection => assert!(
                self.survived(chain),
                "{chain}: the logon claims the session outlives the connection and it did not; {}",
                self.measured()
            ),
            EndsWithConnection => assert!(
                !self.survived(chain),
                "{chain}: the logon claims the session ends with the connection and it outlived it; {}",
                self.measured()
            ),
            MayEndWithConnection => println!(
                "{chain}: the logon claims nothing about the outcome; {}",
                self.measured()
            ),
        }
    }
}

/// Elevated (CI only). M3: the caller's job allows no breakaway, so the product asks for none, the
/// child stays in the job and ends with it, and the logon reports that the session does not outlive
/// the connection (the prompt path says so to the user). The job kills on close, so the claim is
/// `EndsWithConnection` and is compared with the fate.
/// Covers `logon::probe` and the survival claim of `logon::start_background_agent` with the stand-in
/// shim; what the production shim tells the user about it is not covered here.
#[test]
fn m3_child_in_a_job_that_forbids_breakaway_ends_with_the_job_and_the_logon_says_so() {
    m3_under_each_logon(
        "m3a",
        "job without BREAKAWAY_OK",
        || vec![KillOnCloseJob::create()],
        |run, chain| run.assert_claim(logon::Survival::EndsWithConnection, chain),
    );
}

/// Elevated (CI only). M3: where the caller's job allows breakaway the product asks for it, and the
/// logon child outlives the job.
/// Covers `logon::probe` and the survival claim of `logon::start_background_agent` with the stand-in
/// shim; what the production shim tells the user about it is not covered here.
#[test]
fn m3_child_survives_the_callers_job_closing_where_breakaway_is_allowed() {
    m3_under_each_logon(
        "m3b",
        "job with BREAKAWAY_OK",
        || vec![KillOnCloseJob::create_allowing_breakaway()],
        |run, chain| run.assert_claim(logon::Survival::OutlivesConnection, chain),
    );
}

/// A chain of two nested jobs, outermost first, each allowing breakaway or not. Windows shows a process
/// only the innermost, which is what the product reads of its caller.
fn nested_jobs(outer_allows: bool, inner_allows: bool) -> Vec<KillOnCloseJob> {
    let job = |allows| {
        if allows {
            KillOnCloseJob::create_allowing_breakaway()
        } else {
            KillOnCloseJob::create()
        }
    };
    vec![job(outer_allows), job(inner_allows)]
}

/// Elevated (CI only). Every job of the chain allows breakaway: the product asks for it and the logon
/// child outlives the chain.
/// Covers `logon::probe` and the survival claim of `logon::start_background_agent` with the stand-in
/// shim; what the production shim tells the user about it is not covered here.
#[test]
fn m3_child_survives_nested_jobs_that_all_allow_breakaway() {
    m3_under_each_logon(
        "m3n1",
        "all nested jobs allow",
        || nested_jobs(true, true),
        |run, chain| run.assert_claim(logon::Survival::OutlivesConnection, chain),
    );
}

/// Elevated (CI only). The innermost job allows breakaway and an outer one does not. Whether Windows
/// refuses the flagged call, and where the child ends up, is what this measures (it does not refuse).
/// The logon must succeed; the probe stays in the outer job, whose flags cannot be read, so the claim is
/// `MayEndWithConnection` and the fate is printed, not compared.
/// Covers `logon::probe` and the survival claim of `logon::start_background_agent` with the stand-in
/// shim; what the production shim tells the user about it is not covered here.
#[test]
fn m3_logon_succeeds_when_an_outer_job_forbids_the_breakaway_the_inner_one_allows() {
    m3_under_each_logon(
        "m3n2",
        "outer forbids, inner allows",
        || nested_jobs(false, true),
        |run, chain| run.assert_claim(logon::Survival::MayEndWithConnection, chain),
    );
}

/// Elevated (CI only). The innermost job forbids breakaway and an outer one allows it: the product
/// asks for none, the logon succeeds, and the child ends with the chain.
/// Covers `logon::probe` and the survival claim of `logon::start_background_agent` with the stand-in
/// shim; what the production shim tells the user about it is not covered here.
#[test]
fn m3_logon_succeeds_when_the_inner_job_forbids_breakaway_and_an_outer_one_allows_it() {
    m3_under_each_logon(
        "m3n3",
        "outer allows, inner forbids",
        || nested_jobs(true, false),
        |run, chain| run.assert_claim(logon::Survival::EndsWithConnection, chain),
    );
}

/// Elevated (CI only). M3: the caller is in no job at all (sshd, started the way a service starts a shell,
/// with nothing between). Nothing holds the logon child, so the logon sees no job, starts no probe, and
/// claims `OutlivesConnection`; the shim is ended and the child outlives it.
/// Covers `logon::probe` and the survival claim of `logon::start_background_agent` with the stand-in
/// shim; what the production shim tells the user about it is not covered here.
#[test]
fn m3_child_survives_a_caller_that_is_in_no_job() {
    m3_under_each_logon("m3o", "caller in no job", Vec::new, |run, chain| {
        assert!(
            run.logon_log.contains("caller's job NotInJob"),
            "{chain}: the shim's chain was not empty: {}",
            run.measured()
        );
        run.assert_claim(logon::Survival::OutlivesConnection, chain);
    });
}

/// Elevated (CI only). A wrong password in a chain that refuses breakaway is answered `1326` and not
/// access denied: the refusal comes after Windows has checked the password, so the product's one
/// fallback on access denied never tries a wrong password twice.
/// Covers the fallback of `logon::start_background_agent` on access denied.
#[test]
fn a_wrong_password_in_a_job_chain_is_answered_with_a_logon_failure() {
    let _machine = machine::shared();
    for kind in M3_LOGONS {
        let tag = format!("m3n4{}", if kind == LogonKind::Batch { "b" } else { "" });
        let kit = Kit::new(&tag);
        let account = Account::create(&tag, true);
        shim_logs_on_as(&kit, &account, kind);
        let mut jobs = nested_jobs(false, true);
        let shim = start_shim_typing(&kit, &account, "not-the-password", false, |shim| {
            for job in &jobs {
                job.assign(shim.process.0);
            }
        });
        assert!(
            shim.result.starts_with("logon failed: 1326 "),
            "{kind:?} logon: a wrong password must be a logon failure, not a refused breakaway: {}",
            shim.result
        );
        shim.process.wait();
        for job in jobs.iter_mut().rev() {
            job.close();
        }
    }
}

/// Elevated (CI only). M7: with `seclogon` stopped (demand start) the call either starts the service
/// and succeeds, or fails with Windows' reason; either way the outcome is whole and the service is
/// put back.
/// Covers `logon::start_background_agent`'s answer; the shim's prompt and fallbacks around it are
/// covered only by `prompt_path_windows.rs`.
#[test]
fn logon_with_seclogon_stopped_returns_windows_reason() {
    let _machine = machine::exclusive();
    let kit = Kit::new("m7s");
    let account = Account::create("m7s", true);
    let _seclogon = SeclogonGuard::engage(false);
    let password = password::password(&account.password);
    match logon::start_background_agent(&account_of(&account), &password, &kit.exe, LogonKind::Interactive) {
        Ok(started) => {
            let location = account.socket_location();
            stand_in::wait_for_serving_marker(&location, started.process.0);
        }
        Err(failure) => assert!(!failure.reason.is_empty(), "no reason for code {}", failure.code),
    }
}

/// Elevated (CI only). M7: with `seclogon` disabled nothing can start it, so the call fails, and
/// the failure carries Windows' sentence.
/// Covers `logon::start_background_agent`'s answer; the shim's prompt and fallbacks around it are
/// covered only by `prompt_path_windows.rs`.
#[test]
fn logon_with_seclogon_disabled_returns_windows_reason() {
    let _machine = machine::exclusive();
    let kit = Kit::new("m7d");
    let account = Account::create("m7d", true);
    let _seclogon = SeclogonGuard::engage(true);
    let password = password::password(&account.password);
    let failure = logon::start_background_agent(&account_of(&account), &password, &kit.exe, LogonKind::Interactive)
        .err()
        .expect("the logon must fail while seclogon is disabled");
    assert!(!failure.reason.is_empty(), "no reason for code {}", failure.code);
}

/// Elevated (CI only).
/// Covers `logon::start_background_agent`'s answer; the shim's prompt and fallbacks around it are
/// covered only by `prompt_path_windows.rs`.
#[test]
fn wrong_password_returns_windows_reason() {
    let _machine = machine::shared();
    let kit = Kit::new("wrong");
    let account = Account::create("wrong", true);
    let password = password::password("not-the-password");
    let failure = logon::start_background_agent(&account_of(&account), &password, &kit.exe, LogonKind::Interactive)
        .err()
        .expect("a wrong password must fail");
    assert_eq!(failure.code, 1326, "{failure:?}");
    assert!(failure.reason.to_lowercase().contains("password"), "{failure:?}");
}

/// Elevated (CI only).
/// Covers `logon::start_background_agent`'s answer; the shim's prompt and fallbacks around it are
/// covered only by `prompt_path_windows.rs`.
#[test]
fn disabled_account_returns_reason() {
    let _machine = machine::shared();
    let kit = Kit::new("dis");
    let account = Account::create_with("dis", true, UF_ACCOUNTDISABLE);
    let password = password::password(&account.password);
    let failure = logon::start_background_agent(&account_of(&account), &password, &kit.exe, LogonKind::Interactive)
        .err()
        .expect("a disabled account must fail");
    assert!(matches!(failure.code, 1327 | 1331), "{failure:?}");
    assert!(!failure.reason.is_empty());
}

/// Elevated (CI only). The stand-in child needs no console; the account name holds a space.
/// Covers `logon::start_background_agent` and `stand_in::wait_for_serving_marker` for an account name
/// with a space.
#[test]
fn logon_as_account_with_space_in_name() {
    let _machine = machine::shared();
    let kit = Kit::new("sp");
    let name = format!("sb lg{:x}", std::process::id());
    let account = Account::create_named(&name, "Pw-Sp-Aa1!-lg", true);
    let password = password::password(&account.password);
    let started = logon::start_background_agent(&account_of(&account), &password, &kit.exe, LogonKind::Interactive)
        .unwrap_or_else(|e| panic!("logon as {name:?} failed: {e:?}"));
    let location = account.socket_location();
    stand_in::wait_for_serving_marker(&location, started.process.0);
    assert_eq!(
        kit.agent_info("sid"),
        account.sid_text,
        "agent.error: {}",
        kit.read("agent.error")
    );
}

// The background agent -----------------------------------------------------------------------

/// Elevated (CI only). Spike M4: a second agent of the same user in the same session never binds and
/// leaves (the `SessionSlot`), so no competing agent serves. Both are the real agent, started as one
/// account's network token; the wait for the second is on its exit.
/// Covers the real agent's `SessionSlot`.
#[test]
fn second_agent_in_the_same_session_leaves_without_binding() {
    let _machine = machine::shared();
    let kit = Kit::copy_of_broker("m4");
    let account = Account::create("m4", true);
    let location = account.socket_location();

    let first = RealAgent::start(&kit, &account);
    stand_in::wait_for_serving_marker(&location, first.process.process.0);
    assert!(first.is_running(), "the first agent must be serving");

    let second = RealAgent::start(&kit, &account);
    assert_eq!(second.process.wait(), 0, "the second agent must leave without an error");
    let log = stand_in::read_logs(&location);
    assert!(
        log.contains("another agent already runs in this session"),
        "the second agent must say why it left:\n{log}"
    );
    assert!(first.is_running(), "the first agent must still be serving");
}

// logout -----

/// The command that asks the agent to end, run inside it.
fn logout_command(kit: &Kit) -> String {
    format!("\"{}\" logout", kit.exe.display())
}

/// Elevated (CI only). The client of `logout` is a child of the shell the agent hosts: the agent
/// must not end that tree before the client has shown the reply.
/// Covers the real agent's `logout` handler; the shim's reconnect after the end is covered only by
/// `prompt_path_windows.rs` (`login_after_logout_prompts_again`).
#[test]
fn logout_message_reaches_a_pty_client_running_inside_the_agent() {
    let _machine = machine::shared();
    let kit = Kit::copy_of_broker("lopty");
    let account = Account::create("lopty", true);
    let agent = BackgroundAgent::start(&kit, &account);

    let mut session = AgentConn::connect(&agent.location, &account.sid);
    session.start_pty("cmd.exe");
    session.type_line(&logout_command(&kit));
    let done = session.read_to_end();
    assert!(
        done.pty.contains("ending your background session."),
        "the PTY transcript lacks the reply:
{}",
        done.pty
    );
}

/// Elevated (CI only). The exec relay runs `logout` in the agent: its stderr and its exit code (0)
/// come back to the shim.
/// Covers the real agent's `logout` handler on the exec relay.
#[test]
fn logout_exit_code_reaches_an_exec_client_inside_the_agent() {
    let _machine = machine::shared();
    let kit = Kit::copy_of_broker("loexec");
    let account = Account::create("loexec", true);
    let agent = BackgroundAgent::start(&kit, &account);

    let mut session = AgentConn::connect(&agent.location, &account.sid);
    session.start_exec(&logout_command(&kit));
    session.end_stdin();
    let done = session.read_to_end();
    assert!(
        done.stderr.contains("ending your background session."),
        "stderr: {:?}, stdout: {:?}",
        done.stderr,
        done.stdout
    );
    assert_eq!(done.exit, Some(0), "the shim exits with logout's code");
}

/// Elevated (CI only). The agent has the default Ctrl+C handler, and an exec command that raises Ctrl+C or
/// Ctrl+Break on every process of its console must not reach it: the probe says `event` for the one it got
/// itself, so the raise did happen, and the agent still serves afterwards.
#[test]
fn an_exec_command_raising_a_ctrl_event_on_its_console_does_not_end_the_agent() {
    let _machine = machine::shared();
    let kit = Kit::copy_of_broker("exctrl");
    let account = Account::create("exctrl", true);
    let probe = kit.path("ctrl_probe.exe");
    std::fs::copy(command_line_probe::example("ctrl_probe"), &probe).unwrap();
    let agent = BackgroundAgent::start(&kit, &account);

    for (raise, event) in [("raise-ctrl-c", "event 0"), ("raise-ctrl-break", "event 1")] {
        let mut session = AgentConn::connect(&agent.location, &account.sid);
        session.start_exec(&format!("\"{}\" no-stdin {raise}", probe.display()));
        session.end_stdin();
        let done = session.read_to_end();
        assert!(
            done.stdout.contains(event),
            "{raise}: the probe got no event; stdout: {:?}, stderr: {:?}",
            done.stdout,
            done.stderr
        );
        assert_eq!(done.exit, Some(0), "{raise}: the agent ended the session early");
    }

    let mut after = AgentConn::connect(&agent.location, &account.sid);
    after.start_exec("cmd.exe /c echo still-serving");
    after.end_stdin();
    let done = after.read_to_end();
    assert!(
        done.stdout.contains("still-serving"),
        "stdout: {:?}, stderr: {:?}",
        done.stdout,
        done.stderr
    );
}

/// Ask the agent to end from inside it, over a second connection.
fn logout_from_inside(kit: &Kit, agent: &BackgroundAgent, account: &Account) -> Finished {
    let mut asker = AgentConn::connect(&agent.location, &account.sid);
    asker.start_exec(&logout_command(kit));
    asker.end_stdin();
    asker.read_to_end()
}

/// Elevated (CI only). Every process holding the account's logon session ends because of `logout`:
/// the test lists them first and then waits on their handles, so a `logout` that ends fewer is a
/// failure of the job, not a pass by timing.
/// Covers the real agent's `logout` handler.
#[test]
fn logout_ends_every_process_of_the_logon_session() {
    let _machine = machine::shared();
    let kit = Kit::copy_of_broker("loall");
    let account = Account::create("loall", true);
    let agent = BackgroundAgent::start(&kit, &account);
    let id = logon_session::logon_id(agent.process.0);

    // A shell is running in the session when the end comes.
    let mut shell = AgentConn::connect(&agent.location, &account.sid);
    shell.start_pty("cmd.exe");
    shell.type_line("echo shell-is-up");
    shell.read_until_pty_shows("shell-is-up");

    let own = std::process::id();
    let held: Vec<_> = logon_session::processes_of(id)
        .into_iter()
        .filter(|(pid, _)| *pid != own)
        .collect();
    assert!(
        held.len() >= 2,
        "expected the agent and its shell in logon session {id:#x}, found {:?}",
        held.iter().map(|(pid, _)| pid).collect::<Vec<_>>()
    );

    let reply = logout_from_inside(&kit, &agent, &account);
    assert_eq!(reply.exit, Some(0), "stderr: {}", reply.stderr);
    // The agent ends after every connection has finished, and a connection finishes when its client
    // closes it. The shim does that on the exit code; this client must too.
    shell.read_to_end();
    drop(shell);
    for (pid, process) in &held {
        bounded_wait::wait_for_exit(
            process.0,
            *pid,
            "a process of the logon session after logout",
            bounded_wait::CHILD_EXIT_BOUND,
            &[],
        );
    }
}

/// Elevated (CI only). Spike M6: does the logon session itself go away once its last process has
/// ended? LSA's teardown starts when the last token handle closes and takes about 90 to 180 s, so
/// this waits until the logon id is no longer in the list `LsaEnumerateLogonSessions` gives, with
/// the failure bound of [`logon_session::SESSION_END_BOUND`]. If the session stays, that is M6's
/// measured result, reported as such.
/// Covers the real agent's `logout` handler.
#[test]
fn logon_session_is_logged_off_after_logout() {
    let _machine = machine::shared();
    let kit = Kit::copy_of_broker("lolog");
    let account = Account::create("lolog", true);
    let agent = BackgroundAgent::start(&kit, &account);
    let id = logon_session::logon_id(agent.process.0);
    logon_session::require_listed(id, &account.sid_text).unwrap_or_else(|why| panic!("before logout: {why}"));

    let own = std::process::id();
    let held: Vec<_> = logon_session::processes_of(id)
        .into_iter()
        .filter(|(pid, _)| *pid != own)
        .collect();
    let reply = logout_from_inside(&kit, &agent, &account);
    assert_eq!(reply.exit, Some(0), "stderr: {}", reply.stderr);
    for (pid, process) in &held {
        bounded_wait::wait_for_exit(
            process.0,
            *pid,
            "a process of the logon session after logout",
            bounded_wait::CHILD_EXIT_BOUND,
            &[],
        );
    }
    // Every handle this test holds on the session's processes keeps their tokens, and so the session, alive.
    drop(held);
    drop(agent);

    let no_process_left = std::time::Instant::now();
    logon_session::wait_until_unlisted(id, no_process_left + logon_session::SESSION_END_BOUND)
        .unwrap_or_else(|why| panic!("M6: {why}"));
    account_fixture::hive::record(&format!(
        "logon session {id:#x} left LSA's list {:?} after its last process ended",
        no_process_left.elapsed()
    ));

    // The product's own end of a secondary-logon session leaves nothing that keeps the profile loaded
    // (Windows does keep the hive of a Task Scheduler or sshd logon, which `session_end` does not ask to
    // unload). The line goes to the measurement file CI prints, pass or fail.
    let unloaded = account_fixture::profile::wait_unloaded(&account.sid_text);
    account_fixture::hive::record(&format!(
        "after the product's logout and the logoff of session {id:#x}, {} ({}): hive {}; ProfileList {}",
        account.name,
        account.sid_text,
        match &unloaded {
            Ok(unload) => unload.to_string(),
            Err(why) => why.clone(),
        },
        account_fixture::hive::profile_list(&account.sid_text),
    ));
    if let Err(why) = unloaded {
        panic!(
            "the hive of {} did not unload after the product's logout and the logoff: {why}",
            account.name
        );
    }
}
