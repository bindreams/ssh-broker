//! provision::schtasks — Task Scheduler XML + argv builders and query parsers (pure).
//!
//! The agent task is registered from XML because the bare CLI cannot express its principal. It
//! runs for **any member of `BUILTIN\Users`** (`<GroupId>`), with a logon trigger that names no
//! user: the service starts one instance per interactive logon, in that user's session, as that
//! user, and registering it needs no password. A group principal is itself the interactive-session
//! form, so it carries no `<LogonType>`; this is the shape of the `Wininet\CacheTask` and
//! `MsCtfMonitor` tasks Windows ships. A bare `/SC ONLOGON /RU <user>`, `/RU SYSTEM`, or an S4U
//! principal would land in session 0 — silently reproducing the limited environment this project
//! exists to escape. `MultipleInstancesPolicy` is `Parallel`: `IgnoreNew` is documented without a
//! per-user qualifier, so it could drop the second user's agent while the first is running.
//! `RunLevel=HighestAvailable` gives an administrator the full token (an elevated agent: the agent
//! refuses a filtered one, see `agent_background`) and a standard account its only token. Elevation does
//! not bring RedirectionGuard back (measured: a process Task Scheduler starts elevated at the desktop has
//! no policy).

use super::report::Check;
use crate::route::INSTALL_SSHD_VERB;

pub const AGENT_TASK: &str = "ssh-broker-agent";

/// The task's run level: the full token for an administrator, the only token for anyone else.
const RUN_LEVEL: &str = "HighestAvailable";

/// `BUILTIN\Users`: every account that can log on interactively, administrators included.
pub const USERS_GROUP_SID: &str = "S-1-5-32-545";

/// Minimal XML escaping for the few characters that can appear in a path.
pub(super) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// What the Task Scheduler does with a run that failed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OnFailure {
    /// Run it again, three times at a minute's distance.
    Restart,
    /// Nothing: the run is not repeated.
    Leave,
}

/// The `Settings` of the tasks: no time limit, no battery conditions (the Task Scheduler default for
/// the two flags is `true`, which would keep a laptop on battery from starting an agent with
/// nothing reporting it), what to do on failure, enabled. `multiple_instances` is the
/// `MultipleInstancesPolicy` value.
pub(super) fn settings_xml(multiple_instances: &str, on_failure: OnFailure) -> String {
    let restart = match on_failure {
        OnFailure::Restart => {
            r#"
    <!-- The project forbids arbitrary retry caps; this is a documented numeric bound that is
         not one (see CONTRIBUTING.md's invariants). The Task Scheduler schema requires a Count
         with RestartOnFailure and has no unbounded form.
         A failure outlasting these attempts is covered at the next logon, by the agent task's own
         logon trigger — not before. -->
    <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>"#
        }
        OnFailure::Leave => "",
    };
    format!(
        r#"  <Settings>
    <MultipleInstancesPolicy>{multiple_instances}</MultipleInstancesPolicy>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>{restart}
    <Enabled>true</Enabled>
  </Settings>"#
    )
}

/// The task `install` hands the sshd step to, so that the step finishes even if the `install` that started it is
/// ended (see `sshd_task`).
pub const INSTALL_SSHD_TASK: &str = "ssh-broker-install-sshd";

/// The commands that end [`INSTALL_SSHD_TASK`] and remove it, as the clause of a sentence.
pub fn end_and_remove_install_sshd_task() -> String {
    format!("(`schtasks /End /TN {INSTALL_SSHD_TASK}`, then `schtasks /Delete /TN {INSTALL_SSHD_TASK} /F`, elevated)")
}

/// What the Task Scheduler says of a registered task's runs: its `State`, and the `LastTaskResult` once no run is
/// queued or running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    /// A run was asked for and the service has not started it.
    Queued,
    /// A run has started and its process has not exited.
    Running,
    /// No run is queued or running; `last_result` is the exit code of the last one, or the service's code for why
    /// it did not start (`0x80070002`: its exe is missing).
    Ready { last_result: u32 },
    /// The task is disabled, which says nothing of a run.
    Disabled,
    /// The service does not know.
    Unknown,
}

/// How a wait for a run of the sshd step ended (see `sshd_task::wait_for_step`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    /// The run has ended: the task reads ready and the report is there, or the task is not registered.
    Ended,
    /// The task reads ready and there is no report: the run ended before it created the report, and the step runs
    /// only once the report is there, so nothing of sshd's was changed. `last_result` is the task's last result.
    EndedWithoutReport { last_result: u32 },
    /// For as long as the failure bound `bound` the task read queued. That proves nothing of what the task does
    /// afterwards: it may still start the step.
    StillQueued { bound: std::time::Duration },
}

/// SYSTEM.
pub const SYSTEM_SID: &str = "S-1-5-18";

/// The definition of [`INSTALL_SSHD_TASK`]: `<exe> install-sshd` as SYSTEM at the highest level, with no trigger,
/// so it runs only when `install` starts it. A run that is asked for while another one is still running queues
/// behind it, and a run that failed is not repeated: the report says what happened.
pub fn install_sshd_task_xml(exe: &str) -> String {
    let exe = xml_escape(exe);
    let settings = settings_xml("Queue", OnFailure::Leave);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>ssh-broker: makes sshd accept SSH_BROKER_ELEVATION and restarts it; started by install</Description></RegistrationInfo>
  <Principals><Principal id="System">
    <UserId>{SYSTEM_SID}</UserId>
    <RunLevel>{RUN_LEVEL}</RunLevel>
  </Principal></Principals>
{settings}
  <Actions Context="System"><Exec>
    <Command>{exe}</Command>
    <Arguments>{INSTALL_SSHD_VERB}</Arguments>
  </Exec></Actions>
</Task>
"#
    )
}

/// The agent logon task definition: runs `<exe> agent` in the interactive session of whichever
/// user logs on. Names no account; `install` registers it without a password.
pub fn agent_task_xml(exe: &str) -> String {
    let exe = xml_escape(exe);
    let settings = settings_xml("Parallel", OnFailure::Restart);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>ssh-broker relay agent, one per logged-on user</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Users">
    <GroupId>{USERS_GROUP_SID}</GroupId>
    <RunLevel>{RUN_LEVEL}</RunLevel>
  </Principal></Principals>
{settings}
  <Actions Context="Users"><Exec>
    <Command>{exe}</Command>
    <Arguments>agent</Arguments>
  </Exec></Actions>
</Task>
"#
    )
}

/// Encode the task XML for the file `schtasks /Create /XML` reads. schtasks requires UTF-16,
/// so this emits UTF-16LE with a BOM (a UTF-8 file is rejected: "unable to switch the
/// encoding"). The declaration in `agent_task_xml` says `encoding="UTF-16"` to match.
pub fn xml_file_bytes(xml: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE]; // UTF-16LE BOM
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes
}

/// `schtasks /Create … /XML <file> /F` — register a task from an XML definition (idempotent).
pub fn create_from_xml_argv(name: &str, xml_path: &str) -> Vec<String> {
    vec![
        "/Create".into(),
        "/TN".into(),
        name.into(),
        "/XML".into(),
        xml_path.into(),
        "/F".into(),
    ]
}

/// `schtasks /Query /TN <name> /XML` — dump a task's definition (for the doctor checks).
pub fn query_task_argv(name: &str) -> Vec<String> {
    vec!["/Query".into(), "/TN".into(), name.into(), "/XML".into()]
}

/// Whether a queried task XML is the group logon task [`agent_task_xml`] makes: a principal in
/// [`USERS_GROUP_SID`], a logon trigger and the run level [`RUN_LEVEL`]. The service leaves out a run
/// level that is its default (`LeastPrivilege`), so a missing one is not the task. Case- and
/// whitespace-insensitive, since the service re-serialises what it is given.
pub fn xml_is_group_logon_task(query_xml: &str) -> bool {
    let squeezed: String = query_xml
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let group = format!("<groupid>{}</groupid>", USERS_GROUP_SID.to_ascii_lowercase());
    let run_level = format!("<runlevel>{}</runlevel>", RUN_LEVEL.to_ascii_lowercase());
    squeezed.contains(&group)
        && squeezed.contains(&run_level)
        && (squeezed.contains("<logontrigger>") || squeezed.contains("<logontrigger/>"))
}

/// Whether a queried task XML switches the task off: `<Enabled>false</Enabled>` in its `Settings`.
/// The logon trigger has an `Enabled` of its own, which is not this one. The service leaves the
/// setting out when it holds its default, enabled.
pub fn xml_is_disabled(query_xml: &str) -> bool {
    let squeezed: String = query_xml
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let Some(start) = squeezed.find("<settings>") else {
        return false;
    };
    let settings = &squeezed[start..];
    let settings = settings.find("</settings>").map_or(settings, |end| &settings[..end]);
    ["false", "0"]
        .iter()
        .any(|value| settings.contains(&format!("<enabled>{value}</enabled>")))
}

/// The run level a queried task XML states, as written (trimmed); `None` when it states none (the
/// service leaves out `LeastPrivilege`, its default).
pub fn xml_run_level(query_xml: &str) -> Option<String> {
    // ASCII lowercasing keeps every byte offset, so the text is cut from the original.
    let lower = query_xml.to_ascii_lowercase();
    let start = lower.find("<runlevel>")? + "<runlevel>".len();
    let end = start + lower[start..].find("</runlevel>")?;
    Some(query_xml[start..end].trim().to_owned())
}

/// The `agent task` row of `doctor`, from the query of the task's XML: `Ok(None)` if there is no
/// such task, and the cause if the query could not be answered.
pub fn agent_task_row(query: &anyhow::Result<Option<String>>) -> Check {
    let xml = match query {
        Ok(xml) => xml.as_deref(),
        Err(e) => return Check::new("agent task", false, format!("could not query the task: {e:#}")),
    };
    let registered = xml.is_some();
    let group = xml.is_some_and(xml_is_group_logon_task);
    let disabled = xml.is_some_and(xml_is_disabled);
    // The level the task states, which a failing row names: it is why a task that otherwise looks right is not.
    let run_level = xml.map(|xml| match xml_run_level(xml) {
        Some(level) => format!("run_level={level}"),
        None => "run_level=none: `LeastPrivilege` by default".to_owned(),
    });
    let detail = if registered && !group {
        format!(
            "registered=true group_logon_task=false {}: the task is not the group logon task with run level \
             HighestAvailable; run `install` elevated to replace it",
            run_level.unwrap_or_default()
        )
    } else if disabled {
        format!(
            "registered=true group_logon_task=true enabled=false {}: the task is disabled, so no agent starts at a \
             logon; a killed `install` leaves it so. Run `install` elevated to enable it",
            run_level.unwrap_or_default()
        )
    } else {
        let run_level = run_level.map_or(String::new(), |level| format!(" {level}"));
        format!("registered={registered} group_logon_task={group}{run_level}")
    };
    Check::new("agent task", registered && group && !disabled, detail)
}

#[cfg(test)]
#[path = "schtasks_tests.rs"]
mod schtasks_tests;
