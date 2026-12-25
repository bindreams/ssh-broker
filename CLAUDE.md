# ssh-broker — architecture map

Product overview and install: [README.md](README.md). Contributor reference — build, test,
invariants: [CONTRIBUTING.md](CONTRIBUTING.md). This file is the short orientation.

## What it is

One binary with a handful of entry points plus the hidden `doctor-probe`, `session-host` and `session-shell` children, dispatched by argv. The **shim** is sshd's `DefaultShell`
and is the default action; the **agent** runs in a user's interactive session (one per logged-on
user) and hosts the shell in a pseudoconsole (PTY) or on redirected pipes (`ssh host cmd`); the two
speak framed messages over an ACL-gated AF_UNIX socket in that user's profile. `install` and
`doctor` install and check that arrangement.

The point is lineage: a shell that the agent starts, rather than `sshd`, inherits
neither the session-0 network logon nor the RedirectionGuard mitigation. `doctor` establishes
the session id and DPAPI through an agent-spawned probe, and whether a junction that a token below
High made is followed (RedirectionGuard refuses only those, so an agent at High is probed twice: a probe
that asks for `prompt`, the default level, an unelevated session, makes the junction, and one that asks for
`always`, an elevated one, follows it). `doctor` names the junction's
directory and removes it; not tested means the volume holds no junctions. It also shows that a login
at the default level (`prompt`) gets an unelevated session (the `session` row) and one that asks for `always`
an elevated one (`elevated session on request`); `provision/probe_run` has the rest. Below High an
administrator's `doctor` runs no probe and names the ways to check. The profile
follows from the interactive logon and is not separately checked.

Levels and `ssh-broker elevate` are described in README.md#elevated-sessions; `agent::elevation` holds the rule.

## Where things live

| Module | Responsibility |
|---|---|
| `route` | argv → entry point. A known verb wins; anything else is the shim |
| `cmdline` | the raw command line and the exact `-c` command sshd sent (argv has lost its quotes) |
| `shell`, `shell/{config,layers,pack,windows}` | which shell a session starts and how its command is packed: the config file, the user/system/built-in layers, the spawn line; pure over a `Host`, one implementation for the agent and the shim |
| `shim`, `shim_pty` | the SSH side: console raw mode, input encoding, fail-open |
| `agent` | the interactive-session side: accept, handshake, relay threads, teardown |
| `conpty` | pseudoconsole host for the PTY path |
| `pipes` | redirected-pipe child for the EXEC path |
| `session_host` | the hidden `session-host` verb, which creates an administrator's unelevated session's program on the interactive logon and hands it to the agent, and the agent's side of that exchange; what fails in the host after its answer is in `session-host.log`, in the plain folder |
| `handle_value` | the value of a handle that two processes tell each other, in a message or on a command line: checked, with the way from a handle and back |
| `protocol` | frame codec, handshake, `FrameReader` |
| `relay` | transport-agnostic pumping; `PumpError` names which side failed |
| `winutil` | Windows RAII (`OwnedHandle`, `AttrList`), job containment, cosca→Win32 errors, the process token and its checked information (`own_token`, `token_information`); the unelevated token cut from this process's (`winutil/unelevated`) and the interactive logon (`winutil/interactive`), either of which is an `Unelevated` |
| `afunix`, `acl` | the socket, and the file and folder ACLs that are the security boundary; the private folder reached by handle, never through a link (`acl/private_dir`) |
| `socket_loc`, `userdir` | where a user's socket lives (from the token's profile, length-checked), and creating its private folder |
| `agent_lock` | one agent per session, one serving agent per user |
| `filelog` | the daily log in the user's own folder, written under the folder's handle |
| `handoff` | what the agent writes into the inherited pipe it hands the hidden `session-shell` verb: the notices to print, and the command of the session that verb then runs |
| `vtinput` | Win32 `INPUT_RECORD` → VT sequences, and what a key means to a line being typed (`KeyEvent::line_key`, which both console prompts read through; pure, host-testable) |
| `provision`, `provision/{probe,probe_run,session_rows}` | `install`/`doctor`: DefaultShell, logon task, per-user socket rows, parity probes (the PROBE line, the junction they follow, the two probes of an agent at High: `prompt`, the default level, then `always`) and the rows they give (`Probes::session` gives the session id, DPAPI, byte and `session` rows; `Probes::elevated` the `elevated session on request` row) |
| `provision/sshd_config` (+`configure`, `restart`, `machine`) | making sshd accept `SSH_BROKER_ELEVATION`: the drop-in and the `Include` (or the `AcceptEnv` line) as a text edit checked by `sshd -t`, the restart of the service through the service manager, and `doctor`'s `sshd accepts` row |
| `provision/sshd_task`, `provision/procwait` | `install`'s sshd step run by the transient SYSTEM task `ssh-broker-install-sshd` (hidden verb `install-sshd <generation>`), so that it finishes if `install` is ended; the step file `install-sshd.step` (the step's lock, ticket and process record) and the waits over it (`sshd_task/{step_file,step_wait}`); and the processes `install` waits for, found by exe and told by `Role` (shim, desktop agent, background agent, session process), or by that record (`procwait::wait_until_gone`) |
| `provision/path_env` | the install directory on the system `PATH`, and its `doctor` row |
| `logon/interactive`, `logon_handover`, `agent/interactive` | the interactive logon the password prompt makes for an administrator's unelevated sessions: the shim's side (which starts the agent itself on that logon where Windows does not split it), the message with the token's handle, the agent's side |
| `agent/token` | the token of a login's program, and the one place that falls back to the cut token when a session host fails |
| `offer`, `offer/text` | the session offer as a pure state machine over injected I/O, and every line it shows |
| `secret`, `password_entry` | wiped password buffers, and the key-event state machine that fills one |
| `consent_entry` | the key-event state machine of the consent question: `y` or `yes` and Enter allow, anything else refuses |
| `console_modes`, `console_prompt` | the console's raw mode as a guard; the password prompt on it, the consent question on it (`ask_consent`), and why the shim has no agent |
| `shim_offer` | the shim's hook for a missing agent: the notice, or the prompt, the logon and the wait for the agent |
| `account`, `logon`, `socket_watch` | who the token is and how elevated (`Elevation`), `step_down`, the secondary-logon call that starts a background agent, and the folder and profile-list watch with which the shim learns the agent serves (no named kernel object) |
| `agent_background`, `agent/logout`, `logout` | the background agent's start checks and exit codes; ending a session, both sides |
| `request`, `agent/requests`, `agent/session` | the client loop of the verbs that ask the agent (on `agent.sock`, or from below High on `request.sock`); the agent's handler of `request.sock`, which an agent at High keeps in the plain folder and which takes requests only (`logout`, `elevate`); the id each session gets in `SSH_BROKER_SESSION` |
| `elevate`, `agent/elevation`, `agent/link` | `ssh-broker elevate <command>`: the client (in place at High, else one request to the agent); the agent's rule for what a session's `SSH_BROKER_ELEVATION` allows and the hosting of the elevated command; the session's connection, which says whose output it carries and where the client's keys go, and which carries the consent question to the session's shim and its answer back (the shim writes the question and reads the answer on its own console: `shim_pty`) |

## Invariants you must not break

Most are enforced by a prek hook; the ones marked *(review)* are not, and rest on reading the
diff. (No lint enforces any of these — `clippy.toml` is deliberately empty.) Full rationale in
[CONTRIBUTING.md](CONTRIBUTING.md#invariants).

- **No sleeping as synchronization**, and no arbitrary retry caps *(the retry half: review)*.
  Retrying a documented self-clearing condition is fine; inventing an attempt limit is not.
- **Product code reads, writes and accepts on an AF_UNIX socket only through `afunix`** *(review)*, and a
  connection is never blocking. No `SO_RCVTIMEO` on a connection anywhere. A test
  may hold a raw socket as the other end; it then never waits for that socket's end with a blocking read
  (it waits for a frame, or reads through `afunix::split`). A connection is ONE socket handle
  (`afunix::Conn`) that its holders share; nothing duplicates it (`try_clone`, `DuplicateHandle`) *(review)*.
- **Tests fail loudly** — never skip on a missing dependency *(review)*.
- **Unit tests in a sibling `foo_tests.rs`**, never an inline `#[cfg(test)] mod`. The hook
  catches the inline form; that the sibling is wired up with `#[path]` is *(review)*.
- **No personal home paths** in tracked files; usernames and machine names *(review)*.
- **`acl::verify_dir_acl` and `acl::verify_file_acl` are exact-match and fail-closed.** Together they
  are the security boundary: the socket file's ACL decides who can connect, the folder's decides who
  can replace the socket. If either cannot be proven, refuse to bind. One folder and two ACLs for an
  agent below High (`ssh-broker`); an agent at High (an administrator's elevated one) uses
  `ssh-broker-elevated`, and its folder and socket checks also require the High integrity label,
  which is what keeps a process of the account below High from connecting. An agent at High also binds
  `request.sock` in the plain folder, checked as that folder's sockets are (no High label); it takes requests only
  and never starts a session, and it is what an unelevated process of the account can reach. **Everything on it is
  input from a lower level** *(review)*; see `agent::requests`.
- **One rule decides a session's token** *(review)*: `account::step_down`; see
  [CONTRIBUTING.md](CONTRIBUTING.md#invariants).
- **The shim fails open on the relay path** *(review)*, through the configured shell (the built-in `cmd.exe` if that is unusable). A broken broker must
  not cost you SSH access. The security boundary never degrades — the ACL gate and the bind
  fail closed. Provisioning has best-effort steps of its own, marked where they occur.

## Two things that surprise people

**Clippy sees one `cfg` at a time.** Most of this crate is `cfg(windows)`, so a single local
run lints half of it. CI lints per-platform; use `cargo xwin clippy` for the other half.

**A sink failure is not a disconnect.** `PumpError` names which side failed: a sink failure is
local and says nothing about the peer — a relayed command closing its own stdin is routine.
Agent-side callers use `relay::pump_until_peer_gone`, which owns that distinction: it stops
delivering data on a sink failure but keeps reading, so the peer's eventual disconnect is still
seen, and the protocol's control frames (the consent answer) still reach the sink. Reach for it rather than `pump_decode` + `peer_gone()`; getting this wrong has both
killed live sessions and hung the agent. The shim is the deliberate exception — from where it
sits a broken sink is its own stdio, so it collapses every `PumpError` to exit 254.
