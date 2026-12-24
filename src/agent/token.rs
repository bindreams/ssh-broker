//! What a login's program runs with, and what the client is told when the agent cannot step the login down.

use super::interactive::SessionsLogon;
use super::logout::{self, Control};
use super::{ConnRx, ConnTx, UnelevatedMaker};
use crate::offer::text;
use crate::protocol::ElevationPolicy;
use crate::shell::StartError;
use crate::socket_loc::StepDown;
use crate::winutil::{SessionToken, Unelevated};

/// Why the agent does not host a login.
#[derive(Debug)]
pub(super) enum Refusal {
    /// It set no level and could not be stepped down: the shim runs it, in either mode.
    HandBack { cause: String },
    /// It asked for `always`, below High.
    BelowHigh,
    /// The level it `asked` for could not be prepared.
    Unavailable {
        asked: Option<ElevationPolicy>,
        cause: anyhow::Error,
    },
}

impl Refusal {
    /// Answer the client, and return what the handler of the connection does.
    pub(super) fn answer(self, rx: &mut ConnRx, tx: &mut ConnTx, control: &Control) -> anyhow::Result<()> {
        let (what, cause) = match self {
            Refusal::HandBack { cause } => {
                tracing::warn!(
                    "the agent could not prepare an unelevated session, so it hands the session back: {cause}"
                );
                return logout::hand_back(rx, tx, control, &cause);
            }
            Refusal::BelowHigh => (
                text::ALWAYS_BELOW_HIGH_WHAT,
                anyhow::anyhow!(text::ALWAYS_BELOW_HIGH_CAUSE),
            ),
            Refusal::Unavailable { asked, cause } => (text::unelevated_unavailable_what(asked), cause),
        };
        Err(logout::fail_connection(
            rx,
            tx,
            control,
            what,
            cause,
            logout::FAILED_EXIT_CODE,
        ))
    }
}

/// The token of one login's program, for every attempt to start it.
pub(super) struct LoginToken {
    /// `None`: the agent's own.
    unelevated: Option<Unelevated>,
    make: UnelevatedMaker,
    asked: Option<ElevationPolicy>,
    /// What the user is to be told of the token, if anything.
    notice: Option<String>,
}

/// Why no program of a login runs.
pub(super) enum NotStarted {
    /// The login lost its token while its program was being started, and this is the answer.
    Refused(Refusal),
    Failed(anyhow::Error),
}

impl LoginToken {
    /// The token for a login that `asked`, which `make` prepares; `logon` is what the agent has of an
    /// interactive logon.
    pub(super) fn prepare(
        make: UnelevatedMaker,
        asked: Option<ElevationPolicy>,
        logon: &SessionsLogon,
    ) -> Result<LoginToken, Refusal> {
        let unelevated = match make(asked, logon.shared()) {
            Ok(StepDown::Token(token)) => Some(token),
            Ok(StepDown::Own) => None,
            Ok(StepDown::Fallback(cause)) => return Err(Refusal::HandBack { cause }),
            Ok(StepDown::Refused) => return Err(Refusal::BelowHigh),
            Err(cause) => return Err(Refusal::Unavailable { asked, cause }),
        };
        let notice = match (&unelevated, logon) {
            (Some(_), SessionsLogon::Lost { cause }) => Some(text::no_interactive_logon(cause)),
            _ => None,
        };
        Ok(LoginToken {
            unelevated,
            make,
            asked,
            notice,
        })
    }

    /// Start a program with `start`, which gets the token and what the user is to be told first: that the agent could not
    /// take the interactive logon it was promised, if this login would have run on it, and `notices`. A session host that
    /// fails costs this login the interactive logon and nothing else: `start` is called once more, with what an agent
    /// without that logon gives the login, and says so ahead of `notices`. That token has no host to fail.
    pub(super) fn start<T>(
        &self,
        notices: &[String],
        mut start: impl FnMut(SessionToken<'_>, &[String]) -> Result<T, StartError>,
    ) -> Result<T, NotStarted> {
        let notices: Vec<String> = self.notice.iter().chain(notices).cloned().collect();
        let cause = match start(self.token(), &notices) {
            Ok(started) => return Ok(started),
            Err(StartError::Host(cause)) => cause,
            Err(e) => return Err(NotStarted::Failed(e.into_cause())),
        };
        let warning = text::session_host_failed(&format!("{cause:#}"));
        tracing::warn!("{warning}");
        let without_the_logon =
            LoginToken::prepare(self.make, self.asked, &SessionsLogon::Unpromised).map_err(NotStarted::Refused)?;
        let notices: Vec<String> = std::iter::once(warning).chain(notices).collect();
        start(without_the_logon.token(), &notices).map_err(|e| NotStarted::Failed(e.into_cause()))
    }

    fn token(&self) -> SessionToken<'_> {
        self.unelevated
            .as_ref()
            .map_or(SessionToken::Own, Unelevated::session_token)
    }
}
