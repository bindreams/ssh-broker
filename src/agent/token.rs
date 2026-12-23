//! What a login's program runs with, and what the client is told when the agent cannot step the login down.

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
    /// What the user is told about the token, once it is not the one the login should have.
    pub(super) warning: Option<String>,
    /// Set when the login lost its token while its program was being started: nothing runs, and this is the answer.
    pub(super) refusal: Option<Refusal>,
}

impl LoginToken {
    /// The token for a login that `asked`, which `make` prepares; `logon` is the interactive logon, if the agent has
    /// one.
    pub(super) fn prepare(
        make: UnelevatedMaker,
        asked: Option<ElevationPolicy>,
        logon: Option<&super::SharedLogon>,
    ) -> Result<LoginToken, Refusal> {
        let unelevated = match make(asked, logon) {
            Ok(StepDown::Token(token)) => Some(token),
            Ok(StepDown::Own) => None,
            Ok(StepDown::Fallback(cause)) => return Err(Refusal::HandBack { cause }),
            Ok(StepDown::Refused) => return Err(Refusal::BelowHigh),
            Err(cause) => return Err(Refusal::Unavailable { asked, cause }),
        };
        Ok(LoginToken {
            unelevated,
            make,
            asked,
            warning: None,
            refusal: None,
        })
    }

    /// Start a program with `start`, which gets the token. A session host that fails costs this login the interactive
    /// logon and nothing else: this start and every later one use what an agent without that logon gives the login.
    pub(super) fn start<T>(
        &mut self,
        start: impl Fn(SessionToken<'_>) -> Result<T, StartError>,
    ) -> Result<T, StartError> {
        let refused = || StartError::Other(anyhow::anyhow!("the login could not be stepped down"));
        if self.refusal.is_some() {
            return Err(refused());
        }
        let cause = match start(self.token()) {
            Err(StartError::Host(cause)) => cause,
            other => return other,
        };
        let warning = text::session_host_failed(&format!("{cause:#}"));
        tracing::warn!("{warning}");
        self.warning = Some(warning);
        match LoginToken::prepare(self.make, self.asked, None) {
            Ok(without_the_logon) => {
                self.unelevated = without_the_logon.unelevated;
                start(self.token())
            }
            Err(refusal) => {
                self.refusal = Some(refusal);
                Err(refused())
            }
        }
    }

    fn token(&self) -> SessionToken<'_> {
        self.unelevated
            .as_ref()
            .map_or(SessionToken::Own, Unelevated::session_token)
    }
}
