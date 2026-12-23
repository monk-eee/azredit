//! Decides whether a Redis password is a valid Entra token for its username.

use azuniverse_clock::Clock;
use azuniverse_identity::{RemoteJwksValidator, TokenAudit};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

pub struct Authenticator {
    validator: RemoteJwksValidator,
    clock: Arc<dyn Clock>,
}

impl Authenticator {
    #[must_use]
    pub fn new(validator: RemoteJwksValidator, clock: Arc<dyn Clock>) -> Self {
        Self { validator, clock }
    }

    /// How long the token stays valid, or `None` when it is not accepted.
    ///
    /// The signature, issuer, audience and dates are checked by the family's
    /// shared validator. Azure then requires the username to be the token's own
    /// object ID.
    pub async fn check(&self, username: &str, token: &str) -> Option<Duration> {
        let audit = TokenAudit::of(token);
        let refuse = |reason: &str| {
            eprintln!(
                "sign-in refused for token {}: {reason}",
                audit.fingerprint()
            );
            None
        };
        let principal = match self.validator.validate(token).await {
            Ok(principal) if principal.verified => principal,
            Ok(_) => return refuse("signature not verified"),
            Err(error) => return refuse(error.reason()),
        };
        if !principal
            .oid
            .is_some_and(|oid| oid.eq_ignore_ascii_case(username))
        {
            return refuse("username is not the token's object ID");
        }
        match expiry(token).and_then(|at| {
            (UNIX_EPOCH + at)
                .duration_since(self.clock.now())
                .ok()
                .filter(|left| !left.is_zero())
        }) {
            Some(left) => Some(left),
            // The validator allows for clock skew. A connection cannot outlive its token.
            None => refuse("token has expired"),
        }
    }
}

/// Reads `exp` from a token that has already been validated.
fn expiry(token: &str) -> Option<Duration> {
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims.get("exp")?.as_u64().map(Duration::from_secs)
}
