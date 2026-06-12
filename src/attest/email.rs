//! Email social-proof provider (feature `proof-email`).
//!
//! This is a *reference skeleton*. Unlike the GitHub provider there is no public endpoint to
//! poll, so a real implementation needs an out-of-band confirmation channel — typically:
//!
//! 1. The app emails a one-time challenge to `account` and asks the user to publish (or reply
//!    with) the [`ProofProvider::proof_text`] signed by their key.
//! 2. Some collector (an inbox webhook, IMAP poller, or the user pasting the reply back) feeds
//!    the observed proof into [`EmailProvider::confirm`].
//!
//! Because that channel is application-specific, [`ProofProvider::verify`] here checks an
//! injected, already-observed proof rather than reaching out to a server.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use super::{Attestation, ProofProvider, Verified};
use crate::error::{Error, Result};
use crate::identity::peer_id_to_hex;

/// Verifies email control by matching an out-of-band-observed proof.
#[derive(Default, Clone)]
pub struct EmailProvider {
    /// Map of email address -> proof text the app observed that address publish/return.
    observed: Arc<Mutex<HashMap<String, String>>>,
}

impl EmailProvider {
    /// Create an email provider with no observed proofs yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that `account` was observed to return `proof` (e.g. via a signed reply the app
    /// collected). Call this from your inbox/IMAP integration before [`ProofProvider::verify`].
    pub fn confirm(&self, account: impl Into<String>, proof: impl Into<String>) {
        self.observed.lock().expect("email provider mutex poisoned").insert(account.into(), proof.into());
    }
}

#[async_trait]
impl ProofProvider for EmailProvider {
    fn id(&self) -> &str {
        "email"
    }

    fn proof_text(&self, att: &Attestation) -> String {
        format!(
            "I control confide key {key} for email {account}.\nsig:{sig}",
            key = peer_id_to_hex(&att.key),
            account = att.account,
            sig = att.signature.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        )
    }

    async fn verify(&self, att: &Attestation) -> Result<Verified> {
        let expected = self.proof_text(att);
        let observed = self.observed.lock().expect("email provider mutex poisoned").get(&att.account).cloned();
        match observed {
            Some(proof) if proof.contains(&expected) => {
                Ok(Verified { provider: self.id().to_string(), account: att.account.clone(), key: att.key })
            }
            Some(_) => Err(Error::Attestation(format!("observed proof for '{}' did not match expected text", att.account))),
            None => Err(Error::Attestation(format!("no observed email proof for '{}'", att.account))),
        }
    }
}
