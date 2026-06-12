//! Identity binding: linking a [`PeerId`] to real-world accounts via verifiable social proofs.
//!
//! The transport already proves "you are talking to the holder of key X." This layer answers
//! the *separate* question "is key X really Alice?" using a Keybase-style model:
//!
//! 1. The key holder creates an [`Attestation`] — a claim, signed by their identity key, that
//!    they control `account` on some `provider` (e.g. GitHub user `alice`).
//! 2. They publish the [`ProofProvider::proof_text`] on that account (a gist, a DNS TXT record,
//!    a post, a signed email, ...).
//! 3. Anyone can [`Verifier::verify`] the attestation: the signature proves the *key* made the
//!    claim, and the provider fetch proves the *account* published it. Both together bind them.
//!
//! New providers slot in by implementing [`ProofProvider`] — the core types here never change.

use async_trait::async_trait;
use iroh::Signature;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::{self, Identity, PeerId};

#[cfg(feature = "proof-github")]
pub mod github;

#[cfg(feature = "proof-email")]
pub mod email;

/// A signed claim that the holder of `key` controls `account` on `provider`.
///
/// The signature covers the canonical bytes of the claim (see [`Attestation::signing_payload`]),
/// so it cannot be transplanted onto a different key, provider, or account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// The public key making the claim.
    pub key: PeerId,
    /// Provider identifier, matching [`ProofProvider::id`] (e.g. `"github"`).
    pub provider: String,
    /// The account on that provider (e.g. a username or domain).
    pub account: String,
    /// Unix seconds when the attestation was created (binds the claim to a point in time).
    pub issued_at: u64,
    /// ed25519 signature over [`Attestation::signing_payload`] (64 bytes).
    pub signature: Vec<u8>,
}

impl Attestation {
    /// Create and sign an attestation with the given identity.
    pub fn create(identity: &Identity, provider: impl Into<String>, account: impl Into<String>, issued_at: u64) -> Self {
        let mut att = Self {
            key: identity.public_id(),
            provider: provider.into(),
            account: account.into(),
            issued_at,
            signature: Vec::new(),
        };
        att.signature = identity.sign(&att.signing_payload()).to_bytes().to_vec();
        att
    }

    /// The canonical, unambiguous byte string that the signature covers. Length-prefixing each
    /// field prevents ambiguity between e.g. `("ab", "c")` and `("a", "bc")`.
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"confide-attestation/v1");
        out.extend_from_slice(&self.key);
        for field in [self.provider.as_bytes(), self.account.as_bytes()] {
            out.extend_from_slice(&(field.len() as u64).to_le_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out
    }

    /// Verify only the signature (that `key` really made this claim). This does **not** check
    /// that the account actually published a proof — use [`Verifier::verify`] for the full check.
    pub fn verify_signature(&self) -> Result<()> {
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| Error::Attestation(format!("signature must be 64 bytes, got {}", self.signature.len())))?;
        let sig = Signature::from_bytes(&sig_bytes);
        identity::verify(&self.key, &self.signing_payload(), &sig)
            .map_err(|e| Error::Attestation(format!("signature invalid: {e}")))
    }
}

/// Proof that an [`Attestation`] fully checked out: signature valid *and* the external account
/// published the expected proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The provider that was checked.
    pub provider: String,
    /// The account confirmed to be controlled by the key.
    pub account: String,
    /// The key now bound to the account.
    pub key: PeerId,
}

/// A pluggable proof method for one provider (GitHub gist, DNS TXT, X post, signed email, ...).
#[async_trait]
pub trait ProofProvider: Send + Sync {
    /// Stable provider identifier; must match [`Attestation::provider`].
    fn id(&self) -> &str;

    /// The exact text the user must publish on their account to prove control. Typically embeds
    /// the key and a signature so the proof is self-contained and tamper-evident.
    fn proof_text(&self, att: &Attestation) -> String;

    /// Fetch the published proof and confirm it binds `att.account` to `att.key`.
    ///
    /// Implementations should assume the signature has *already* been verified by [`Verifier`];
    /// their job is purely the external-publication check.
    async fn verify(&self, att: &Attestation) -> Result<Verified>;
}

/// Holds the set of providers an application trusts, and runs the full verification flow.
#[derive(Default)]
pub struct Verifier {
    providers: Vec<Box<dyn ProofProvider>>,
}

impl Verifier {
    /// Create an empty verifier. Register providers with [`Verifier::register`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a provider the application is willing to trust.
    pub fn register(mut self, provider: impl ProofProvider + 'static) -> Self {
        self.providers.push(Box::new(provider));
        self
    }

    /// Fully verify an attestation: check the signature, then ask the matching provider to
    /// confirm the external proof was published.
    pub async fn verify(&self, att: &Attestation) -> Result<Verified> {
        att.verify_signature()?;
        let provider = self
            .providers
            .iter()
            .find(|p| p.id() == att.provider)
            .ok_or_else(|| Error::Attestation(format!("no registered provider for '{}'", att.provider)))?;
        provider.verify(att).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct AlwaysOk;

    #[async_trait]
    impl ProofProvider for AlwaysOk {
        fn id(&self) -> &str {
            "test"
        }
        fn proof_text(&self, att: &Attestation) -> String {
            format!("proof:{}", identity::peer_id_to_hex(&att.key))
        }
        async fn verify(&self, att: &Attestation) -> Result<Verified> {
            Ok(Verified { provider: att.provider.clone(), account: att.account.clone(), key: att.key })
        }
    }

    #[test]
    fn signature_roundtrip_and_tamper_detection() {
        let id = Identity::generate();
        let att = Attestation::create(&id, "test", "alice", 1_700_000_000);
        assert!(att.verify_signature().is_ok());

        let mut tampered = att.clone();
        tampered.account = "mallory".into();
        assert!(tampered.verify_signature().is_err());
    }

    #[tokio::test]
    async fn verifier_runs_signature_then_provider() {
        let id = Identity::generate();
        let att = Attestation::create(&id, "test", "alice", 1_700_000_000);
        let verifier = Verifier::new().register(AlwaysOk);

        let verified = verifier.verify(&att).await.unwrap();
        assert_eq!(verified.account, "alice");
        assert_eq!(verified.key, id.public_id());
    }

    #[tokio::test]
    async fn verifier_rejects_unknown_provider() {
        let id = Identity::generate();
        let att = Attestation::create(&id, "unregistered", "alice", 1_700_000_000);
        let verifier = Verifier::new().register(AlwaysOk);
        assert!(verifier.verify(&att).await.is_err());
    }

    #[tokio::test]
    async fn verifier_rejects_bad_signature_before_calling_provider() {
        let id = Identity::generate();
        let mut att = Attestation::create(&id, "test", "alice", 1_700_000_000);
        att.signature = vec![0u8; 64];
        let verifier = Verifier::new().register(AlwaysOk);
        assert!(verifier.verify(&att).await.is_err());
    }
}
