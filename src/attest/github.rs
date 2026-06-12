//! GitHub social-proof provider (feature `proof-github`).
//!
//! The user publishes a public gist whose raw content contains [`ProofProvider::proof_text`].
//! Verification fetches the user's public gists and confirms one contains that exact text. The
//! proof text embeds the key and the attestation signature, so possession of the gist plus a
//! valid signature binds the GitHub account to the key.

use async_trait::async_trait;

use super::{Attestation, ProofProvider, Verified};
use crate::error::{Error, Result};
use crate::identity::peer_id_to_hex;

/// Verifies GitHub account control via a public gist.
pub struct GithubProvider {
    client: reqwest::Client,
    api_base: String,
}

impl Default for GithubProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl GithubProvider {
    /// Create a provider pointed at the public GitHub API.
    pub fn new() -> Self {
        Self { client: reqwest::Client::new(), api_base: "https://api.github.com".to_string() }
    }

    /// Override the API base URL (useful for tests / GitHub Enterprise).
    pub fn with_api_base(mut self, base: impl Into<String>) -> Self {
        self.api_base = base.into();
        self
    }
}

#[async_trait]
impl ProofProvider for GithubProvider {
    fn id(&self) -> &str {
        "github"
    }

    fn proof_text(&self, att: &Attestation) -> String {
        format!(
            "Verifying that I control confide key {key} on GitHub.\nsig:{sig}",
            key = peer_id_to_hex(&att.key),
            sig = hex_lower(&att.signature),
        )
    }

    async fn verify(&self, att: &Attestation) -> Result<Verified> {
        let expected = self.proof_text(att);
        let url = format!("{}/users/{}/gists", self.api_base, att.account);

        let gists: Vec<Gist> = self
            .client
            .get(&url)
            .header("User-Agent", "confide")
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| Error::Attestation(format!("github request failed: {e}")))?
            .error_for_status()
            .map_err(|e| Error::Attestation(format!("github returned error: {e}")))?
            .json()
            .await
            .map_err(|e| Error::Attestation(format!("parsing github response: {e}")))?;

        for gist in gists {
            for file in gist.files.into_values() {
                let raw = self
                    .client
                    .get(&file.raw_url)
                    .header("User-Agent", "confide")
                    .send()
                    .await
                    .map_err(|e| Error::Attestation(format!("fetching gist content: {e}")))?
                    .text()
                    .await
                    .map_err(|e| Error::Attestation(format!("reading gist content: {e}")))?;
                if raw.contains(&expected) {
                    return Ok(Verified { provider: self.id().to_string(), account: att.account.clone(), key: att.key });
                }
            }
        }

        Err(Error::Attestation(format!("no gist proving control of key found for github user '{}'", att.account)))
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(serde::Deserialize)]
struct Gist {
    files: std::collections::HashMap<String, GistFile>,
}

#[derive(serde::Deserialize)]
struct GistFile {
    raw_url: String,
}
