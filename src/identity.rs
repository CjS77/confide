//! Cryptographic identity: an ed25519 keypair that doubles as the node's network address.
//!
//! The same keypair iroh uses to authenticate the transport is also used to sign
//! [attestations](crate::attest), so a peer has exactly one long-term identity.

use std::sync::{Arc, Mutex};

use iroh::{PublicKey, SecretKey, Signature};

use crate::error::{Error, Result};

/// A peer's public identity: the 32-byte ed25519 public key. This is what you share with
/// others so they can dial you, and what others verify your signatures against.
pub type PeerId = [u8; 32];

/// Render a [`PeerId`] as lowercase hex (handy for logs and CLI args).
pub fn peer_id_to_hex(id: &PeerId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a [`PeerId`] from a 64-char hex string.
pub fn peer_id_from_hex(s: &str) -> Result<PeerId> {
    let s = s.trim();
    if s.len() != 64 {
        return Err(Error::Key(format!("expected 64 hex chars, got {}", s.len())));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|e| Error::Key(format!("invalid hex: {e}")))?;
    }
    Ok(out)
}

/// A long-term identity backed by an ed25519 secret key.
///
/// Clone is intentionally supported (the inner key is reference-counted and zeroized on final
/// drop) so the identity can be handed to both the [`Node`](crate::Node) and the attestation
/// layer.
#[derive(Clone)]
pub struct Identity {
    secret: SecretKey,
}

impl Identity {
    /// Generate a fresh random identity from the OS CSPRNG.
    pub fn generate() -> Self {
        Self { secret: SecretKey::generate() }
    }

    /// Reconstruct an identity from raw 32-byte secret-key material.
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Self {
        Self { secret: SecretKey::from_bytes(bytes) }
    }

    /// The public identifier to share with peers.
    pub fn public_id(&self) -> PeerId {
        *self.secret.public().as_bytes()
    }

    /// Sign an arbitrary message with the identity key (used by the attestation layer).
    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.secret.sign(msg)
    }

    /// Load an identity from a [`KeyStore`], or generate-and-persist one if absent.
    ///
    /// This is the common bootstrap path: a node keeps the same identity across restarts.
    pub fn load_or_generate(store: &impl KeyStore) -> Result<Self> {
        match store.load()? {
            Some(bytes) => Ok(Self::from_secret_bytes(&bytes)),
            None => {
                let id = Self::generate();
                id.save(store)?;
                Ok(id)
            }
        }
    }

    /// Persist the secret key to a [`KeyStore`].
    pub fn save(&self, store: &impl KeyStore) -> Result<()> {
        store.store(&self.secret.to_bytes())
    }

    /// The underlying iroh secret key, for constructing an [`Endpoint`](iroh::Endpoint).
    pub(crate) fn secret_key(&self) -> SecretKey {
        self.secret.clone()
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print secret material.
        f.debug_struct("Identity").field("public_id", &peer_id_to_hex(&self.public_id())).finish()
    }
}

/// Verify that `signature` over `msg` was produced by the holder of `peer`.
pub fn verify(peer: &PeerId, msg: &[u8], signature: &Signature) -> Result<()> {
    let key = PublicKey::from_bytes(peer).map_err(|e| Error::Key(format!("invalid peer id: {e}")))?;
    key.verify(msg, signature).map_err(|e| Error::Key(format!("signature verification failed: {e}")))
}

/// Persistence for secret-key material.
///
/// Implementations decide where and how secrets are stored. **Secret bytes must never be
/// logged or written in plaintext to shared locations** — see [`FileKeyStore`] for the
/// expectations around file permissions and at-rest encryption.
pub trait KeyStore {
    /// Load the stored secret key, or `None` if nothing is stored yet.
    fn load(&self) -> Result<Option<[u8; 32]>>;
    /// Persist the secret key, overwriting any existing value.
    fn store(&self, secret: &[u8; 32]) -> Result<()>;
}

/// In-memory key store, primarily for tests and ephemeral nodes.
#[derive(Default, Clone)]
pub struct MemoryKeyStore {
    inner: Arc<Mutex<Option<[u8; 32]>>>,
}

impl MemoryKeyStore {
    /// Create an empty in-memory store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyStore for MemoryKeyStore {
    fn load(&self) -> Result<Option<[u8; 32]>> {
        Ok(*self.inner.lock().expect("key store mutex poisoned"))
    }

    fn store(&self, secret: &[u8; 32]) -> Result<()> {
        *self.inner.lock().expect("key store mutex poisoned") = Some(*secret);
        Ok(())
    }
}

/// File-backed key store.
///
/// The secret is written as raw bytes with `0600` permissions on Unix. **This is not encrypted
/// at rest.** For production, prefer an OS keychain or wrap the bytes with a passphrase-derived
/// key (e.g. `age`) before storing; this impl exists as a simple, portable default.
pub struct FileKeyStore {
    path: std::path::PathBuf,
}

impl FileKeyStore {
    /// Create a file key store at `path`. The file is created on first [`store`](KeyStore::store).
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl KeyStore for FileKeyStore {
    fn load(&self) -> Result<Option<[u8; 32]>> {
        match std::fs::read(&self.path) {
            Ok(bytes) => {
                let arr: [u8; 32] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Key(format!("key file {} has wrong length", self.path.display())))?;
                Ok(Some(arr))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io(e)),
        }
    }

    fn store(&self, secret: &[u8; 32]) -> Result<()> {
        std::fs::write(&self.path, secret)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_id_is_stable_across_reload() {
        let id = Identity::generate();
        let bytes = id.secret_key().to_bytes();
        let reloaded = Identity::from_secret_bytes(&bytes);
        assert_eq!(id.public_id(), reloaded.public_id());
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let id = Identity::generate();
        let msg = b"attestation payload";
        let sig = id.sign(msg);
        assert!(verify(&id.public_id(), msg, &sig).is_ok());
        assert!(verify(&id.public_id(), b"tampered", &sig).is_err());
    }

    #[test]
    fn memory_store_load_or_generate_is_idempotent() {
        let store = MemoryKeyStore::new();
        let first = Identity::load_or_generate(&store).unwrap();
        let second = Identity::load_or_generate(&store).unwrap();
        assert_eq!(first.public_id(), second.public_id());
    }

    #[test]
    fn hex_roundtrip() {
        let id = Identity::generate().public_id();
        let hex = peer_id_to_hex(&id);
        assert_eq!(peer_id_from_hex(&hex).unwrap(), id);
        assert!(peer_id_from_hex("too-short").is_err());
    }
}
