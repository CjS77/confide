//! # confide
//!
//! End-to-end-encrypted, public-key-authenticated 1:1 messaging, built on
//! [iroh](https://github.com/n0-computer/iroh).
//!
//! Identity is a keypair — there are no usernames or passwords. A node *is* an ed25519 public
//! key; you dial a peer by their key and get an authenticated, encrypted QUIC channel.
//!
//! ## Quick start
//!
//! ```no_run
//! use confide::{Identity, Node, Config, Message};
//! use futures::StreamExt;
//!
//! # async fn run() -> confide::Result<()> {
//! // Always-online service (e.g. a chat backend) accepting inbound sessions.
//! let node = Node::spawn(Identity::generate(), Config::server()).await?;
//! println!("dial me at {}", confide::peer_id_to_hex(&node.peer_id()));
//!
//! let mut sessions = node.incoming();
//! while let Some(session) = sessions.next().await {
//!     tokio::spawn(async move {
//!         while let Ok(Some(msg)) = session.recv().await {
//!             if let Message::Text(t) = msg {
//!                 let _ = session.send(Message::text(format!("echo: {t}"))).await;
//!             }
//!         }
//!     });
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Threat model (read me)
//!
//! - The transport authenticates and encrypts: you know you're talking to the holder of key X,
//!   and bytes are encrypted in flight. For a direct live session this is genuinely end-to-end.
//! - It does **not** tell you that key X belongs to a particular person. Use the
//!   [`attest`] layer (social proofs / web of trust) or your own registry to bind keys to
//!   identities.
//! - v1 is **live-connection only**: there is no offline store-and-forward.
//! - A relay (if used) sees connection metadata (who talks to whom), though not message
//!   contents. For production, self-host iroh relays rather than relying on public ones.

#![warn(missing_docs)]

pub mod attest;
mod config;
mod error;
mod identity;
mod message;
mod node;
mod session;

pub use config::{Config, DEFAULT_MAX_MESSAGE_SIZE, Relay};
pub use error::{Error, Result};
pub use identity::{FileKeyStore, Identity, KeyStore, MemoryKeyStore, PeerId, peer_id_from_hex, peer_id_to_hex, verify};
pub use message::Message;
pub use node::{ALPN, Node};
pub use session::Session;

/// Re-export of iroh's [`Signature`](iroh::Signature) type, used by the attestation layer.
pub use iroh::Signature;
