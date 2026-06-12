//! The node: the entry point that owns the iroh endpoint and produces [`Session`]s.

use std::net::SocketAddr;

use futures::Stream;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, PublicKey, TransportAddr};

use crate::config::{Config, Relay};
use crate::error::{Error, Result};
use crate::identity::{Identity, PeerId};
use crate::session::Session;

/// ALPN protocol identifier negotiated on every connection. Bumping the suffix is how we'd
/// version the wire protocol; peers on different ALPNs simply won't connect.
pub const ALPN: &[u8] = b"confide/0";

/// A running node. Dial peers by public key with [`Node::connect`], or accept inbound sessions
/// with [`Node::incoming`] (the always-online / "server" side, e.g. the GymBuddy backend).
#[derive(Debug, Clone)]
pub struct Node {
    endpoint: Endpoint,
    config: Config,
}

impl Node {
    /// Bind a node with the given identity and configuration.
    pub async fn spawn(identity: Identity, config: Config) -> Result<Self> {
        let builder = match config.relay {
            Relay::PublicN0 => Endpoint::builder(presets::N0),
            Relay::Disabled => Endpoint::builder(presets::N0DisableRelay),
        };
        let endpoint = builder
            .secret_key(identity.secret_key())
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .map_err(|e| Error::Transport(format!("bind failed: {e}")))?;
        Ok(Self { endpoint, config })
    }

    /// This node's public key — share it so peers can dial in.
    pub fn peer_id(&self) -> PeerId {
        *self.endpoint.id().as_bytes()
    }

    /// Dial a peer by their public key and establish a 1:1 encrypted session.
    ///
    /// With [`Relay::PublicN0`](crate::Relay::PublicN0) the peer's network address is resolved
    /// via discovery, so the public key alone is enough.
    pub async fn connect(&self, peer: PeerId) -> Result<Session> {
        let key = PublicKey::from_bytes(&peer).map_err(|e| Error::Key(format!("invalid peer id: {e}")))?;
        let conn = self
            .endpoint
            .connect(key, ALPN)
            .await
            .map_err(|e| Error::Transport(format!("connect failed: {e}")))?;
        Ok(Session::new(conn, self.config.max_message_size))
    }

    /// Dial a peer at explicitly known IP addresses, bypassing discovery.
    ///
    /// Use this on a LAN, in tests, or whenever you already know how to reach the peer (e.g. the
    /// addresses were shared out-of-band). Required when running with [`Relay::Disabled`], where
    /// a bare public key can't be resolved to an address.
    pub async fn connect_direct(&self, peer: PeerId, addrs: &[SocketAddr]) -> Result<Session> {
        let key = PublicKey::from_bytes(&peer).map_err(|e| Error::Key(format!("invalid peer id: {e}")))?;
        let addr = EndpointAddr::from_parts(key, addrs.iter().copied().map(TransportAddr::Ip));
        let conn = self
            .endpoint
            .connect(addr, ALPN)
            .await
            .map_err(|e| Error::Transport(format!("connect failed: {e}")))?;
        Ok(Session::new(conn, self.config.max_message_size))
    }

    /// The socket addresses this node is bound to. Share these (alongside [`Node::peer_id`]) to
    /// let a peer reach you directly via [`Node::connect_direct`].
    pub fn direct_addresses(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// A stream of inbound sessions. Connections that fail their handshake are logged and
    /// skipped rather than ending the stream. The stream ends only when the endpoint closes.
    pub fn incoming(&self) -> impl Stream<Item = Session> + '_ {
        let max = self.config.max_message_size;
        // Box::pin so the returned stream is `Unpin` and callers can `.next().await` directly.
        Box::pin(futures::stream::unfold(self, move |node| async move {
            loop {
                let incoming = node.endpoint.accept().await?;
                match incoming.await {
                    Ok(conn) => return Some((Session::new(conn, max), node)),
                    Err(e) => {
                        tracing::warn!("inbound connection failed during handshake: {e}");
                        continue;
                    }
                }
            }
        }))
    }

    /// Close the endpoint and all its connections.
    pub async fn shutdown(&self) {
        self.endpoint.close().await;
    }
}
