//! A live 1:1 encrypted channel with a peer.
//!
//! Wire model: each [`Message`] is sent on its own QUIC uni-directional stream — the sender
//! writes the postcard-encoded message and finishes the stream; the receiver accepts the next
//! stream and reads it to end. This gives natural per-message framing and lets large payloads
//! stream independently without head-of-line blocking between messages.

use futures::Stream;
use iroh::endpoint::{Connection, ConnectionError, VarInt};

use crate::error::{Error, Result};
use crate::identity::PeerId;
use crate::message::Message;

/// A connected, authenticated, end-to-end-encrypted session with exactly one peer.
#[derive(Debug)]
pub struct Session {
    peer: PeerId,
    conn: Connection,
    max_message_size: usize,
}

impl Session {
    /// Wrap an established iroh connection. The peer id is taken from the authenticated
    /// handshake, so it is guaranteed to be the key the remote actually proved control of.
    pub(crate) fn new(conn: Connection, max_message_size: usize) -> Self {
        let peer = *conn.remote_id().as_bytes();
        Self { peer, conn, max_message_size }
    }

    /// The authenticated public key of the remote peer.
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// Send a message to the peer.
    pub async fn send(&self, msg: Message) -> Result<()> {
        let bytes = msg.encode()?;
        let mut stream = self.conn.open_uni().await.map_err(transport)?;
        stream.write_all(&bytes).await.map_err(transport)?;
        stream.finish().map_err(transport)?;
        // Wait for the peer to acknowledge the stream so a subsequent close() can't race ahead
        // of delivery.
        stream.stopped().await.map_err(transport)?;
        Ok(())
    }

    /// Await the next message from the peer.
    ///
    /// Returns `Ok(None)` when the peer has closed the session cleanly (no more messages will
    /// arrive). Returns `Err` on an unexpected transport failure.
    pub async fn recv(&self) -> Result<Option<Message>> {
        let mut stream = match self.conn.accept_uni().await {
            Ok(stream) => stream,
            Err(e) if is_clean_close(&e) => return Ok(None),
            Err(e) => return Err(Error::Transport(e.to_string())),
        };
        let bytes = stream.read_to_end(self.max_message_size).await.map_err(|e| {
            // A read-to-end failure that's purely a size-limit hit deserves a clearer error.
            match e {
                iroh::endpoint::ReadToEndError::TooLong => Error::TooLarge { limit: self.max_message_size },
                other => Error::Transport(other.to_string()),
            }
        })?;
        Ok(Some(Message::decode(&bytes)?))
    }

    /// Borrow the session as a [`Stream`] of incoming messages. The stream ends when the peer
    /// closes the session.
    pub fn messages(&self) -> impl Stream<Item = Result<Message>> + '_ {
        // Box::pin so the returned stream is `Unpin` and callers can `.next().await` directly.
        Box::pin(futures::stream::unfold(self, |session| async move {
            match session.recv().await {
                Ok(Some(msg)) => Some((Ok(msg), session)),
                Ok(None) => None,
                Err(e) => Some((Err(e), session)),
            }
        }))
    }

    /// Close the session gracefully.
    pub async fn close(self) -> Result<()> {
        self.conn.close(VarInt::from_u32(0), b"bye");
        Ok(())
    }
}

fn transport(e: impl std::fmt::Display) -> Error {
    Error::Transport(e.to_string())
}

/// Distinguish a peer/local-initiated clean shutdown from a genuine transport fault.
fn is_clean_close(e: &ConnectionError) -> bool {
    matches!(
        e,
        ConnectionError::ApplicationClosed(_) | ConnectionError::LocallyClosed | ConnectionError::ConnectionClosed(_)
    )
}
