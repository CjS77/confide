//! The application message type exchanged over a [`Session`](crate::Session).

use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// A message exchanged between two peers.
///
/// Marked `#[non_exhaustive]` so new built-in variants can be added without breaking callers,
/// and [`Message::Custom`] lets applications carry their own typed payloads (serialize your
/// type into the `data` field and dispatch on `kind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Message {
    /// A UTF-8 text message.
    Text(String),
    /// An image with its MIME type (e.g. `image/png`).
    Image {
        /// MIME type of the image.
        mime: String,
        /// Raw image bytes.
        data: Bytes,
    },
    /// An audio clip (e.g. a voice note), mirroring the Telegram voice use case.
    Sound {
        /// MIME type of the audio (e.g. `audio/ogg`).
        mime: String,
        /// Raw audio bytes.
        data: Bytes,
        /// Optional playback duration.
        duration: Option<Duration>,
    },
    /// An arbitrary named file.
    File {
        /// Original file name.
        name: String,
        /// MIME type, if known.
        mime: String,
        /// Raw file bytes.
        data: Bytes,
    },
    /// An application-defined payload. `kind` namespaces the payload so the receiving app can
    /// dispatch; `data` is opaque to this library.
    Custom {
        /// Application-defined discriminator.
        kind: String,
        /// Opaque payload bytes.
        data: Bytes,
    },
}

impl Message {
    /// Convenience constructor for a text message.
    pub fn text(s: impl Into<String>) -> Self {
        Message::Text(s.into())
    }

    /// Serialize to wire bytes (postcard).
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        Ok(postcard::to_stdvec(self)?)
    }

    /// Deserialize from wire bytes (postcard).
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let cases = vec![
            Message::text("hello"),
            Message::Image { mime: "image/png".into(), data: Bytes::from_static(&[1, 2, 3]) },
            Message::Sound { mime: "audio/ogg".into(), data: Bytes::from_static(&[4, 5]), duration: Some(Duration::from_secs(3)) },
            Message::File { name: "a.txt".into(), mime: "text/plain".into(), data: Bytes::from_static(b"body") },
            Message::Custom { kind: "gymbuddy/workout".into(), data: Bytes::from_static(b"{}") },
        ];
        for msg in cases {
            let encoded = msg.encode().unwrap();
            assert_eq!(Message::decode(&encoded).unwrap(), msg);
        }
    }
}
