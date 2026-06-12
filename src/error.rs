//! Error type for the crate.

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced by confide.
///
/// Transport-layer failures from iroh are flattened into [`Error::Transport`] with their
/// display string. iroh's error types come from `n0_error` and don't compose cleanly with
/// `thiserror`'s `#[from]`, so we stringify them at the boundary rather than leak them.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The underlying iroh/QUIC transport failed (bind, connect, accept, stream io).
    #[error("transport error: {0}")]
    Transport(String),

    /// A message could not be (de)serialized.
    #[error("codec error: {0}")]
    Codec(#[from] postcard::Error),

    /// An incoming message exceeded the configured maximum size.
    #[error("message exceeds maximum size of {limit} bytes")]
    TooLarge {
        /// The configured limit that was exceeded.
        limit: usize,
    },

    /// Key material could not be loaded, parsed, or persisted.
    #[error("key error: {0}")]
    Key(String),

    /// An attestation signature did not verify, or its proof check failed.
    #[error("attestation error: {0}")]
    Attestation(String),

    /// A local I/O operation failed (e.g. reading a key file).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
