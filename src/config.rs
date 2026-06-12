//! Node configuration.

/// Default cap on a single inbound message (16 MiB). Large files should be chunked by the
/// application or sent as smaller [`crate::Message::File`] payloads; this guards against a
/// peer trying to exhaust memory on one stream.
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;

/// How the node reaches the rest of the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relay {
    /// Use n0's public relay + discovery servers. Convenient for development; depends on
    /// third-party infrastructure.
    PublicN0,
    /// Disable relays (direct connections only). Useful for LAN/testing where both peers are
    /// directly reachable.
    Disabled,
}

/// Configuration for a [`crate::Node`].
#[derive(Debug, Clone)]
pub struct Config {
    /// Maximum size of a single inbound message, in bytes.
    pub max_message_size: usize,
    /// Relay / discovery strategy.
    pub relay: Relay,
}

impl Default for Config {
    fn default() -> Self {
        Self { max_message_size: DEFAULT_MAX_MESSAGE_SIZE, relay: Relay::PublicN0 }
    }
}

impl Config {
    /// Configuration for an always-online service (e.g. the GymBuddy backend) that accepts
    /// inbound sessions. Currently identical to [`Config::default`]; kept distinct so server
    /// and client call sites read clearly and can diverge later.
    pub fn server() -> Self {
        Self::default()
    }

    /// Configuration for a client that dials a service.
    pub fn client() -> Self {
        Self::default()
    }

    /// Builder-style override of [`Config::max_message_size`].
    pub fn with_max_message_size(mut self, bytes: usize) -> Self {
        self.max_message_size = bytes;
        self
    }

    /// Builder-style override of [`Config::relay`].
    pub fn with_relay(mut self, relay: Relay) -> Self {
        self.relay = relay;
        self
    }
}
