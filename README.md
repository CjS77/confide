# confide

End-to-end-encrypted, public-key-authenticated **1:1 messaging** for Rust, built on
[iroh](https://github.com/n0-computer/iroh).

Identity is a keypair — there are no usernames or passwords. A node *is* an ed25519 public
key; you dial a peer by their key and get an authenticated, encrypted QUIC channel. It was
built to replace a Telegram-bot transport (always-online service ⇄ many users) with something
self-hosted, but it's a general reusable library.

## Highlights

- **Public-key identity** — your address *is* your ed25519 key. No central account store.
- **End-to-end encrypted transport** — QUIC / TLS 1.3 via iroh; ~90% of connections go direct,
  with relay fallback and solid NAT traversal.
- **Typed, extensible messages** — `Text`, `Image`, `Sound`, `File`, plus a `Custom` escape
  hatch for app-defined payloads.
- **Pluggable identity binding** — a Keybase-style social-proof layer binds a key to real
  accounts (GitHub, email, …) so you can answer "is key X really Alice?".

## How it works

Four core types. The mental model is: **Identity** is *who you are*, **Config** is *how you
behave on the network*, **Node** is *your live presence* built from those two, and **Message**
is *what you exchange* once a Node hands you a `Session`.

```text
Identity ┐
         ├─► Node::spawn ─► Node ──connect()/incoming()──► Session ──send()/recv()──► Message
Config   ┘
```

### `Identity` — who you are

A long-term **ed25519 keypair**. There are no usernames or passwords; your identity *is* this
key.

- `public_id() -> PeerId` returns the 32-byte public key. This `PeerId` is simultaneously your
  **address** (others dial it) and what others **verify your signatures against** — that dual
  role is the point.
- The same key does two jobs: it authenticates the iroh transport *and* signs attestations
  (`sign()`), so a peer has exactly one identity, not separate "network" and "signing" keys.
- Persistence goes through the `KeyStore` trait. `Identity::load_or_generate(&store)` is the
  usual bootstrap — load the saved key, or mint one and persist it so the node keeps the same
  identity across restarts. `MemoryKeyStore` and `FileKeyStore` ship in-box; implement
  `KeyStore` yourself for a keychain/HSM. `Debug` prints only the public id — secret material is
  never logged.

### `Config` — how the node behaves on the network

A small value type with the two knobs a node needs:

- `relay: Relay` — `PublicN0` (use n0's public relay + discovery, so dialing a bare `PeerId`
  resolves to an address) or `Disabled` (direct only; supply addresses via `connect_direct`).
- `max_message_size: usize` — cap on a single inbound message (default 16 MiB). Guards `recv`
  against a peer exhausting memory on one stream; exceeding it yields `Error::TooLarge`.
- Constructors are intent-revealing: `Config::server()` / `Config::client()` (today identical to
  `default()`, kept separate so call sites read clearly and can diverge later), plus
  builder-style `.with_relay(...)` / `.with_max_message_size(...)`.

### `Node` — your live presence and entry point

The thing you spawn from an Identity + Config. It wraps an `iroh::Endpoint`, produces sessions,
and is `Clone` (cheap — it shares the endpoint), so you can hand it around.

- `Node::spawn(identity, config)` binds the endpoint and registers the `confide/0` ALPN (the
  protocol version — peers on a different ALPN won't connect).
- Two ways to get a `Session`:
  - **Client side:** `connect(peer_id)` dials by public key (discovery resolves the address), or
    `connect_direct(peer_id, &addrs)` when you already know where the peer is.
  - **Server side** (the always-online role): `incoming()` is a `Stream<Item = Session>`, one
    item per inbound connection. Failed handshakes are logged and skipped, not fatal.
- `peer_id()` is your own key to share; `direct_addresses()` are your bound sockets;
  `shutdown()` closes everything.

A key safety property: the `Session` a Node hands you carries the peer's **authenticated** key
(taken from the QUIC handshake), so `session.peer()` is the key the remote actually proved
control of — not something you asserted.

### `Message` — what you exchange

The typed payload sent over a `Session`: a `#[non_exhaustive]` enum.

- `Text(String)`, `Image { mime, data }`, `Sound { mime, data, duration }`,
  `File { name, mime, data }` — covering the text + voice + file use cases, with `data` as
  `bytes::Bytes`.
- `Custom { kind, data }` is the extensibility hatch: apps serialize their own type into `data`
  and dispatch on `kind`, without this library knowing anything about it.
- `#[non_exhaustive]` means new built-in variants can be added later without breaking your
  `match` arms (keep a `_ =>` arm).
- On the wire it's postcard-encoded, and each message travels on its own QUIC uni-stream — so
  `send`/`recv` (and the `messages()` stream) deal in whole `Message`s, never raw bytes or
  framing.

In practice: `Identity::load_or_generate` → `Node::spawn(identity, Config::server())` → loop
over `node.incoming()` → for each `Session`, `recv()` a `Message` and `send()` one back.

## Quick start

Echo service (the always-online side, e.g. a backend):

```rust
use futures::StreamExt;
use confide::{Config, Identity, Message, Node, peer_id_to_hex};

#[tokio::main]
async fn main() -> confide::Result<()> {
    let node = Node::spawn(Identity::generate(), Config::server()).await?;
    println!("dial me at {}", peer_id_to_hex(&node.peer_id()));

    let mut sessions = node.incoming();
    while let Some(session) = sessions.next().await {
        tokio::spawn(async move {
            while let Ok(Some(Message::Text(t))) = session.recv().await {
                let _ = session.send(Message::text(format!("echo: {t}"))).await;
            }
        });
    }
    Ok(())
}
```

Client:

```rust
use confide::{Config, Identity, Message, Node, peer_id_from_hex};

let node = Node::spawn(Identity::generate(), Config::client()).await?;
let session = node.connect(peer_id_from_hex(server_id)?).await?;
session.send(Message::text("hello")).await?;
if let Some(Message::Text(reply)) = session.recv().await? {
    println!("{reply}");
}
```

Run the bundled examples:

```sh
cargo run --example echo_server          # prints its peer id
cargo run --example client -- <peer-id>  # connects by public key, prints the echo
```

## Identity & keys

```rust
use confide::{Identity, FileKeyStore};

// Persist one stable identity across restarts.
let store = FileKeyStore::new("/var/lib/myapp/identity.key");
let identity = Identity::load_or_generate(&store)?;
```

Implement the `KeyStore` trait to back keys with an OS keychain or HSM. `FileKeyStore` writes
raw bytes with `0600` perms and is **not encrypted at rest** — for production, wrap with a
passphrase-derived key (e.g. `age`) or use a keychain.

## Binding keys to identities (attestation)

The transport proves you're talking to the holder of key X. It does **not** prove key X is a
particular person — bind that yourself:

```rust
use confide::attest::{Attestation, Verifier};
# #[cfg(feature = "proof-github")]
use confide::attest::github::GithubProvider;

// 1. The key holder signs a claim and publishes the proof text on their account.
let att = Attestation::create(&identity, "github", "alice", now_unix);

// 2. Anyone verifies: signature (the key made the claim) + provider check (the account
//    published it).
# #[cfg(feature = "proof-github")]
# async fn check(att: &Attestation) -> confide::Result<()> {
let verifier = Verifier::new().register(GithubProvider::new());
let verified = verifier.verify(att).await?;   // Err if either half fails
# Ok(()) }
```

Add a provider by implementing `ProofProvider` — the core types don't change. Providers ship
behind feature flags (`proof-github`, `proof-email`). For a hub-and-spoke app, the simplest
trust anchor is to register keys through your existing authenticated signup flow and pin the
server's key in the client; social proofs layer on top.

## Security model (read this)

| Property | v1 status |
|---|---|
| Transport authentication + encryption | ✅ iroh QUIC/TLS 1.3 (forward secrecy via ephemeral handshake keys) |
| Key → person binding | ⚠️ your responsibility — use `attest` and/or a registry |
| Offline / store-and-forward | ❌ out of scope — both peers must be online |
| Metadata privacy (who talks to whom) | ❌ a relay can observe connection metadata (not contents) |

**Self-sovereignty:** the defaults use n0's public relay + discovery servers, which is
convenient but depends on third-party infrastructure. For production, self-host iroh relays and
point the node at them; use `Config::default().with_relay(Relay::Disabled)` for direct-only
(LAN/testing) and `Node::connect_direct` when you already know a peer's address.

## Feature flags

- `proof-github` — GitHub gist social-proof provider (pulls in `reqwest`).
- `proof-email` — email proof skeleton (bring your own inbox/IMAP integration).

## Status

v1: live-connection-only, 1:1. Group chat and offline mailbox (which would layer a
double-ratchet over a store-and-forward relay) are intentionally not implemented yet.

## License

MIT OR Apache-2.0.
