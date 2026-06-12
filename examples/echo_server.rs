//! An always-online echo service, shaped like the GymBuddy backend: accept inbound sessions,
//! and for each, echo back any text/file message received.
//!
//! Run with:
//!   cargo run --example echo_server
//! It prints its peer id; pass that to the `client` example.

use futures::StreamExt;
use confide::{Config, Identity, Message, Node, peer_id_to_hex};

#[tokio::main]
async fn main() -> confide::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();

    let node = Node::spawn(Identity::generate(), Config::server()).await?;
    println!("echo server listening.\npeer id: {}", peer_id_to_hex(&node.peer_id()));

    let mut sessions = node.incoming();
    while let Some(session) = sessions.next().await {
        tokio::spawn(async move {
            let peer = peer_id_to_hex(&session.peer());
            tracing::info!(%peer, "session opened");
            while let Ok(Some(msg)) = session.recv().await {
                match msg {
                    Message::Text(text) => {
                        tracing::info!(%peer, %text, "recv text");
                        let _ = session.send(Message::text(format!("echo: {text}"))).await;
                    }
                    Message::File { name, mime, data } => {
                        tracing::info!(%peer, %name, %mime, bytes = data.len(), "recv file");
                        let _ = session.send(Message::File { name, mime, data }).await;
                    }
                    other => tracing::info!(%peer, ?other, "recv other"),
                }
            }
            tracing::info!(%peer, "session closed");
        });
    }
    Ok(())
}
