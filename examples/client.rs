//! Connect to an echo server by its peer id, send a text message, print the reply.
//!
//! Run with:
//!   cargo run --example client -- <server-peer-id-hex> [message]

use confide::{Config, Identity, Message, Node, peer_id_from_hex};

#[tokio::main]
async fn main() -> confide::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();

    let mut args = std::env::args().skip(1);
    let peer_hex = args.next().expect("usage: client <server-peer-id-hex> [message]");
    let text = args.next().unwrap_or_else(|| "hello over p2p".to_string());
    let peer = peer_id_from_hex(&peer_hex)?;

    let node = Node::spawn(Identity::generate(), Config::client()).await?;
    let session = node.connect(peer).await?;

    session.send(Message::text(&text)).await?;
    if let Some(Message::Text(reply)) = session.recv().await? {
        println!("server replied: {reply}");
    }

    session.close().await?;
    node.shutdown().await;
    Ok(())
}
