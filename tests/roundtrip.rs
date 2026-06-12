//! End-to-end test over a real iroh connection on loopback, with relays/discovery disabled so
//! the test is fully offline.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use confide::{Config, Identity, Message, Node, Relay};

/// Map a wildcard bind address (0.0.0.0 / [::]) to loopback so the client can dial it.
fn dialable(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    addrs
        .into_iter()
        .filter(|a| a.is_ipv4())
        .map(|a| if a.ip().is_unspecified() { SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), a.port()) } else { a })
        .collect()
}

#[tokio::test]
async fn text_and_file_roundtrip_over_loopback() {
    let cfg = || Config::default().with_relay(Relay::Disabled);

    let server = Node::spawn(Identity::generate(), cfg()).await.expect("spawn server");
    let server_id = server.peer_id();
    let server_addrs = dialable(server.direct_addresses());

    // Server: accept one session and echo every message back.
    let server_task = tokio::spawn(async move {
        use futures::StreamExt;
        let mut sessions = server.incoming();
        let session = sessions.next().await.expect("incoming session");
        while let Ok(Some(msg)) = session.recv().await {
            session.send(msg).await.expect("echo send");
        }
    });

    let client = Node::spawn(Identity::generate(), cfg()).await.expect("spawn client");
    let session = tokio::time::timeout(Duration::from_secs(10), client.connect_direct(server_id, &server_addrs))
        .await
        .expect("connect timed out")
        .expect("connect");

    // The session's peer must be the authenticated server key — not something we asserted.
    assert_eq!(session.peer(), server_id);

    // Text round-trip.
    session.send(Message::text("ping")).await.expect("send text");
    let reply = session.recv().await.expect("recv text").expect("text present");
    assert_eq!(reply, Message::text("ping"));

    // File round-trip.
    let file = Message::File { name: "notes.txt".into(), mime: "text/plain".into(), data: Bytes::from_static(b"hello bytes") };
    session.send(file.clone()).await.expect("send file");
    let echoed = session.recv().await.expect("recv file").expect("file present");
    assert_eq!(echoed, file);

    session.close().await.expect("close");
    client.shutdown().await;
    server_task.abort();
}

#[tokio::test]
async fn connecting_to_unknown_peer_fails() {
    let client = Node::spawn(Identity::generate(), Config::default().with_relay(Relay::Disabled))
        .await
        .expect("spawn client");

    // A random key with no reachable address must not yield a session.
    let nobody = Identity::generate().public_id();
    let unreachable = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
    let result = tokio::time::timeout(Duration::from_secs(5), client.connect_direct(nobody, &[unreachable])).await;

    // Either the connect call returns an error, or it never completes (timeout) — both mean we
    // did not silently connect to the wrong/absent peer.
    match result {
        Ok(inner) => assert!(inner.is_err(), "expected connect to fail, got a session"),
        Err(_timeout) => {}
    }
    client.shutdown().await;
}
