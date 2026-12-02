//! Optional end-to-end coverage over the public Tor network.

#[path = "support/arti_trace.rs"]
mod arti_trace;

use std::{path::Path, time::Duration};

use p2p::message::Message;
use p2p::transport::split;
use runtime::tor::TorNetwork;

/// Requires outbound access to public Tor relays; uses two independent keystores.
/// Run explicitly with:
/// `cargo test -p runtime --test onion_transport -- --ignored --nocapture`.
#[test]
#[ignore = "requires real Tor relay access and onion descriptor publication"]
fn two_embedded_services_exchange_framed_messages() -> Result<(), Box<dyn std::error::Error>> {
    arti_trace::init()?;
    // Aborted Tor tasks flush state as the runtime finishes shutting down.
    // Keep their directories alive through shutdown, including on test failure.
    let alice_dir = tempfile::tempdir()?;
    let bob_dir = tempfile::tempdir()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let result = runtime.block_on(exchange_framed_messages(alice_dir.path(), bob_dir.path()));
    drop(runtime);
    result
}

async fn exchange_framed_messages(
    alice_dir: &Path,
    bob_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let (alice, _alice_incoming) = TorNetwork::start(alice_dir, true, &[19000])?;
    let (bob, mut bob_incoming) = TorNetwork::start(bob_dir, true, &[19000])?;
    eprintln!("Waiting for two embedded onion services to publish descriptors");
    tokio::try_join!(wait_for_service(&alice), wait_for_service(&bob))?;
    let identity = bob
        .status()
        .borrow()
        .onion
        .ok_or("missing published onion")?;
    let endpoint = identity.endpoint(19000);
    let accept = async {
        let incoming = tokio::time::timeout(Duration::from_secs(180), bob_incoming.recv())
            .await
            .map_err(|_| p2p::Error::HandshakeTimeout)?
            .ok_or(p2p::Error::Closed)?;
        bob.accept_p2p(incoming.stream).await
    };
    let (client, server) = tokio::try_join!(alice.connect_p2p(&endpoint), accept)?;
    let (mut client_writer, mut client_reader) = split(client);
    let (mut server_writer, mut server_reader) = split(server);
    tokio::time::timeout(Duration::from_secs(120), async {
        client_writer.send(&Message::Ping(42)).await?;
        assert_eq!(server_reader.recv().await?, Message::Ping(42));
        server_writer.send(&Message::Pong(42)).await?;
        assert_eq!(client_reader.recv().await?, Message::Pong(42));
        Ok::<(), p2p::Error>(())
    })
    .await??;
    eprintln!("Two embedded onion services exchanged secured Ping/Pong over public Tor");
    Ok(())
}

async fn wait_for_service(network: &TorNetwork) -> Result<(), Box<dyn std::error::Error>> {
    let mut status = network.status();
    tokio::time::timeout(Duration::from_mins(15), async {
        while !network.ready() {
            status.changed().await?;
        }
        Ok::<(), tokio::sync::watch::error::RecvError>(())
    })
    .await??;
    Ok(())
}
