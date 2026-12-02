//! Repeatable block-relay measurements. Memory transport results are not Tor benchmarks.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use chain::pow::RandomXPow;
use circuit::proof::ProvingKey;
use crypto::keys::SpendingKey;
use p2p::address::NetAddr;
use p2p::transport::{self, Stream};
use protocol::address::KryptosAddress;
use protocol::block::Block;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use runtime::config::{Config, DEFAULT_P2P_PORT};
use runtime::metrics::Metrics;
use runtime::miner::Template;
use runtime::node::{self, Handle, Request, Response, Submission};
use runtime::tor::{Incoming, TorNetwork};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use wallet::keys::WalletKeys;

const CHUNK_DELAY: Duration = Duration::from_millis(75);
const SAMPLES: usize = 4;

/// Delays wire chunks in both directions without parsing application frames.
/// This memory proxy models stream latency, not Tor's encryption or routing.
fn delayed_network(
    identity: NetAddr,
    delay: Duration,
) -> (Arc<TorNetwork>, mpsc::Receiver<Incoming>, JoinHandle<()>) {
    let (network, mut incoming) =
        runtime::tor::test_support::network(identity, &[DEFAULT_P2P_PORT]);
    let (forward, received) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        let mut bridges = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = bridges.join_next(), if !bridges.is_empty() => {},
                next = incoming.recv() => {
                    let Some(Incoming {port, stream}) = next else { break; };
                    let (application, relay) = tokio::io::duplex(64 * 1024);
                    if forward.send(Incoming {port, stream: Stream::from(application)}).await.is_err() {
                        break;
                    }
                    bridges.spawn(async move {
                        let (outside_read, outside_write) = tokio::io::split(stream);
                        let (inside_read, inside_write) = tokio::io::split(relay);
                        tokio::select! {
                            _ = copy_delayed(outside_read, inside_write, delay) => {},
                            _ = copy_delayed(inside_read, outside_write, delay) => {},
                        }
                    });
                }
            }
        }
    });
    (network, received, task)
}

async fn copy_delayed(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    delay: Duration,
) -> std::io::Result<()> {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return writer.shutdown().await;
        }
        tokio::time::sleep(delay).await;
        writer.write_all(&buffer[..count]).await?;
        writer.flush().await?;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn framed_p2p_messages_cross_a_delayed_stream_proxy() {
    let server_identity = NetAddr::TorV3([231; 32]);
    let (_server_network, mut incoming, bridge) =
        delayed_network(server_identity, Duration::from_millis(1));
    let (client, _incoming) = runtime::tor::test_support::network(NetAddr::TorV3([232; 32]), &[]);
    let endpoint = server_identity.endpoint(DEFAULT_P2P_PORT);
    let accept = async {
        let request = incoming.recv().await.ok_or(p2p::Error::Closed)?;
        Ok::<_, p2p::Error>(request.stream)
    };
    let (client, server) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(client.connect(&endpoint), accept)
    })
    .await
    .expect("the stream proxy must deliver an onion connection")
    .unwrap();
    let (mut client_writer, mut client_reader) = transport::split(client);
    let (mut server_writer, mut server_reader) = transport::split(server);
    tokio::time::timeout(Duration::from_secs(10), async {
        client_writer
            .send(&p2p::message::Message::Ping(231))
            .await
            .unwrap();
        assert_eq!(
            server_reader.recv().await.unwrap(),
            p2p::message::Message::Ping(231)
        );
        server_writer
            .send(&p2p::message::Message::Pong(231))
            .await
            .unwrap();
        assert_eq!(
            client_reader.recv().await.unwrap(),
            p2p::message::Message::Pong(231)
        );
    })
    .await
    .expect("the stream proxy must carry framed application messages");
    bridge.abort();
}

async fn template(node: &Handle) -> Template {
    let (reply, response) = oneshot::channel();
    node.events()
        .send(node::Event::TemplateRequest(reply))
        .await
        .unwrap();
    response.await.unwrap().unwrap()
}

async fn metrics(node: &Handle) -> Metrics {
    let Response::Metrics(metrics) = node.request(Request::Metrics).await.unwrap() else {
        panic!("expected metrics");
    };
    *metrics
}

async fn submit(node: &Handle, block: Block) -> Submission {
    let Response::BlockSubmitted(result) = node
        .request(Request::SubmitBlock(Box::new(block)))
        .await
        .unwrap()
    else {
        panic!("expected block submission");
    };
    result
}

async fn solve(
    template: Template,
    key: Arc<ProvingKey>,
    payout: KryptosAddress,
    seed: u64,
) -> Block {
    tokio::task::spawn_blocking(move || {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let pow = RandomXPow::new(template.params.randomx_key).unwrap();
        let (mut header, transactions) = template.assemble(&payout, &key, &mut rng).unwrap();
        assert!(pow.mine(&mut header, 100_000, &mut rng).unwrap());
        Block::new(header, transactions)
    })
    .await
    .unwrap()
}

fn payout() -> KryptosAddress {
    let mut rng = ChaCha20Rng::seed_from_u64(902);
    WalletKeys::from_spending_key(SpendingKey::random(&mut rng))
        .unwrap()
        .default_address()
        .unwrap()
}

async fn proving_key() -> Arc<ProvingKey> {
    Arc::new(
        tokio::task::spawn_blocking(|| ProvingKey::build().unwrap())
            .await
            .unwrap(),
    )
}

async fn ready_for_mining(node: &Handle, timeout: Duration) {
    tokio::time::timeout(timeout, async {
        loop {
            if matches!(
                node.request(Request::MiningReadiness).await.unwrap(),
                Response::MiningReadiness(None)
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("an authenticated peer must complete initial synchronization");
}

async fn accepted_after(node: &Handle, hash: protocol::block::BlockHash, start: Instant) -> u64 {
    let mut tip = node.tip();
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if *tip.borrow_and_update() == hash {
                return u64::try_from(start.elapsed().as_micros()).unwrap();
            }
            tip.changed().await.unwrap();
        }
    })
    .await
    .expect("block must propagate to the follower")
}

fn summary(samples: &[u64]) -> Value {
    let mut values = samples.to_vec();
    values.sort_unstable();
    let percentile = |percent: usize| values[(values.len() * percent).div_ceil(100) - 1];
    json!({
        "samples_us": samples,
        "count": values.len(),
        "p50_us": percentile(50),
        "p90_us": percentile(90),
        "p95_us": percentile(95),
        "max_us": values.last().unwrap()
    })
}

/// Four blocks traverse A -> B -> C with 75ms per opaque wire chunk.
/// End-to-end times use one process's monotonic clock and include source validation.
#[allow(clippy::too_many_lines)] // One sequential experiment shares topology and measurements.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_three_node_relay_reports_timings() {
    let first_id = NetAddr::TorV3([221; 32]);
    let second_id = NetAddr::TorV3([222; 32]);
    let third_id = NetAddr::TorV3([223; 32]);
    let (first_net, source_incoming, first_bridge) = delayed_network(first_id, CHUNK_DELAY);
    let (second_net, middle_incoming, second_bridge) = delayed_network(second_id, CHUNK_DELAY);
    let (third_net, last_incoming, third_bridge) = delayed_network(third_id, CHUNK_DELAY);
    let first = node::spawn_with_network(
        Config {
            offline: false,
            p2p: true,
            connect: vec![second_id.endpoint(DEFAULT_P2P_PORT)],
            mining_ready_secs: 0,
            max_outbound: 1,
            ..Config::test()
        },
        first_net,
        source_incoming,
    )
    .await
    .unwrap();
    let second = node::spawn_with_network(
        Config {
            offline: false,
            p2p: true,
            connect: vec![first_id.endpoint(DEFAULT_P2P_PORT)],
            mining_ready_secs: 0,
            max_outbound: 1,
            ..Config::test()
        },
        second_net,
        middle_incoming,
    )
    .await
    .unwrap();
    let third = node::spawn_with_network(
        Config {
            offline: false,
            p2p: true,
            connect: vec![second_id.endpoint(DEFAULT_P2P_PORT)],
            mining_ready_secs: 0,
            max_outbound: 1,
            ..Config::test()
        },
        third_net,
        last_incoming,
    )
    .await
    .unwrap();
    tokio::join!(
        ready_for_mining(&first, Duration::from_secs(30)),
        ready_for_mining(&second, Duration::from_secs(30)),
        ready_for_mining(&third, Duration::from_secs(30)),
    );
    let key = proving_key().await;
    let payout = payout();
    let mut first_hop = Vec::new();
    let mut second_hop = Vec::new();
    for sample in 0..SAMPLES {
        let block = solve(
            template(&first).await,
            Arc::clone(&key),
            payout.clone(),
            sample as u64 + 901,
        )
        .await;
        let hash = block.hash();
        let start = Instant::now();
        assert_eq!(submit(&first, block).await, Submission::Accepted);
        let (b, c) = tokio::join!(
            accepted_after(&second, hash, start),
            accepted_after(&third, hash, start)
        );
        first_hop.push(b);
        second_hop.push(c);
        assert!(b >= u64::try_from(CHUNK_DELAY.as_micros()).unwrap());
        assert!(c >= 2 * u64::try_from(CHUNK_DELAY.as_micros()).unwrap());
    }
    let sender_metrics = metrics(&first).await;
    let second_metrics = metrics(&second).await;
    let third_metrics = metrics(&third).await;
    assert_eq!(sender_metrics.blocks_mined, SAMPLES);
    assert_eq!(sender_metrics.blocks_mined_stale, 0);
    assert_eq!(
        second_metrics.block_timing.first_seen_to_import.count,
        SAMPLES as u64
    );
    assert_eq!(
        third_metrics.block_timing.first_seen_to_import.count,
        SAMPLES as u64
    );
    assert_eq!(third_metrics.block_timing.validation.count, SAMPLES as u64);
    let report = json!({
        "measurement": "source_submission_to_follower_tip",
        "transport": "memory_with_fixed_stream_chunk_delay",
        "topology": "A -> B -> C",
        "wire_chunk_delay_us": CHUNK_DELAY.as_micros(),
        "mainnet_target_seconds": runtime::config::Network::Mainnet.params().block_interval,
        "test_network_target_seconds": runtime::config::Network::Testnet.params().block_interval,
        "sample_block_contents": "one coinbase transaction; no user transactions",
        "architecture": std::env::consts::ARCH,
        "os": std::env::consts::OS,
        "first_hop": summary(&first_hop),
        "second_hop": summary(&second_hop),
        "valid_local_blocks": sender_metrics.blocks_mined,
        "stale_local_blocks": sender_metrics.blocks_mined_stale,
        "competing_miners": false,
        "public_tor": false,
        "limitations": "Four sequential blocks and no competing miners. Includes source validation. Does not establish real Tor propagation or stale rate under contention."
    });
    println!(
        "PROPAGATION_REPORT {}",
        serde_json::to_string(&report).unwrap()
    );
    if let Ok(path) = std::env::var("KRYPTOS_PROPAGATION_REPORT") {
        std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    }
    third.shutdown().await;
    second.shutdown().await;
    first.shutdown().await;
    first_bridge.abort();
    second_bridge.abort();
    third_bridge.abort();
}

/// Distinct local solutions count even when first imported directly onto a side
/// chain, and the stale membership changes correctly when that branch wins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_side_branches_and_reorgs_are_counted_without_duplicates() {
    let first = node::spawn(Config::test()).await.unwrap();
    let alternate = node::spawn(Config::test()).await.unwrap();
    let key = proving_key().await;
    let payout = payout();
    let base = template(&first).await;
    let a = solve(base.clone(), Arc::clone(&key), payout.clone(), 910).await;
    let b = solve(base, Arc::clone(&key), payout.clone(), 911).await;
    assert_ne!(a.hash(), b.hash());
    // Keep the second solution on a losing equal-work branch so the next
    // block, rather than the hash tie-break, triggers the measured reorg.
    let (a, b) = if a.hash() > b.hash() { (a, b) } else { (b, a) };
    assert_eq!(submit(&first, a.clone()).await, Submission::Accepted);
    assert_eq!(submit(&alternate, b.clone()).await, Submission::Accepted);
    assert_eq!(submit(&first, b.clone()).await, Submission::Stale);
    let direct_stale = metrics(&first).await;
    assert_eq!(direct_stale.blocks_mined, 2);
    assert_eq!(direct_stale.blocks_mined_in_chain, 1);
    assert_eq!(direct_stale.blocks_mined_stale, 1);
    assert!(matches!(
        submit(&first, b).await,
        Submission::Duplicate | Submission::Stale
    ));
    assert_eq!(metrics(&first).await.blocks_mined, 2);
    let extension = solve(template(&alternate).await, key, payout, 912).await;
    assert_eq!(
        submit(&first, extension.clone()).await,
        Submission::Accepted
    );
    let reorganized = metrics(&first).await;
    assert_eq!(reorganized.blocks_mined, 3);
    assert_eq!(reorganized.blocks_mined_in_chain, 2);
    assert_eq!(reorganized.blocks_mined_stale, 1);
    assert_eq!(reorganized.blocks_mined_rejected, 0);
    assert_eq!(*first.tip().borrow(), extension.hash());
    let mut invalid_header = extension.header().clone();
    invalid_header.target = 0;
    let invalid = Block::new(invalid_header, extension.transactions().to_vec());
    assert!(matches!(
        submit(&first, invalid).await,
        Submission::Rejected(_)
    ));
    let rejected = metrics(&first).await;
    assert_eq!(rejected.blocks_mined_rejected, 1);
    assert_eq!(rejected.blocks_mined, 3);
    assert_eq!(rejected.blocks_mined_stale, 1);
    first.shutdown().await;
    alternate.shutdown().await;
}

async fn service_ready(network: &TorNetwork) {
    let mut status = network.status();
    while !network.ready() {
        status.changed().await.unwrap();
    }
}

/// An explicit public-Tor experiment. Both nodes run on this machine, so these
/// observations cannot substitute for a geographically distributed campaign.
#[allow(clippy::too_many_lines)] // Bootstrap, measurement and teardown form one experiment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires public Tor, two onion-service bootstraps and block proofs"]
async fn public_tor_two_node_relay_reports_timings() {
    public_tor_relay(runtime::config::Network::Testnet).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires public Tor, two onion-service bootstraps and mainnet block proofs"]
async fn public_tor_mainnet_two_node_relay_reports_timings() {
    public_tor_relay(runtime::config::Network::Mainnet).await;
}

async fn public_tor_relay(network: runtime::config::Network) {
    let first_dir = tempfile::tempdir().unwrap();
    let second_dir = tempfile::tempdir().unwrap();
    let (first_net, source_incoming) =
        TorNetwork::start(first_dir.path(), true, &[DEFAULT_P2P_PORT]).unwrap();
    let (second_net, middle_incoming) =
        TorNetwork::start(second_dir.path(), true, &[DEFAULT_P2P_PORT]).unwrap();
    tokio::time::timeout(Duration::from_mins(25), async {
        tokio::join!(service_ready(&first_net), service_ready(&second_net));
    })
    .await
    .expect("both public onion services must become ready");
    let first_id = first_net.status().borrow().onion.unwrap();
    let second_id = second_net.status().borrow().onion.unwrap();
    let first = node::spawn_with_network(
        Config {
            network,
            datadir: first_dir.path().to_path_buf(),
            cleanup_datadir: false,
            offline: false,
            p2p: true,
            connect: vec![second_id.endpoint(DEFAULT_P2P_PORT)],
            mining_ready_secs: 0,
            max_outbound: 1,
            ..Config::test()
        },
        first_net,
        source_incoming,
    )
    .await
    .unwrap();
    let second = node::spawn_with_network(
        Config {
            network,
            datadir: second_dir.path().to_path_buf(),
            cleanup_datadir: false,
            offline: false,
            p2p: true,
            connect: vec![first_id.endpoint(DEFAULT_P2P_PORT)],
            mining_ready_secs: 0,
            max_outbound: 1,
            ..Config::test()
        },
        second_net,
        middle_incoming,
    )
    .await
    .unwrap();
    tokio::join!(
        ready_for_mining(&first, Duration::from_secs(300)),
        ready_for_mining(&second, Duration::from_secs(300)),
    );
    let key = proving_key().await;
    let payout = payout();
    let samples: usize = std::env::var("KRYPTOS_PROPAGATION_SAMPLES").map_or(SAMPLES, |value| {
        value.parse().expect("sample count must be an integer")
    });
    assert!((1..=100).contains(&samples), "use 1..=100 samples per run");
    let mut timings = Vec::new();
    for index in 0..samples {
        let block = solve(
            template(&first).await,
            Arc::clone(&key),
            payout.clone(),
            1_000 + index as u64,
        )
        .await;
        let hash = block.hash();
        let start = Instant::now();
        assert_eq!(submit(&first, block).await, Submission::Accepted);
        timings.push(accepted_after(&second, hash, start).await);
    }
    let measured = metrics(&first).await;
    let report = json!({
        "network": network.to_string(),
        "measurement": "source_submission_to_follower_tip",
        "transport": "public_tor_same_host",
        "topology": "A -> B",
        "mainnet_target_seconds": runtime::config::Network::Mainnet.params().block_interval,
        "test_network_target_seconds": runtime::config::Network::Testnet.params().block_interval,
        "sample_block_contents": "one coinbase transaction; no user transactions",
        "architecture": std::env::consts::ARCH,
        "os": std::env::consts::OS,
        "first_hop": summary(&timings),
        "valid_local_blocks": measured.blocks_mined,
        "stale_local_blocks": measured.blocks_mined_stale,
        "competing_miners": false,
        "public_tor": true,
        "limitations": "Both nodes run on one machine; sequential blocks without competing miners. Includes source validation. Results do not establish network-wide or majority-hashrate latency, or stale rate under contention."
    });
    println!(
        "PROPAGATION_REPORT {}",
        serde_json::to_string(&report).unwrap()
    );
    if let Ok(path) = std::env::var("KRYPTOS_PROPAGATION_REPORT") {
        std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    }
    second.shutdown().await;
    first.shutdown().await;
}
