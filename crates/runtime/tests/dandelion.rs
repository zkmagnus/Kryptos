//! Stem privacy and fail-safe propagation over explicit memory onion streams.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use chain::chain::{Chain, Import};
use chain::params::ChainParams;
use chain::validate::{header_lookback, recent_headers};
use circuit::proof::ProvingKey;
use common::{ScriptedService, TorFixture};
use crypto::keys::SpendingKey;
use p2p::message::{CompactBlock, Inventory, Message};
use p2p::peer::version_info;
use p2p::transport::{split, ConnectionReader, ConnectionWriter};
use protocol::amount::RawCoin;
use protocol::block::Block;
use protocol::bytes::Encodable;
use protocol::transaction::{Transaction, TxId};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use runtime::config::{Config, DEFAULT_P2P_PORT};
use runtime::miner::Template;
use runtime::node::{Handle, Request, Response, Submission};
use storage::store::Store;
use wallet::keys::WalletKeys;
use wallet::spend::{build_payment, Payment};
use wallet::wallet::Wallet;

const DEADLINE: Duration = Duration::from_secs(45);

struct TransferFixture {
    blocks: Vec<Block>,
    transaction: Transaction,
    probe: CompactBlock,
}

/// Share real proofs across the regressions, without running a live miner.
fn transfer() -> &'static TransferFixture {
    static TRANSFER: OnceLock<TransferFixture> = OnceLock::new();
    TRANSFER.get_or_init(|| {
        let mut rng = ChaCha20Rng::seed_from_u64(0x0DAD_E110);
        let key = SpendingKey::random(&mut rng);
        let keys = WalletKeys::from_spending_key(key.clone()).unwrap();
        let recipient = WalletKeys::from_spending_key(SpendingKey::random(&mut rng)).unwrap();
        let pk = ProvingKey::build().unwrap();
        let directory = tempfile::tempdir().unwrap();
        let params = ChainParams::test();
        let chain = Chain::new(
            Store::open(directory.path().join("chain.redb")).unwrap(),
            params,
            pk.verifying_key(),
        )
        .unwrap();
        let genesis = chain
            .store()
            .block(&chain.tip().unwrap().hash)
            .unwrap()
            .unwrap();
        let wallet = Wallet::create(
            directory.path().join("wallet.redb"),
            &key,
            genesis.hash(),
            b"dandelion regression fixture",
            &mut rng,
        )
        .unwrap();
        wallet.scan(&genesis).unwrap();
        let mut blocks = vec![genesis];
        for _ in 0..2 {
            let parent = blocks.last().unwrap().header().clone();
            let template = Template {
                recent: recent_headers(chain.store(), parent.height, header_lookback(&params))
                    .unwrap(),
                tree: chain.store().tree().unwrap(),
                nullifier_store: Some(chain.store().clone()),
                chain_id: *chain.chain_id(),
                transactions: Vec::new(),
                params,
                now: parent.timestamp.saturating_add(params.block_interval),
                parent,
            };
            let (mut header, transactions) = template
                .assemble(&keys.default_address().unwrap(), &pk, &mut rng)
                .unwrap();
            assert!(chain.pow().mine(&mut header, 256, &mut rng).unwrap());
            let block = Block::new(header, transactions);
            assert_eq!(
                chain.import(&block, runtime::now(), &mut rng).unwrap(),
                Import::Extended
            );
            wallet.scan(&block).unwrap();
            blocks.push(block);
        }
        let transaction = build_payment(
            &wallet,
            Payment {
                recipient: recipient.default_address().unwrap(),
                amount: RawCoin::from_raw(1_000).unwrap(),
            },
            &pk,
            params.branch_at(3),
            &mut rng,
        )
        .unwrap();
        // A distinct, authenticated sibling header makes the compact-body
        // probe pass header checks without providing its claimed bodies.
        let mut probe = CompactBlock::from_block(&blocks[2]).unwrap();
        assert!(chain.pow().mine(&mut probe.header, 256, &mut rng).unwrap());
        assert_ne!(probe.hash(), blocks[2].hash());
        probe.txids = vec![transaction.txid(), TxId::from_bytes([113; 32])];
        TransferFixture {
            blocks,
            transaction,
            probe,
        }
    })
}

struct Peer {
    writer: ConnectionWriter,
    reader: ConnectionReader,
}

impl Peer {
    async fn accept(service: &mut ScriptedService) -> Self {
        let (stream, ()) = tokio::time::timeout(DEADLINE, service.accept())
            .await
            .expect("node did not dial its configured successor")
            .unwrap();
        let (writer, reader) = split(stream);
        let mut peer = Self { writer, reader };
        let Message::Version(version) = peer.next().await else {
            panic!("expected the node's outbound handshake");
        };
        peer.send(Message::Version(version_info(
            version.nonce.wrapping_add(1),
            0,
            version.genesis,
            runtime::now(),
        )))
        .await;
        peer.barrier().await;
        peer
    }

    async fn connect(network: &TorFixture, node: &Handle) -> Self {
        let mut peer = Self::connect_without_barrier(network, node).await;
        peer.barrier().await;
        peer
    }

    async fn connect_without_barrier(network: &TorFixture, node: &Handle) -> Self {
        let stream = network.connect(&network.endpoint(node)).await.unwrap();
        let (writer, reader) = split(stream);
        let mut peer = Self { writer, reader };
        peer.send(Message::Version(version_info(
            9001,
            0,
            transfer().blocks[0].hash(),
            runtime::now(),
        )))
        .await;
        assert!(matches!(peer.next().await, Message::Version(_)));
        peer
    }

    async fn send(&mut self, message: Message) {
        tokio::time::timeout(DEADLINE, self.writer.send(&message))
            .await
            .expect("peer write timed out")
            .unwrap();
    }

    async fn next(&mut self) -> Message {
        let message = tokio::time::timeout(DEADLINE, self.reader.recv())
            .await
            .expect("peer read timed out")
            .unwrap();
        match &message {
            Message::Ping(nonce) => self.send(Message::Pong(*nonce)).await,
            Message::GetAddr => self.send(Message::Addr(Vec::new())).await,
            Message::GetHeaders { .. } => self.send(Message::Headers(Vec::new())).await,
            _ => {}
        }
        message
    }

    async fn until(&mut self, matches: impl Fn(&Message) -> bool) -> Message {
        tokio::time::timeout(DEADLINE, async {
            loop {
                let message = self.next().await;
                if matches(&message) {
                    return message;
                }
            }
        })
        .await
        .expect("expected peer message did not arrive")
    }

    /// Drain preceding replies after the actor has processed our prior writes.
    async fn barrier(&mut self) -> Vec<Message> {
        static NONCE: AtomicU64 = AtomicU64::new(100);
        let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
        self.send(Message::Ping(nonce)).await;
        let mut messages = Vec::new();
        loop {
            let message = self.next().await;
            if message == Message::Pong(nonce) {
                return messages;
            }
            messages.push(message);
        }
    }

    async fn assert_private(&mut self, txid: TxId) {
        self.send(Message::GetData(vec![Inventory::Tx(txid)])).await;
        let response = self
            .until(|message| matches!(message, Message::Tx(_) | Message::NotFound(_)))
            .await;
        assert_eq!(response, Message::NotFound(vec![Inventory::Tx(txid)]));
    }

    async fn transaction(&mut self, txid: TxId) -> Transaction {
        self.send(Message::GetData(vec![Inventory::Tx(txid)])).await;
        match self
            .until(|message| matches!(message, Message::Tx(_) | Message::NotFound(_)))
            .await
        {
            Message::Tx(transaction) => *transaction,
            other => panic!("public transaction was not served: {other:?}"),
        }
    }
}

struct Harness {
    node: Handle,
    successor: Peer,
    observer: Peer,
    network: TorFixture,
    _service: ScriptedService,
}

impl Harness {
    async fn new() -> Self {
        let fixture = transfer();
        let network = TorFixture::new();
        let mut service = ScriptedService::new();
        let node = network
            .spawn(Config {
                p2p: true,
                max_outbound: 1,
                connect: vec![service.identity.endpoint(DEFAULT_P2P_PORT)],
                ..Config::test()
            })
            .await;
        for block in fixture.blocks.iter().skip(1) {
            assert!(matches!(
                node.request(Request::SubmitBlock(Box::new(block.clone())))
                    .await
                    .unwrap(),
                Response::BlockSubmitted(Submission::Accepted)
            ));
        }
        let successor = Peer::accept(&mut service).await;
        let observer = Peer::connect(&network, &node).await;
        Self {
            node,
            successor,
            observer,
            network,
            _service: service,
        }
    }

    async fn submit_private(&mut self) {
        let transaction = &transfer().transaction;
        assert!(matches!(
            self.node
                .request(Request::Submit(Box::new(transaction.clone())))
                .await
                .unwrap(),
            Response::Submitted(_)
        ));
        let stem = self
            .successor
            .until(|message| {
                assert!(
                    !announces(message, transaction.txid()),
                    "startup leaked fluff"
                );
                matches!(message, Message::StemTx(_))
            })
            .await;
        assert_eq!(stem, Message::StemTx(Box::new(transaction.clone())));
        assert!(self
            .observer
            .barrier()
            .await
            .iter()
            .all(|message| !announces(message, transaction.txid())));
    }
}

fn announces(message: &Message, txid: TxId) -> bool {
    matches!(message, Message::Inv(items) if items.contains(&Inventory::Tx(txid)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_stems_stay_private_and_only_canonical_fluff_releases_them() {
    let mut harness = Harness::new().await;
    harness.submit_private().await;
    let transaction = &transfer().transaction;
    let txid = transaction.txid();
    harness.observer.assert_private(txid).await;
    harness.successor.assert_private(txid).await;

    // A peer joining during the embargo must not receive a pool inventory.
    let mut late = Peer::connect_without_barrier(&harness.network, &harness.node).await;
    assert!(late
        .barrier()
        .await
        .iter()
        .all(|message| !announces(message, txid)));
    late.assert_private(txid).await;

    // Missing indices must treat a private pooled transaction identically to
    // an unknown transaction, otherwise compact reconstruction leaks custody.
    let probe = &transfer().probe;
    harness
        .observer
        .send(Message::CompactBlock(Box::new(probe.clone())))
        .await;
    let requested = harness
        .observer
        .until(|message| matches!(message, Message::GetBlockTxn { .. }))
        .await;
    assert_eq!(
        requested,
        Message::GetBlockTxn {
            hash: probe.hash(),
            indices: vec![1, 2],
        }
    );

    // Authorizations are outside the txid. A forged same-id public body must
    // neither lift the embargo nor replace the fully verified pool entry.
    let mut bytes = transaction.to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    let forged = Transaction::from_slice(&bytes).unwrap();
    assert_eq!(forged.txid(), txid);
    assert_ne!(&forged, transaction);
    harness.successor.send(Message::Tx(Box::new(forged))).await;
    harness.successor.barrier().await;
    harness.observer.assert_private(txid).await;

    // A repeated stem does not make its sender a public inventory recipient.
    harness
        .observer
        .send(Message::StemTx(Box::new(transaction.clone())))
        .await;
    harness.observer.barrier().await;
    harness.observer.assert_private(txid).await;

    // Seeing the canonical public body promotes the pooled stem and announces
    // it to the observer, rather than silently cancelling the fail-safe timer.
    harness
        .successor
        .send(Message::Tx(Box::new(transaction.clone())))
        .await;
    harness.successor.barrier().await;
    harness
        .observer
        .until(|message| announces(message, txid))
        .await;
    late.until(|message| announces(message, txid)).await;
    assert_eq!(harness.observer.transaction(txid).await, *transaction);
    assert_eq!(harness.successor.transaction(txid).await, *transaction);
    harness.node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inventory_claim_cannot_cancel_the_embargo_fail_safe() {
    let mut harness = Harness::new().await;
    harness.submit_private().await;
    let transaction = &transfer().transaction;
    let txid = transaction.txid();
    let unknown = TxId::from_bytes([114; 32]);
    harness
        .successor
        .send(Message::Inv(vec![
            Inventory::Tx(txid),
            Inventory::Tx(unknown),
        ]))
        .await;
    assert_eq!(
        harness
            .successor
            .until(|message| matches!(message, Message::GetData(_)))
            .await,
        Message::GetData(vec![Inventory::Tx(txid), Inventory::Tx(unknown)])
    );
    harness.successor.barrier().await;
    harness.observer.assert_private(txid).await;

    // The successor withholds the transaction. The original local embargo
    // must still expire and make the validated body publicly retrievable.
    harness
        .observer
        .until(|message| announces(message, txid))
        .await;
    assert_eq!(harness.observer.transaction(txid).await, *transaction);
    assert_eq!(harness.successor.transaction(txid).await, *transaction);
    harness.node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transactions_fluffed_without_peers_are_announced_when_a_peer_connects() {
    let fixture = transfer();
    let network = TorFixture::new();
    let node = network
        .spawn(Config {
            p2p: true,
            max_outbound: 0,
            ..Config::test()
        })
        .await;
    for block in fixture.blocks.iter().skip(1) {
        assert!(matches!(
            node.request(Request::SubmitBlock(Box::new(block.clone())))
                .await
                .unwrap(),
            Response::BlockSubmitted(Submission::Accepted)
        ));
    }
    let transaction = &fixture.transaction;
    assert!(matches!(
        node.request(Request::Submit(Box::new(transaction.clone())))
            .await
            .unwrap(),
        Response::Submitted(_)
    ));

    // There were no relay targets at admission. Public pool entries must be
    // announced both on a first connection and after that peer reconnects.
    for _ in 0..2 {
        let mut peer = Peer::connect_without_barrier(&network, &node).await;
        peer.until(|message| announces(message, transaction.txid()))
            .await;
        assert_eq!(peer.transaction(transaction.txid()).await, *transaction);
    }
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_authorization_copies_cannot_probe_private_custody_by_avoiding_penalties() {
    let mut harness = Harness::new().await;
    harness.submit_private().await;
    let transaction = &transfer().transaction;
    let txid = transaction.txid();
    let Response::Peers(before) = harness.node.request(Request::Peers).await.unwrap() else {
        panic!("expected peer summaries");
    };
    let mut attacker = Peer::connect(&harness.network, &harness.node).await;
    let Response::Peers(after) = harness.node.request(Request::Peers).await.unwrap() else {
        panic!("expected peer summaries");
    };
    let attacker_id = after
        .iter()
        .find(|peer| before.iter().all(|old| old.id != peer.id))
        .expect("attacker connection was not admitted")
        .id;
    let mut bytes = transaction.to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    let forged = Transaction::from_slice(&bytes).unwrap();
    assert_eq!(forged.txid(), txid);

    // Invalid authorization must incur the same score even when the effecting
    // data matches a private entry. Otherwise connection survival reveals
    // whether this node already held the transaction under embargo.
    for attempt in 0..5 {
        let message = if attempt % 2 == 0 {
            Message::Tx(Box::new(forged.clone()))
        } else {
            Message::StemTx(Box::new(forged.clone()))
        };
        attacker.send(message).await;
        if attempt < 4 {
            attacker.barrier().await;
            let Response::Peers(peers) = harness.node.request(Request::Peers).await.unwrap() else {
                panic!("expected peer summaries");
            };
            assert_eq!(
                peers
                    .iter()
                    .find(|peer| peer.id == attacker_id)
                    .expect("attacker disconnected before the penalty threshold")
                    .score,
                (attempt + 1) * 20
            );
        }
    }
    tokio::time::timeout(DEADLINE, async {
        loop {
            let Response::Peers(peers) = harness.node.request(Request::Peers).await.unwrap() else {
                panic!("expected peer summaries");
            };
            if peers.iter().all(|peer| peer.id != attacker_id) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("five invalid copies did not disconnect the attacker");
    assert!(tokio::time::timeout(DEADLINE, attacker.reader.recv())
        .await
        .expect("attacker stream did not close")
        .is_err());
    harness.successor.assert_private(txid).await;
    harness
        .successor
        .send(Message::Tx(Box::new(transaction.clone())))
        .await;
    harness
        .observer
        .until(|message| announces(message, txid))
        .await;
    assert_eq!(harness.observer.transaction(txid).await, *transaction);
    harness.node.shutdown().await;
}
