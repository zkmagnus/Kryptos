//! Background authorization certifies exact bytes, never current chain state.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use chain::chain::Import;
use chain::difficulty::{next_target, Sample};
use chain::params::ChainParams;
use chain::target::Target;
use chain::Error;
use common::Harness;
use protocol::block::Block;
use protocol::bytes::Encodable;
use protocol::transaction::Transaction;

fn assert_not_imported(h: &Harness, block: &Block, tip: protocol::block::BlockHash) {
    assert_eq!(h.chain.tip().unwrap().hash, tip);
    assert!(!h.chain.store().contains_block(&block.hash()).unwrap());
    assert!(h.chain.store().pending_reorg().unwrap().is_none());
}

#[test]
fn authorization_rejects_changed_proof_signature_and_header_with_valid_control() {
    let mut h = Harness::new(81_001);
    let parent = h.tip_header();
    let block = h.make_block(&parent, Vec::new());
    let now = block.header().timestamp;
    let before_tree = h.chain.store().tree().unwrap();
    let before_nullifier_root = h.chain.store().nullifier_root().unwrap();
    let tx = &block.transactions()[0];

    // Neither proof nor binding signature bytes contribute to txid/header hash.
    // A token must still reject either changed authorization before any write.
    let bytes = tx.to_vec();
    for (name, offset) in [("proof", bytes.len() - 65), ("signature", bytes.len() - 1)] {
        let token = h.chain.authorize_block(&block, now, &mut h.rng).unwrap();
        let mut changed_bytes = bytes.clone();
        changed_bytes[offset] ^= 1;
        let changed_tx = Transaction::from_slice(&changed_bytes).unwrap();
        assert_eq!(changed_tx.txid(), tx.txid(), "{name}");
        let changed = Block::new(block.header().clone(), vec![changed_tx]);
        assert_eq!(changed.hash(), block.hash(), "{name}");
        assert!(changed.check_tx_root().is_ok());
        assert!(
            matches!(
                h.chain.import_authorized(&changed, token, now, &mut h.rng),
                Err(Error::Protocol(protocol::Error::InvalidBlock(
                    "body root mismatch"
                )))
            ),
            "{name}"
        );
        assert_not_imported(&h, &changed, parent.hash());
    }

    let token = h.chain.authorize_block(&block, now, &mut h.rng).unwrap();
    let mut header = block.header().clone();
    header.nonce[0] ^= 1;
    let changed = Block::new(header, block.transactions().to_vec());
    assert!(matches!(
        h.chain.import_authorized(&changed, token, now, &mut h.rng),
        Err(Error::InvalidBlock(
            "authorization token does not match block or rules"
        ))
    ));
    assert_not_imported(&h, &changed, parent.hash());
    assert_eq!(h.chain.store().tree().unwrap().root(), before_tree.root());
    assert_eq!(h.chain.store().tree().unwrap().size(), before_tree.size());
    assert_eq!(
        h.chain.store().nullifier_root().unwrap(),
        before_nullifier_root
    );

    let token = h.chain.authorize_block(&block, now, &mut h.rng).unwrap();
    assert_eq!(
        h.chain
            .import_authorized(&block, token, now, &mut h.rng)
            .unwrap(),
        Import::Extended
    );
    assert_eq!(h.chain.tip().unwrap().hash, block.hash());
    assert_eq!(h.import(&block).unwrap(), Import::AlreadyKnown);
}

#[test]
fn authorization_tokens_cannot_cross_network_or_consensus_profile() {
    let mut source = Harness::new(81_002);
    let parent = source.tip_header();
    let block = source.make_block(&parent, Vec::new());
    let now = block.header().timestamp;
    let profile = ChainParams {
        anchor_max_age: source.chain.params().anchor_max_age + 1,
        ..*source.chain.params()
    };
    let mut same_genesis = Harness::with_params(81_003, profile);
    assert_eq!(source.chain.chain_id(), same_genesis.chain.chain_id());
    let mut other_network = Harness::with_params(81_004, ChainParams::mainnet());
    assert_ne!(source.chain.chain_id(), other_network.chain.chain_id());

    for target in [&mut same_genesis, &mut other_network] {
        let tip = target.chain.tip().unwrap().hash;
        let token = source
            .chain
            .authorize_block(&block, now, &mut source.rng)
            .unwrap();
        assert!(matches!(
            target
                .chain
                .import_authorized(&block, token, now, &mut target.rng),
            Err(Error::InvalidBlock(
                "authorization token does not match block or rules"
            ))
        ));
        assert_not_imported(target, &block, tip);
        assert_eq!(target.chain.store().tree().unwrap().size(), 0);
    }

    let token = source
        .chain
        .authorize_block(&block, now, &mut source.rng)
        .unwrap();
    assert_eq!(
        source
            .chain
            .import_authorized(&block, token, now, &mut source.rng)
            .unwrap(),
        Import::Extended
    );
}

#[test]
fn authorization_rechecks_nullifiers_after_ancestry_changes() {
    let mut h = Harness::new(81_005);
    let genesis = h.tip_header();
    let genesis_tree = h.chain.store().tree().unwrap();
    let (first, mut tree) = h.make_block_on(&genesis, &genesis_tree, Vec::new());

    // Prepare a statelessly valid replay child before its parent is imported.
    // Its coinbase has the right subsidy/proof/signatures, but the parent will
    // consume its rho/nullifiers. Duplicate insertion has no valid state root;
    // the exact error below must occur before transition-root validation.
    let mut history = h
        .chain
        .store()
        .header_frontier(&genesis.hash())
        .unwrap()
        .unwrap();
    history.append(first.header()).unwrap();
    for action in first.transactions()[0].actions() {
        tree.append(action.body().cmx()).unwrap();
    }
    let mut header = first.header().clone();
    header.height += 1;
    header.prev_hash = first.hash();
    header.timestamp += h.spacing;
    header.history_root = history.root();
    header.commitment_root = tree.root();
    header.state_root = chain::state::state_root(
        h.chain.chain_id(),
        header.height,
        tree.root(),
        tree.size(),
        header.nullifier_root,
        first.transactions()[0].actions().len() as u64,
    );
    let samples: Vec<_> = [&genesis, first.header()]
        .into_iter()
        .map(|ancestor| Sample {
            timestamp: ancestor.timestamp,
            target: Target::from_compact(ancestor.target).unwrap(),
        })
        .collect();
    header.target = next_target(h.chain.params(), header.height, &samples).to_compact();
    assert!(h.chain.pow().mine(&mut header, 256, &mut h.rng).unwrap());
    let replay = Block::new(header, first.transactions().to_vec());
    let now = replay.header().timestamp;
    for nf in replay.transactions()[0].nullifiers() {
        assert!(!h.chain.store().contains_nullifier(nf).unwrap());
    }
    let token = h.chain.authorize_block(&replay, now, &mut h.rng).unwrap();
    assert_eq!(h.import(&first).unwrap(), Import::Extended);
    for nf in replay.transactions()[0].nullifiers() {
        assert!(h.chain.store().contains_nullifier(nf).unwrap());
    }
    let before_tree = h.chain.store().tree().unwrap();
    let before_nullifier_root = h.chain.store().nullifier_root().unwrap();
    assert!(matches!(
        h.import(&replay),
        Err(Error::InvalidBlock("nullifier already spent"))
    ));
    assert!(matches!(
        h.chain.import_authorized(&replay, token, now, &mut h.rng),
        Err(Error::InvalidBlock("nullifier already spent"))
    ));
    assert_not_imported(&h, &replay, first.hash());
    assert_eq!(h.chain.store().tree().unwrap().root(), before_tree.root());
    assert_eq!(h.chain.store().tree().unwrap().size(), before_tree.size());
    assert_eq!(
        h.chain.store().nullifier_root().unwrap(),
        before_nullifier_root
    );

    let next = h.make_block(first.header(), Vec::new());
    let token = h
        .chain
        .authorize_block(&next, next.header().timestamp, &mut h.rng)
        .unwrap();
    assert_eq!(
        h.chain
            .import_authorized(&next, token, next.header().timestamp, &mut h.rng)
            .unwrap(),
        Import::Extended
    );
}

#[test]
fn authorized_side_branch_uses_its_own_ancestry_after_tip_changes() {
    let mut h = Harness::new(81_006);
    let first = h.extend(Vec::new());
    let main = h.make_block(first.header(), Vec::new());
    // The same transactions are legal in competing children of one parent.
    // Mine a losing sibling to keep fork choice deterministic.
    let mut header = main.header().clone();
    let mut found = false;
    for nonce in 0u64..1_000_000 {
        header.nonce = [0; 32];
        header.nonce[..8].copy_from_slice(&nonce.to_le_bytes());
        if h.chain.pow().try_nonce(&mut header).unwrap() && header.hash() < main.hash() {
            found = true;
            break;
        }
    }
    assert!(found, "could not mine a losing sibling");
    let side = Block::new(header, main.transactions().to_vec());
    let now = side.header().timestamp;
    let token = h.chain.authorize_block(&side, now, &mut h.rng).unwrap();
    assert_eq!(h.import(&main).unwrap(), Import::Extended);
    for nf in side.transactions()[0].nullifiers() {
        assert!(h.chain.store().contains_nullifier(nf).unwrap());
    }
    let before_tree = h.chain.store().tree().unwrap();
    let before_nullifier_root = h.chain.store().nullifier_root().unwrap();
    assert_eq!(
        h.chain
            .import_authorized(&side, token, now, &mut h.rng)
            .unwrap(),
        Import::SideChain
    );
    assert_eq!(h.chain.tip().unwrap().hash, main.hash());
    assert!(h.chain.store().contains_block(&side.hash()).unwrap());
    assert_eq!(h.chain.store().tree().unwrap().root(), before_tree.root());
    assert_eq!(h.chain.store().tree().unwrap().size(), before_tree.size());
    assert_eq!(
        h.chain.store().nullifier_root().unwrap(),
        before_nullifier_root
    );
}
