//! The mempool against a live chain: admission, conflicts, spent
//! nullifiers, stale anchors, capacity, selection and block updates.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use chain::chain::Import;
use chain::mempool::{Mempool, Rejection};
use chain::params::{ChainParams, Upgrade};
use chain::target::Target;
use chain::Error;
use common::{
    proving_key, spend_first_note, spend_first_note_for, spend_first_note_with_fee, Harness, Wallet,
};
use protocol::amount::RawCoin;
use protocol::bytes::Encodable;
use protocol::consensus::{subsidy, BranchId};
use protocol::transaction::{Anchor, Transaction, ACTION_PROOF_MAGIC, TRANSACTION_HEADER_LEN};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

fn funded(seed: u64) -> (Harness, Wallet) {
    let mut h = Harness::new(seed);
    h.extend(Vec::new());
    h.extend(Vec::new());
    let other = Wallet::new(&mut ChaCha20Rng::seed_from_u64(seed + 1000));
    (h, other)
}

fn insert(
    pool: &mut Mempool,
    h: &mut Harness,
    tx: protocol::transaction::Transaction,
) -> Result<protocol::transaction::TxId, Error> {
    let params = *h.chain.params();
    pool.insert(
        tx,
        h.chain.store(),
        &params,
        &proving_key().verifying_key(),
        &mut h.rng,
    )
}

#[test]
fn valid_transactions_are_admitted_in_arrival_order_and_mined() {
    let (mut h, other) = funded(1);
    let mut pool = Mempool::new(8);
    let w = h.miner.clone_for_test(0);

    let tx1 = spend_first_note(&mut h, &w, &other.address, 1_000);
    let w = h.miner.clone_for_test(1);

    let tx2 = spend_first_note(&mut h, &w, &other.address, 2_000);
    let id1 = insert(&mut pool, &mut h, tx1.clone()).unwrap();
    let id2 = insert(&mut pool, &mut h, tx2.clone()).unwrap();
    assert_eq!(pool.len(), 2);
    assert!(pool.contains(&id1) && pool.contains(&id2));
    assert!(matches!(
        insert(&mut pool, &mut h, tx1.clone()),
        Err(Error::Rejected(Rejection::AlreadyKnown))
    ));

    let params = *h.chain.params();
    let selected = pool.select(h.chain.store(), &params, 10).unwrap();
    assert_eq!(
        selected
            .iter()
            .map(protocol::transaction::Transaction::txid)
            .collect::<Vec<_>>(),
        vec![id1, id2]
    );

    let block = h.extend(selected);
    pool.on_block_applied(&block, h.chain.store(), h.chain.params())
        .unwrap();
    assert!(pool.is_empty());
    assert!(matches!(
        insert(&mut pool, &mut h, tx1),
        Err(Error::Rejected(Rejection::SpentNullifier))
    ));
}

#[test]
fn tie_branch_extension_reorgs_and_readmits_only_unconfirmed_reverted_transactions() {
    let mut h = Harness::new(9_101);
    h.extend(Vec::new());
    h.extend(Vec::new());
    assert!(h.miner.notes.len() >= 2);
    let other = Wallet::new(&mut ChaCha20Rng::seed_from_u64(9_102));
    let wallet_a = h.miner.clone_for_test(0);
    let wallet_b = h.miner.clone_for_test(1);
    let tx_a = spend_first_note(&mut h, &wallet_a, &other.address, 1_000);
    let tx_b = spend_first_note(&mut h, &wallet_b, &other.address, 1_100);
    let parent = h.tip_header();

    let mut with_transactions = h.make_block(&parent, vec![tx_a.clone(), tx_b.clone()]);
    let empty = h.make_block(&parent, Vec::new());
    let mut tx_pow = *with_transactions.header().solution.as_bytes();
    let empty_pow = *empty.header().solution.as_bytes();
    // Make the block containing both transfers the deterministic tie winner.
    for nonce in 0u64..1_000_000 {
        if tx_pow < empty_pow {
            break;
        }
        let mut header = with_transactions.header().clone();
        header.nonce = [0; 32];
        header.nonce[..8].copy_from_slice(&nonce.to_le_bytes());
        if h.chain.pow().try_nonce(&mut header).unwrap() {
            tx_pow = *header.solution.as_bytes();
            with_transactions =
                protocol::block::Block::new(header, with_transactions.transactions().to_vec());
        }
    }
    assert!(tx_pow < empty_pow);
    assert_eq!(
        Target::from_compact(with_transactions.header().target)
            .unwrap()
            .work()
            .unwrap(),
        Target::from_compact(empty.header().target)
            .unwrap()
            .work()
            .unwrap()
    );

    let mut pool = Mempool::new(8);
    assert_eq!(h.import(&with_transactions).unwrap(), Import::Extended);
    pool.on_block_applied(&with_transactions, h.chain.store(), h.chain.params())
        .unwrap();
    assert!(pool.is_empty());
    assert_eq!(h.import(&empty).unwrap(), Import::SideChain);
    assert!(h.chain.store().block(&empty.hash()).unwrap().is_some());

    // Extending the previously losing branch gives it more work. The same
    // tx_a is now in the new canonical chain; tx_b is absent and returns.
    let empty_tree = h
        .chain
        .store()
        .commitment_tree_at(&empty.hash())
        .unwrap()
        .unwrap();
    let descendant = h
        .make_block_on(empty.header(), &empty_tree, vec![tx_a.clone()])
        .0;
    let reorg = h.import(&descendant).unwrap();
    let reverted = match reorg {
        Import::Reorganized { reverted, applied } => {
            assert_eq!(applied, 2);
            reverted
        }
        other => panic!("expected reorganization, got {other:?}"),
    };
    let returned = reverted
        .readmit_into(&mut pool, h.chain.store(), h.chain.params())
        .unwrap();
    assert_eq!(returned, vec![tx_b.txid()]);
    assert!(!pool.contains(&tx_a.txid()));
    assert!(pool.contains(&tx_b.txid()));
    assert_eq!(
        h.chain
            .store()
            .transaction_location(&tx_a.txid())
            .unwrap()
            .map(|(height, _)| height),
        Some(descendant.header().height)
    );
}

#[test]
fn conflicting_spends_are_refused() {
    let (mut h, other) = funded(2);
    let mut pool = Mempool::new(8);
    let w = h.miner.clone_for_test(0);

    let a = spend_first_note(&mut h, &w, &other.address, 1_000);
    let w = h.miner.clone_for_test(0);

    let b = spend_first_note(&mut h, &w, &other.address, 1_500);
    insert(&mut pool, &mut h, a).unwrap();
    assert!(matches!(
        insert(&mut pool, &mut h, b),
        Err(Error::Rejected(Rejection::Conflict))
    ));
}

#[test]
fn state_and_fee_checks_precede_signatures_and_proofs_without_reserving_nullifiers() {
    let (mut h, other) = funded(201);
    let wallet = h.miner.clone_for_test(0);
    let valid = spend_first_note(&mut h, &wallet, &other.address, 1_000);
    let mut pool = Mempool::new(8);

    let mut bytes = valid.to_vec();
    let signature_start =
        TRANSACTION_HEADER_LEN + valid.actions().len() * protocol::action::ACTION_BODY_LEN;
    let proof_start = TRANSACTION_HEADER_LEN
        + valid.actions().len() * protocol::action::ACTION_LEN
        + ACTION_PROOF_MAGIC.len();
    let proof_end = proof_start + valid.proof().as_bytes().len();
    // The encoding remains well formed; both expensive verification stages fail.
    bytes[signature_start..proof_start - ACTION_PROOF_MAGIC.len()].fill(0);
    bytes[proof_start..proof_end].fill(0);
    let bad_authorization = Transaction::from_slice(&bytes).unwrap();
    assert!(matches!(
        insert(&mut pool, &mut h, bad_authorization.clone()),
        Err(Error::Protocol(protocol::Error::Crypto(
            crypto::Error::InvalidSignature
        )))
    ));
    assert!(pool.is_empty());

    // Fee is part of effecting data, so this also leaves invalid signatures.
    bytes[34..42].copy_from_slice(&0u64.to_le_bytes());
    let underpaid = Transaction::from_slice(&bytes).unwrap();
    assert!(matches!(
        insert(&mut pool, &mut h, underpaid.clone()),
        Err(Error::Protocol(protocol::Error::InvalidTransaction(
            "fee is below transaction minimum"
        )))
    ));
    assert!(pool.is_empty());

    let unknown = Anchor::from_base(crypto::pallas::Base::from(u64::MAX));
    assert!(h
        .chain
        .store()
        .anchor_height(&unknown, h.chain.params().anchor_max_age)
        .unwrap()
        .is_none());
    let mut stale = underpaid.to_vec();
    stale[2..34].copy_from_slice(&unknown.to_bytes());
    assert!(matches!(
        insert(&mut pool, &mut h, Transaction::from_slice(&stale).unwrap()),
        Err(Error::Rejected(Rejection::StaleAnchor))
    ));
    assert!(pool.is_empty());

    // Rejected transactions never reserve their nullifiers: the original fits.
    insert(&mut pool, &mut h, valid.clone()).unwrap();
    assert_eq!(pool.len(), 1);
    assert!(matches!(
        insert(&mut pool, &mut h, underpaid.clone()),
        Err(Error::Rejected(Rejection::Conflict))
    ));
    assert_eq!(pool.len(), 1);

    let block = h.extend(vec![valid]);
    pool.on_block_applied(&block, h.chain.store(), h.chain.params())
        .unwrap();
    assert!(matches!(
        insert(&mut pool, &mut h, underpaid),
        Err(Error::Rejected(Rejection::SpentNullifier))
    ));
    assert!(pool.is_empty());
}

#[test]
fn fees_above_the_minimum_are_admitted_selected_and_paid_to_the_miner() {
    let (mut h, other) = funded(202);
    let wallet = h.miner.clone_for_test(0);
    let minimum = Transaction::default_fee_for_actions(2).unwrap().raw();
    let fee = minimum + 123;
    let tx = spend_first_note_with_fee(&mut h, &wallet, &other.address, 1_000, fee);
    let mut pool = Mempool::new(8);
    let txid = insert(&mut pool, &mut h, tx).unwrap();
    let selected = pool.select(h.chain.store(), h.chain.params(), 8).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].txid(), txid);
    assert_eq!(selected[0].fee().raw(), fee);

    let block = h.extend(selected);
    assert_eq!(block.transactions()[1].fee().raw(), fee);
    let reward = subsidy(block.header().height)
        .checked_add(RawCoin::from_raw(fee).unwrap())
        .unwrap();
    assert!(h.miner.notes.iter().any(|(note, _)| note.value() == reward));
    pool.on_block_applied(&block, h.chain.store(), h.chain.params())
        .unwrap();
    assert!(pool.is_empty());
}

#[test]
fn a_block_spending_a_pooled_nullifier_evicts_the_conflict() {
    let (mut h, other) = funded(3);
    let mut pool = Mempool::new(8);
    let w = h.miner.clone_for_test(0);

    let pooled = spend_first_note(&mut h, &w, &other.address, 1_000);
    let w = h.miner.clone_for_test(0);

    let mined = spend_first_note(&mut h, &w, &other.address, 1_500);
    insert(&mut pool, &mut h, pooled).unwrap();
    let block = h.extend(vec![mined]);
    pool.on_block_applied(&block, h.chain.store(), h.chain.params())
        .unwrap();
    assert!(
        pool.is_empty(),
        "the conflicting pooled transaction is gone"
    );
}

#[test]
fn capacity_and_stale_anchors_are_enforced() {
    let (mut h, other) = funded(4);
    let mut pool = Mempool::new(1);
    let wallet = h.miner.clone_for_test(0);

    let first = spend_first_note(&mut h, &wallet, &other.address, 1_000);
    let wallet = h.miner.clone_for_test(1);

    let second = spend_first_note(&mut h, &wallet, &other.address, 1_000);
    insert(&mut pool, &mut h, first).unwrap();
    assert!(matches!(
        insert(&mut pool, &mut h, second),
        Err(Error::Rejected(Rejection::Full))
    ));

    // A transaction against an anchor that never existed.
    let mut stale = Mempool::new(4);
    let mut params = *h.chain.params();
    params.anchor_max_age = 0;
    let wallet = h.miner.clone_for_test(1);

    let third = spend_first_note(&mut h, &wallet, &other.address, 1_000);
    h.extend(Vec::new());
    let vk = proving_key().verifying_key();
    assert!(matches!(
        stale.insert(third, h.chain.store(), &params, &vk, &mut h.rng),
        Err(Error::Rejected(Rejection::StaleAnchor))
    ));
}

#[test]
fn readmit_restores_reverted_transactions_that_still_fit() {
    let (mut h, other) = funded(5);
    let mut pool = Mempool::new(8);
    let w = h.miner.clone_for_test(0);

    let tx = spend_first_note(&mut h, &w, &other.address, 1_000);
    let block = h.extend(vec![tx.clone()]);
    pool.on_block_applied(&block, h.chain.store(), h.chain.params())
        .unwrap();

    let parent = h
        .chain
        .store()
        .block(&block.header().prev_hash)
        .unwrap()
        .unwrap();
    let parent_tree = h
        .chain
        .store()
        .tree_at(parent.header().height)
        .unwrap()
        .unwrap();
    let (fork, fork_tree) = h.make_block_on(parent.header(), &parent_tree, Vec::new());
    let reverted = match h.import(&fork).unwrap() {
        Import::Reorganized { reverted, .. } => reverted,
        Import::SideChain => {
            let (winner, _) = h.make_block_on(fork.header(), &fork_tree, Vec::new());
            match h.import(&winner).unwrap() {
                Import::Reorganized { reverted, .. } => reverted,
                other => panic!("expected the longer fork to reorganize, got {other:?}"),
            }
        }
        other => panic!("expected a side chain or reorganization, got {other:?}"),
    };
    let readmitted = reverted
        .readmit_into(&mut pool, h.chain.store(), h.chain.params())
        .unwrap();
    assert_eq!(readmitted, vec![tx.txid()]);
    assert!(pool.contains(&tx.txid()));
}

/// One upgrade at height 3 on the test network.
static UPGRADE_AT_3: [Upgrade; 1] = [Upgrade {
    height: 3,
    branch: BranchId::new(0x0000_0002),
}];

#[test]
fn the_pool_empties_at_an_upgrade_and_admits_only_the_new_branch_after() {
    let params = ChainParams {
        upgrades: &UPGRADE_AT_3,
        ..ChainParams::test()
    };
    let mut h = Harness::with_params(6, params);
    let old = params.genesis_branch;
    let new = UPGRADE_AT_3[0].branch;
    h.extend(Vec::new());
    let other = Wallet::new(&mut ChaCha20Rng::seed_from_u64(6_000));
    let mut pool = Mempool::new(8);

    // Tip 1: the next block is under the old branch.
    let w = h.miner.clone_for_test(0);
    let signed_old = spend_first_note_for(&mut h, &w, &other.address, 1_000, old);
    insert(&mut pool, &mut h, signed_old).unwrap();
    assert_eq!(pool.len(), 1);

    // Block 2 is the last under the old branch; applying it empties the
    // pool because block 3 will not accept old signatures.
    h.extend(Vec::new());
    let block_2 = h
        .chain
        .store()
        .block(&h.chain.tip().unwrap().hash)
        .unwrap()
        .unwrap();
    pool.on_block_applied(&block_2, h.chain.store(), h.chain.params())
        .unwrap();
    assert!(pool.is_empty());

    let w = h.miner.clone_for_test(0);
    let stale = spend_first_note_for(&mut h, &w, &other.address, 1_000, old);
    assert!(matches!(
        insert(&mut pool, &mut h, stale),
        Err(Error::Protocol(protocol::Error::Crypto(
            crypto::Error::InvalidSignature
        )))
    ));
    let fresh = spend_first_note_for(&mut h, &w, &other.address, 1_000, new);
    insert(&mut pool, &mut h, fresh).unwrap();
    assert_eq!(pool.len(), 1);
}

#[test]
fn a_reorganization_below_an_activation_empties_the_pool_too() {
    let params = ChainParams {
        upgrades: &UPGRADE_AT_3,
        ..ChainParams::test()
    };
    let mut h = Harness::with_params(7, params);
    let old = params.genesis_branch;
    let new = UPGRADE_AT_3[0].branch;
    let other = Wallet::new(&mut ChaCha20Rng::seed_from_u64(7_000));
    h.extend(Vec::new());
    let at_tip_1 = h.miner.clone_for_test(0);
    h.extend(Vec::new());
    h.extend(Vec::new());
    let at_tip_3 = h.miner.clone_for_test(0);
    let mut pool = Mempool::new(8);

    // Tip 3: the pool is verified for the new branch.
    let signed_new = spend_first_note_for(&mut h, &at_tip_3, &other.address, 1_000, new);
    insert(&mut pool, &mut h, signed_new).unwrap();
    assert_eq!(pool.len(), 1);

    // A reorganization that ends below the activation: the next block is
    // under the old branch again, so the pooled signatures are worthless.
    h.chain.store().revert().unwrap();
    h.chain.store().revert().unwrap();
    assert_eq!(h.chain.tip().unwrap().height, 1);
    let params = *h.chain.params();
    assert_eq!(pool.select(h.chain.store(), &params, 8).unwrap().len(), 0);
    assert!(pool.is_empty());

    let signed_old = spend_first_note_for(&mut h, &at_tip_1, &other.address, 1_000, old);
    insert(&mut pool, &mut h, signed_old).unwrap();
    assert_eq!(pool.len(), 1);
}
