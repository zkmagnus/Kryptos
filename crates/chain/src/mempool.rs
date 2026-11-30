//! The transaction pool: an arrival-order queue of transactions that are
//! valid against the current tip.
//!
//! Transactions are mined in arrival order; the pool refuses new transactions
//! when full, and a transaction leaves when it is mined, when a block spends
//! one of its nullifiers, or when its anchor becomes too old to include.

use std::collections::{BTreeMap, HashMap, HashSet};

use circuit::proof::VerifyingKey;
use protocol::block::{Block, HEADER_LEN};
use protocol::consensus::{next_height, BranchId, MAX_BLOCK_SIZE};
use protocol::nullifier::Nullifier;
use protocol::transaction::{Transaction, TxId};
use rand_core::{CryptoRng, RngCore};
use storage::store::Store;

use crate::params::ChainParams;
use crate::{Error, Result};

/// Why a transaction was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// The pool already holds it.
    AlreadyKnown,
    /// The pool is full.
    Full,
    /// Its anchor is unknown or too old.
    StaleAnchor,
    /// A nullifier is already spent on chain.
    SpentNullifier,
    /// A nullifier conflicts with a pooled transaction.
    Conflict,
}

impl core::fmt::Display for Rejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::AlreadyKnown => "already in the pool",
            Self::Full => "pool is full",
            Self::StaleAnchor => "anchor unknown or too old",
            Self::SpentNullifier => "nullifier already spent",
            Self::Conflict => "nullifier conflicts with a pooled transaction",
        })
    }
}

/// An opaque authorization result for one exact signed transfer and branch.
/// Only [`authorize_transfer`] constructs it after signature and proof checks.
/// State freshness and pool policy are deliberately rechecked when consumed.
#[derive(Debug)]
pub struct AuthorizedTransfer {
    transaction: Transaction,
    branch: BranchId,
    verifier_pin: [u8; 32],
}

impl AuthorizedTransfer {
    /// The immutable, fully authorized transaction, suitable for relay after admission.
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    /// Identifier of the authorized transfer.
    pub fn txid(&self) -> TxId {
        self.transaction.txid()
    }
}

fn verifier_pin(vk: &VerifyingKey) -> [u8; 32] {
    crypto::hash::blake2b_short(crypto::hash::PIN, &[vk.pinned_description().as_bytes()])
}

/// Authorizes one signed transfer without reading or mutating chain state.
/// Suitable for a bounded background worker. Admission consumes the result
/// and rechecks its verifier, branch, pool capacity, anchor and nullifiers.
///
/// # Errors
/// Returns the first shape, fee, signature or proof failure.
pub fn authorize_transfer(
    transaction: Transaction,
    branch: BranchId,
    vk: &VerifyingKey,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<AuthorizedTransfer> {
    protocol::validate::verify_transfer(&transaction, branch, vk, rng)?;
    Ok(AuthorizedTransfer {
        transaction,
        branch,
        verifier_pin: verifier_pin(vk),
    })
}

/// The pool.
#[derive(Debug)]
pub struct Mempool {
    /// Arrival sequence to transaction, oldest first.
    queue: BTreeMap<u64, Transaction>,
    /// Transaction id to arrival sequence.
    by_id: HashMap<TxId, u64>,
    /// Nullifier to the transaction that would spend it.
    nullifiers: HashMap<Nullifier, TxId>,
    next_seq: u64,
    capacity: usize,
    /// The consensus branch every pooled signature was verified for. The
    /// pool empties whenever the next block's branch differs, whichever
    /// way the tip moved.
    verified_for: Option<BranchId>,
}

/// Blocks removed from the canonical chain by a successful reorganization.
///
/// Its crate-private constructor means callers outside this crate can only
/// obtain it from a successful chain reorganization. It carries the
/// validation provenance needed to readmit transactions without checking
/// their signatures and proofs again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertedBlocks(Vec<Block>);

impl RevertedBlocks {
    pub(crate) fn new(blocks: Vec<Block>) -> Self {
        Self(blocks)
    }

    /// Number of blocks removed from the old canonical chain.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the reorganization removed no blocks.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Readmits transactions from blocks validated during a successful reorganization
    /// that remain eligible against the new chain state.
    ///
    /// The chain importer checked these blocks' authorization. This checks
    /// only current anchor and nullifier state; it does not re-verify
    /// signatures or proofs.
    ///
    /// # Returns
    /// The IDs of transactions newly admitted to the pool.
    ///
    /// # Errors
    /// Returns storage errors encountered while checking current chain state.
    pub fn readmit_into(
        &self,
        mempool: &mut Mempool,
        store: &Store,
        params: &ChainParams,
    ) -> Result<Vec<TxId>> {
        mempool.readmit(self, store, params)
    }

    /// Read-only view of blocks removed by the reorganization.
    pub fn as_slice(&self) -> &[Block] {
        &self.0
    }
}

impl Mempool {
    /// An empty pool holding at most `capacity` transactions.
    pub fn new(capacity: usize) -> Self {
        Self {
            queue: BTreeMap::new(),
            by_id: HashMap::new(),
            nullifiers: HashMap::new(),
            next_seq: 0,
            capacity,
            verified_for: None,
        }
    }

    /// The branch the next block is validated under, emptying the pool
    /// first if it differs from the one the pool was verified for.
    fn sync_branch(&mut self, store: &Store, params: &ChainParams) -> Result<BranchId> {
        let branch = next_branch(store, params)?;
        if self.verified_for != Some(branch) {
            self.clear();
            self.verified_for = Some(branch);
        }
        Ok(branch)
    }

    /// Number of pooled transactions.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Whether the pool holds `txid`.
    pub fn contains(&self, txid: &TxId) -> bool {
        self.by_id.contains_key(txid)
    }

    /// Pooled transactions, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &Transaction> {
        self.queue.values()
    }

    /// A pooled transaction by id.
    pub fn get(&self, txid: &TxId) -> Option<&Transaction> {
        self.by_id.get(txid).and_then(|seq| self.queue.get(seq))
    }

    /// Admits `tx` after full stateless verification and the stateful
    /// checks against `store`.
    ///
    /// # Errors
    /// Returns [`Error::Rejected`] with the reason, or a validation or
    /// storage error.
    pub fn insert(
        &mut self,
        tx: Transaction,
        store: &Store,
        params: &ChainParams,
        vk: &VerifyingKey,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<TxId> {
        let branch = self.precheck(&tx, store, params)?;
        let txid = tx.txid();
        protocol::validate::verify_transfer(&tx, branch, vk, rng)?;
        self.admit(txid, tx);
        Ok(txid)
    }

    /// Runs cheap state and policy checks before scheduling proof verification.
    /// This is not an authorization token and cannot admit a transaction.
    ///
    /// # Errors
    /// Returns structural, branch, current-state, capacity, or fee errors.
    pub fn precheck(
        &mut self,
        tx: &Transaction,
        store: &Store,
        params: &ChainParams,
    ) -> Result<BranchId> {
        protocol::validate::check_transfer_shape(tx)?;
        let branch = self.sync_branch(store, params)?;
        let txid = tx.txid();
        if self.contains(&txid) {
            return Err(Error::Rejected(Rejection::AlreadyKnown));
        }
        if self.len() >= self.capacity {
            return Err(Error::Rejected(Rejection::Full));
        }
        self.check_state(tx, store, params)?;
        tx.check_fee()?;
        Ok(branch)
    }

    /// Consumes background authorization while checking the current chain and
    /// pool state. A token for another verifier or branch is never admitted.
    ///
    /// # Errors
    /// Returns a verifier/branch binding error or current admission failure.
    pub fn insert_authorized(
        &mut self,
        authorization: AuthorizedTransfer,
        store: &Store,
        params: &ChainParams,
        vk: &VerifyingKey,
    ) -> Result<TxId> {
        if authorization.verifier_pin != verifier_pin(vk) {
            return Err(Error::Protocol(protocol::Error::InvalidTransaction(
                "transfer authorization verifier changed",
            )));
        }
        if authorization.branch != next_branch(store, params)? {
            return Err(Error::Protocol(protocol::Error::InvalidTransaction(
                "transfer authorization branch changed",
            )));
        }
        self.precheck(&authorization.transaction, store, params)?;
        let txid = authorization.transaction.txid();
        self.admit(txid, authorization.transaction);
        Ok(txid)
    }

    /// Re-admits non-coinbase transactions from blocks returned by a
    /// successful reorganization. Their signatures and proofs must already
    /// have been validated by the chain importer; this method does not
    /// re-verify them.
    ///
    /// Blocks on another consensus branch are skipped because their
    /// signatures would not verify under the next block's branch.
    ///
    /// # Errors
    /// Returns storage errors encountered while checking current chain state.
    pub(crate) fn readmit(
        &mut self,
        reverted: &RevertedBlocks,
        store: &Store,
        params: &ChainParams,
    ) -> Result<Vec<TxId>> {
        let branch = self.sync_branch(store, params)?;
        let mut readmitted = Vec::new();
        let txs = reverted
            .0
            .iter()
            .filter(|b| params.branch_at(b.header().height) == branch)
            .flat_map(|b| b.transactions().iter().skip(1));
        for tx in txs {
            let txid = tx.txid();
            if self.contains(&txid) || self.len() >= self.capacity {
                continue;
            }
            match self.check_state(tx, store, params) {
                Ok(()) => {
                    self.admit(txid, tx.clone());
                    readmitted.push(txid);
                }
                Err(Error::Rejected(_)) => {}
                Err(error) => {
                    for admitted in readmitted.into_iter().rev() {
                        let _ = self.remove(&admitted);
                    }
                    return Err(error);
                }
            }
        }
        Ok(readmitted)
    }

    /// Anchor recency and nullifier freshness against the store and the
    /// pool.
    fn check_state(&self, tx: &Transaction, store: &Store, params: &ChainParams) -> Result<()> {
        if store
            .anchor_height(tx.anchor(), params.anchor_max_age)?
            .is_none()
        {
            return Err(Error::Rejected(Rejection::StaleAnchor));
        }
        for nf in tx.nullifiers() {
            if store.contains_nullifier(nf)? {
                return Err(Error::Rejected(Rejection::SpentNullifier));
            }
            if self.nullifiers.contains_key(nf) {
                return Err(Error::Rejected(Rejection::Conflict));
            }
        }
        Ok(())
    }

    fn admit(&mut self, txid: TxId, tx: Transaction) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        for nf in tx.nullifiers() {
            self.nullifiers.insert(*nf, txid);
        }
        self.by_id.insert(txid, seq);
        self.queue.insert(seq, tx);
    }

    fn clear(&mut self) {
        self.queue.clear();
        self.by_id.clear();
        self.nullifiers.clear();
    }

    fn remove(&mut self, txid: &TxId) -> Option<Transaction> {
        let seq = self.by_id.remove(txid)?;
        let tx = self.queue.remove(&seq)?;
        for nf in tx.nullifiers() {
            self.nullifiers.remove(nf);
        }
        Some(tx)
    }

    /// The highest-fee transactions still valid against `store`, at most
    /// `max`, for the next block (ties preserve arrival order). Transactions
    /// whose anchor has aged out are dropped from the pool on the way.
    ///
    /// # Errors
    /// Fails on a storage error.
    pub fn select(
        &mut self,
        store: &Store,
        params: &ChainParams,
        max: usize,
    ) -> Result<Vec<Transaction>> {
        self.sync_branch(store, params)?;
        let mut ordered: Vec<(u64, &Transaction)> = self
            .queue
            .iter()
            .map(|(sequence, tx)| (*sequence, tx))
            .collect();
        ordered.sort_by(|(left_sequence, left), (right_sequence, right)| {
            right
                .fee()
                .cmp(&left.fee())
                .then_with(|| left_sequence.cmp(right_sequence))
        });
        let mut stale = Vec::new();
        let mut chosen = Vec::new();
        let mut encoded_block_len = HEADER_LEN
            .checked_add(core::mem::size_of::<u32>())
            .and_then(|len| {
                Transaction::encoded_len_for_actions(2)
                    .ok()
                    .and_then(|coinbase_len| len.checked_add(coinbase_len))
            })
            .ok_or(Error::Protocol(protocol::Error::Malformed(
                "block size overflow",
            )))?;
        for (_, tx) in ordered {
            if chosen.len() >= max {
                break;
            }
            if store
                .anchor_height(tx.anchor(), params.anchor_max_age)?
                .is_none()
            {
                stale.push(tx.txid());
            } else {
                let transaction_len = Transaction::encoded_len_for_actions(tx.actions().len())?;
                if let Some(next_len) = encoded_block_len.checked_add(transaction_len) {
                    if next_len <= MAX_BLOCK_SIZE {
                        encoded_block_len = next_len;
                        chosen.push(tx.clone());
                    }
                }
            }
        }
        for txid in &stale {
            self.remove(txid);
        }
        Ok(chosen)
    }

    /// Drops the transactions `block` mined and any that spend a nullifier
    /// the block spent. If the next block is under another consensus
    /// branch than the pool was verified for, drops everything.
    ///
    /// # Errors
    /// Fails on a storage error.
    pub fn on_block_applied(
        &mut self,
        block: &Block,
        store: &Store,
        params: &ChainParams,
    ) -> Result<()> {
        self.sync_branch(store, params)?;
        let spent: HashSet<Nullifier> = block
            .transactions()
            .iter()
            .flat_map(Transaction::nullifiers)
            .copied()
            .collect();
        let conflicting: Vec<TxId> = self
            .nullifiers
            .iter()
            .filter(|(nf, _)| spent.contains(nf))
            .map(|(_, txid)| *txid)
            .collect();
        for txid in conflicting {
            self.remove(&txid);
        }
        for tx in block.transactions() {
            self.remove(&tx.txid());
        }
        Ok(())
    }
}

/// The consensus branch the next block will be validated under.
fn next_branch(store: &Store, params: &ChainParams) -> Result<BranchId> {
    let tip = store.tip()?.ok_or(Error::InvalidBlock("no genesis"))?;
    Ok(params.branch_at(next_height(tip.height)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::bytes::Encodable;

    fn test_verifier() -> &'static VerifyingKey {
        static VK: std::sync::OnceLock<VerifyingKey> = std::sync::OnceLock::new();
        VK.get_or_init(|| VerifyingKey::build().unwrap())
    }

    // Structural test bytes have no valid authorization. Only the private
    // test-only token constructor below can isolate admission-state checks.
    fn test_transfer(anchor: protocol::transaction::Anchor, fee: u64) -> Transaction {
        use crypto::encoding::ENCODED_LEN;
        use protocol::action::ACTION_BODY_LEN;
        use protocol::consensus::{TRANSFER_KIND, TX_VERSION};
        use protocol::transaction::{ACTION_PROOF_MAGIC, TRANSACTION_HEADER_LEN};
        let mut bytes = vec![0; Transaction::encoded_len_for_actions(2).unwrap()];
        bytes[0] = TX_VERSION;
        bytes[1] = TRANSFER_KIND;
        bytes[2..34].copy_from_slice(&anchor.to_bytes());
        bytes[34..42].copy_from_slice(&fee.to_le_bytes());
        bytes[TRANSACTION_HEADER_LEN - 1] = 2;
        for index in 0..2 {
            let action = TRANSACTION_HEADER_LEN + index * ACTION_BODY_LEN;
            bytes[action] = u8::try_from(index + 1).unwrap();
            bytes[action + 4 * ENCODED_LEN] = protocol::encryption::ENCRYPTED_NOTE_VERSION;
            let ephemeral =
                crypto::encoding::point_to_bytes(&crypto::curve::Generator::SpendAuth.point());
            bytes[action + 4 * ENCODED_LEN + 1..action + 4 * ENCODED_LEN + 1 + ephemeral.len()]
                .copy_from_slice(&ephemeral);
        }
        let proof =
            TRANSACTION_HEADER_LEN + 2 * (ACTION_BODY_LEN + crypto::signature::SIGNATURE_LEN);
        bytes[proof..proof + ACTION_PROOF_MAGIC.len()].copy_from_slice(ACTION_PROOF_MAGIC);
        Transaction::from_slice(&bytes).unwrap()
    }

    fn test_store(
        params: &ChainParams,
    ) -> (tempfile::TempDir, Store, protocol::transaction::Anchor) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("chain.redb")).unwrap();
        let (genesis, tree) = crate::genesis::genesis_with_tree(params);
        store
            .apply(
                &genesis,
                &tree,
                &crate::target::ChainWork::ZERO.to_be_bytes(),
            )
            .unwrap();
        (dir, store, tree.root())
    }

    fn test_token(transaction: Transaction, branch: BranchId) -> AuthorizedTransfer {
        AuthorizedTransfer {
            transaction,
            branch,
            verifier_pin: verifier_pin(test_verifier()),
        }
    }

    #[test]
    fn transfer_authorization_rejects_invalid_signatures_instead_of_creating_a_token() {
        let params = ChainParams::test();
        let (_dir, store, anchor) = test_store(&params);
        let transaction = test_transfer(
            anchor,
            Transaction::default_fee_for_actions(2).unwrap().raw(),
        );
        assert!(protocol::validate::check_structure(&transaction).is_ok());
        let mut pool = Mempool::new(4);
        let branch = pool.precheck(&transaction, &store, &params).unwrap();
        let mut rng = rand::rngs::OsRng;
        assert!(authorize_transfer(transaction, branch, test_verifier(), &mut rng).is_err());
        assert!(pool.is_empty());
    }

    #[test]
    fn authorized_transfers_recheck_verifier_branch_capacity_and_anchor() {
        let params = ChainParams::test();
        let (_dir, store, anchor) = test_store(&params);
        let fee = Transaction::default_fee_for_actions(2).unwrap().raw();
        let transaction = test_transfer(anchor, fee);
        let branch = params.branch_at(1);
        let mut pool = Mempool::new(4);
        let mut wrong_verifier = test_token(transaction.clone(), branch);
        wrong_verifier.verifier_pin = [0; 32];
        assert!(matches!(
            pool.insert_authorized(wrong_verifier, &store, &params, test_verifier()),
            Err(Error::Protocol(protocol::Error::InvalidTransaction(
                "transfer authorization verifier changed"
            )))
        ));
        let changed = ChainParams {
            genesis_branch: BranchId::new(123),
            upgrades: &[],
            ..params
        };
        assert!(matches!(
            pool.insert_authorized(
                test_token(transaction.clone(), branch),
                &store,
                &changed,
                test_verifier()
            ),
            Err(Error::Protocol(protocol::Error::InvalidTransaction(
                "transfer authorization branch changed"
            )))
        ));
        let mut full = Mempool::new(0);
        assert!(matches!(
            full.insert_authorized(
                test_token(transaction.clone(), branch),
                &store,
                &params,
                test_verifier()
            ),
            Err(Error::Rejected(Rejection::Full))
        ));
        let stale = test_transfer(
            protocol::transaction::Anchor::from_base(crypto::pallas::Base::from(7)),
            fee,
        );
        assert!(matches!(
            pool.insert_authorized(test_token(stale, branch), &store, &params, test_verifier()),
            Err(Error::Rejected(Rejection::StaleAnchor))
        ));
        assert!(pool.is_empty());
    }

    #[test]
    fn authorization_cannot_bypass_a_nullifier_conflict_created_while_worker_ran() {
        let params = ChainParams::test();
        let (_dir, store, anchor) = test_store(&params);
        let fee = Transaction::default_fee_for_actions(2).unwrap().raw();
        let first = test_transfer(anchor, fee);
        let pending = test_transfer(anchor, fee + 1);
        let branch = params.branch_at(1);
        let mut pool = Mempool::new(4);
        pool.precheck(&pending, &store, &params).unwrap();
        let pending = test_token(pending, branch);
        pool.insert_authorized(test_token(first, branch), &store, &params, test_verifier())
            .unwrap();
        assert!(matches!(
            pool.insert_authorized(pending, &store, &params, test_verifier()),
            Err(Error::Rejected(Rejection::Conflict))
        ));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn rejections_display_a_reason() {
        for r in [
            Rejection::AlreadyKnown,
            Rejection::Full,
            Rejection::StaleAnchor,
            Rejection::SpentNullifier,
            Rejection::Conflict,
        ] {
            assert_ne!(r.to_string().len(), 0);
        }
        let empty = Mempool::new(4);
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.iter().count(), 0);
    }
}
