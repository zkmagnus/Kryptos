//! Selecting capsules and building a payment.

use std::collections::BTreeSet;

use circuit::proof::ProvingKey;
use protocol::address::KryptosAddress;
use protocol::amount::RawCoin;
use protocol::builder::{Builder, OutputInfo, SpendInfo};
use protocol::bytes::Encodable;
use protocol::consensus::action_class_for;
use protocol::consensus::BranchId;
use protocol::transaction::Transaction;
use rand_core::{CryptoRng, RngCore};

use crate::operations::{Operation, OperationStatus};
use crate::scan::OwnedCapsule;
use crate::wallet::Wallet;
use crate::{Error, Result};

/// Picks the fewest largest capsules covering `amount` for a transaction with
/// `outputs` outputs (recipients plus change).
///
/// # Errors
/// Returns [`Error::InsufficientFunds`] when the capsules cannot cover it,
/// or a protocol error if the spends would exceed the largest class.
pub fn select_capsules<'a>(
    unspent: &[&'a OwnedCapsule],
    amount: RawCoin,
    outputs: usize,
) -> Result<Vec<&'a OwnedCapsule>> {
    let mut sorted: Vec<&OwnedCapsule> = unspent.to_vec();
    sorted.sort_by_key(|n| core::cmp::Reverse(n.capsule.value().raw()));
    let mut chosen = Vec::new();
    let mut total = 0u64;
    for capsule in sorted {
        chosen.push(capsule);
        total = total.saturating_add(capsule.capsule.value().raw());
        action_class(chosen.len(), outputs)?;
        if total >= amount.raw() {
            return Ok(chosen);
        }
    }
    let have = total;
    let need = amount.raw();
    Err(Error::InsufficientFunds { have, need })
}

/// The action count of a transaction with `spends` spends and `outputs`
/// outputs. One spend and one output share each action, so the longer side
/// sets the class.
///
/// # Errors
/// Returns a protocol error past the largest class.
fn action_class(spends: usize, outputs: usize) -> Result<usize> {
    Ok(action_class_for(spends.max(outputs).max(2))?)
}

/// Selects inputs for one payment, excluding locked or insufficiently
/// confirmed capsules.
fn plan<'a>(
    unspent: &'a [OwnedCapsule],
    payment: &Payment,
    fee: RawCoin,
    excluded: &[u64],
    max_capsule_height: u32,
) -> Result<Vec<&'a OwnedCapsule>> {
    let refs: Vec<&OwnedCapsule> = unspent
        .iter()
        .filter(|n| !excluded.contains(&n.position) && n.height <= max_capsule_height)
        .collect();
    let needed = payment.amount.checked_add(fee)?;
    select_capsules(&refs, needed, 2)
}

/// Finds a stable capsule selection and fee, accounting for fee bytes possibly
/// requiring one more input and therefore a larger action class.
fn plan_with_default_fee<'a>(
    unspent: &'a [OwnedCapsule],
    payment: &Payment,
    excluded: &[u64],
    max_capsule_height: u32,
) -> Result<(Vec<&'a OwnedCapsule>, RawCoin)> {
    let mut fee = RawCoin::ZERO;
    for _ in 0..=protocol::consensus::ACTION_CLASSES.len() {
        let chosen = plan(unspent, payment, fee, excluded, max_capsule_height)?;
        let actions = action_class(chosen.len(), 2)?;
        let required = Transaction::default_fee_for_actions(actions)?;
        if required == fee {
            return Ok((chosen, fee));
        }
        fee = required;
    }
    Err(Error::Protocol(protocol::Error::InvalidTransaction(
        "default fee selection did not converge",
    )))
}

/// What to pay, to whom
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    /// The recipient.
    pub recipient: KryptosAddress,
    /// The amount.
    pub amount: RawCoin,
}

/// A built transaction and the capsules it spends.
#[derive(Clone, Debug)]
pub struct Built {
    /// The transaction, proved and signed.
    pub transaction: Transaction,
    /// Positions of the capsules it spends, to set aside until it is mined.
    pub spent: Vec<u64>,
}

/// Reuses the latest matching payment, or durably prepares one for broadcast.
///
/// An identical recipient and amount identify a retry, even after confirmation.
/// Set `new_payment` only for an intentional additional payment. The build
/// callback must honor the excluded capsule positions and must never broadcast.
/// Capsule selection, proving and recording are serialized for this wallet; the
/// lock is released before this function returns, before any network operation.
/// A recorded transaction is always returned unchanged, including after expiry.
///
/// # Errors
/// Fails on wallet/build errors, an unsafe legacy operation, conflicting input
/// reservations, or a concurrent operation update. No transaction is broadcast.
pub fn prepare_payment_operation(
    wallet: &Wallet,
    payment: Payment,
    new_payment: bool,
    created_at: u64,
    build: impl FnOnce(&[u64]) -> Result<Built>,
) -> Result<Operation> {
    if !wallet.can_spend() {
        return Err(Error::WatchOnly);
    }
    let _guard = wallet
        .payment_lock
        .lock()
        .map_err(|_| Error::Corrupt("payment preparation lock poisoned"))?;
    let existing = if new_payment {
        None
    } else {
        wallet
            .operations()?
            .into_iter()
            .rev()
            .find(|operation| operation.recipients.as_slice() == std::slice::from_ref(&payment))
    };
    let previous = match existing {
        Some(operation) => operation,
        None => wallet.add_operation(Some(payment), 0, created_at)?,
    };
    if previous.transaction.is_some() {
        let transaction =
            Transaction::from_slice(previous.transaction.as_deref().unwrap_or_default())?;
        if previous.status.txid() != Some(transaction.txid())
            || transaction.kind() != protocol::consensus::TRANSFER_KIND
        {
            return Err(Error::Corrupt("saved payment transaction/status mismatch"));
        }
        return Ok(previous);
    }
    if previous.status.txid().is_some()
        || !previous.previous_transactions.is_empty()
        || matches!(
            previous.status,
            OperationStatus::Proving | OperationStatus::Cancelled
        )
    {
        return Err(Error::Corrupt(
            "payment has no safely recoverable transaction; reconcile the operation before retrying",
        ));
    }
    // Building without signed bytes is safe to retry: broadcast is permitted
    // only after the Submitted record below commits. Legacy Proving is refused.
    let mut building = previous.clone();
    building.status = OperationStatus::Building;
    building.locked.clear();
    building.attempts = building
        .attempts
        .checked_add(1)
        .ok_or(Error::Corrupt("payment attempt counter exhausted"))?;
    if !wallet.compare_and_swap_operation(&previous, &building)? {
        return Err(Error::Corrupt("payment operation changed before building"));
    }
    let excluded = reserved_payment_positions(wallet)?;
    let built = match build(&excluded) {
        Ok(built)
            if !built
                .spent
                .iter()
                .any(|position| excluded.contains(position)) =>
        {
            built
        }
        result => {
            let error = result
                .err()
                .unwrap_or(Error::Corrupt("payment inputs already reserved"));
            let mut failed = building.clone();
            failed.status = OperationStatus::Failed(error.to_string());
            wallet.compare_and_swap_operation(&building, &failed)?;
            return Err(error);
        }
    };
    let mut submitted = building.clone();
    submitted.status = OperationStatus::Submitted {
        txid: built.transaction.txid(),
        built_at: wallet.scanned_height()?.unwrap_or(0),
    };
    submitted.locked = built.spent;
    submitted.record_transaction(built.transaction.to_vec());
    if !wallet.compare_and_swap_operation(&building, &submitted)? {
        return Err(Error::Corrupt("payment operation changed before recording"));
    }
    Ok(submitted)
}

fn reserved_payment_positions(wallet: &Wallet) -> Result<Vec<u64>> {
    let capsules = wallet.capsules()?;
    let mut positions: BTreeSet<_> = wallet.locked_positions()?.into_iter().collect();
    for operation in wallet
        .operations()?
        .into_iter()
        .filter(|op| op.status.is_pending())
    {
        if matches!(operation.status, OperationStatus::Proving) && operation.transaction.is_none() {
            return Err(Error::Corrupt(
                "legacy payment outcome requires manual reconciliation",
            ));
        }
        for bytes in operation.transactions() {
            let transaction = Transaction::from_slice(bytes)?;
            if operation.transaction.as_ref() == Some(bytes)
                && operation.status.txid() != Some(transaction.txid())
            {
                return Err(Error::Corrupt("saved payment transaction/status mismatch"));
            }
            // A reorganization may move an input capsule to another tree position.
            // Nullifiers remain stable; keep both old and reconstructed locks.
            for capsule in &capsules {
                if transaction.nullifiers().any(|nf| nf == &capsule.nullifier) {
                    positions.insert(capsule.position);
                }
            }
        }
    }
    Ok(positions.into_iter().collect())
}

/// Builds `payment` from the wallet's unspent capsules, returning change to
/// a newly reserved diversified address. The anchor is the wallet's current tree root, so
/// the wallet must be scanned up to a recent block first.
///
/// # Errors
/// Fails on insufficient funds or a building error.
pub fn build_payment(
    wallet: &Wallet,
    payment: Payment,
    pk: &ProvingKey,
    branch: BranchId,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Transaction> {
    Ok(build_payment_with_options(wallet, payment, pk, branch, &[], u32::MAX, rng)?.transaction)
}

/// Builds one payment while respecting operation locks and confirmation age.
pub fn build_payment_with_options(
    wallet: &Wallet,
    payment: Payment,
    pk: &ProvingKey,
    branch: BranchId,
    excluded: &[u64],
    max_capsule_height: u32,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Built> {
    let unspent = spendable_capsules(wallet)?;
    let (chosen, fee) = plan_with_default_fee(&unspent, &payment, excluded, max_capsule_height)?;
    build_selected(wallet, payment, fee, &chosen, pk, branch, rng)
}

fn spendable_capsules(wallet: &Wallet) -> Result<Vec<OwnedCapsule>> {
    wallet.unspent()
}

fn build_selected(
    wallet: &Wallet,
    payment: Payment,
    fee: RawCoin,
    chosen: &[&OwnedCapsule],
    pk: &ProvingKey,
    branch: BranchId,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Built> {
    let keys = wallet.keys();
    let sk = keys.spending_key().ok_or(crate::Error::WatchOnly)?;
    let amount = payment.amount;
    let positions: Vec<u64> = chosen.iter().map(|n| n.position).collect();
    let (paths, anchor) = wallet.witnesses(&positions)?;
    let mut builder = Builder::new(anchor);
    let mut total = 0u64;
    for (owned, path) in chosen.iter().zip(paths) {
        builder.add_spend(SpendInfo::new(sk.clone(), owned.capsule.clone(), path))?;
        total = total.saturating_add(owned.capsule.value().raw());
    }
    builder.add_output(OutputInfo::new(payment.recipient, payment.amount))?;
    let change = total
        .checked_sub(amount.raw())
        .and_then(|value| value.checked_sub(fee.raw()))
        .ok_or(protocol::Error::RawCoinOutOfRange)?;
    let change_address = wallet.reserve_send_address(change > 0)?;
    if let Some(address) = change_address {
        builder.add_output(OutputInfo::new(address, RawCoin::from_raw(change)?))?;
    }
    let transaction = builder.build_with_fee(fee, pk, branch, rng)?;
    Ok(Built {
        transaction,
        spent: positions,
    })
}

#[cfg(test)]
mod tests {
    use crypto::keys::SpendingKey;
    use crypto::pallas;
    use protocol::amount::RawCoin;
    use protocol::capsule::{Capsule, RandomSeed, Rho};
    use protocol::nullifier::Nullifier;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    use super::*;
    use crate::keys::WalletKeys;

    // Canonical transport encoding with dummy authorization. These tests cover
    // durable payment state and reservations, not proof validity.
    fn recorded_transaction(marker: u8) -> Transaction {
        use crypto::encoding::ENCODED_LEN;
        use protocol::action::{ACTION_BODY_LEN, ACTION_LEN};
        use protocol::consensus::{TRANSFER_KIND, TX_VERSION};
        use protocol::encryption::ENCRYPTED_CAPSULE_VERSION;
        use protocol::transaction::{ACTION_PROOF_MAGIC, TRANSACTION_HEADER_LEN};

        let actions = 2;
        let mut bytes = vec![0; Transaction::encoded_len_for_actions(actions).unwrap()];
        bytes[0] = TX_VERSION;
        bytes[1] = TRANSFER_KIND;
        bytes[2] = marker;
        bytes[TRANSACTION_HEADER_LEN - 1] = u8::try_from(actions).unwrap();
        for index in 0..actions {
            bytes[TRANSACTION_HEADER_LEN + index * ACTION_BODY_LEN + 4 * ENCODED_LEN] =
                ENCRYPTED_CAPSULE_VERSION;
        }
        let proof = TRANSACTION_HEADER_LEN + actions * ACTION_LEN;
        bytes[proof..proof + ACTION_PROOF_MAGIC.len()].copy_from_slice(ACTION_PROOF_MAGIC);
        Transaction::from_slice(&bytes).unwrap()
    }

    fn payment_wallet(path: &std::path::Path) -> Wallet {
        Wallet::create(
            path,
            &SpendingKey::from_bytes([91; 32]),
            protocol::block::BlockHash::ZERO,
            b"wallet test password",
            &mut rand::rngs::OsRng,
        )
        .unwrap()
    }

    #[test]
    fn payment_reservations_follow_stable_nullifiers_when_reorg_moves_capsule_positions() {
        use protocol::compact::{CompactAction, CompactBlock};
        use protocol::encryption::{encrypt_capsule, COMPACT_CAPSULE_LEAD};
        use protocol::transaction::TRANSACTION_HEADER_LEN;

        fn received_action(address: &KryptosAddress, marker: u64) -> CompactAction {
            let mut rng = ChaCha20Rng::seed_from_u64(marker);
            let nullifier = Nullifier::from_base(&pallas::Base::from(marker));
            let capsule = Capsule::new(
                *address.diversifier(),
                *address.pk_d(),
                RawCoin::from_raw(1_000_000).unwrap(),
                Rho::from_nullifier(&nullifier).unwrap(),
                RandomSeed::random(&mut rng),
            )
            .unwrap();
            let encrypted = encrypt_capsule(&capsule, address.kem_key(), &mut rng).unwrap();
            let mut enc_lead = [0; COMPACT_CAPSULE_LEAD];
            enc_lead.copy_from_slice(&encrypted.enc_ciphertext()[..COMPACT_CAPSULE_LEAD]);
            CompactAction {
                nullifier,
                cmx: capsule.commitment(),
                kem_ciphertext: encrypted.kem_ciphertext().clone(),
                enc_lead,
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let wallet = payment_wallet(&directory.path().join("wallet.redb"));
        let own = received_action(&wallet.keys().default_address().unwrap(), 555);
        wallet
            .scan_compact(&CompactBlock {
                height: 0,
                hash: protocol::block::BlockHash::ZERO,
                actions: vec![own.clone()],
            })
            .unwrap();
        let input = wallet.unspent().unwrap().remove(0);
        assert_eq!(input.position, 0);
        let mut raw = recorded_transaction(5).to_vec();
        raw[TRANSACTION_HEADER_LEN..TRANSACTION_HEADER_LEN + 32]
            .copy_from_slice(&input.nullifier.to_bytes());
        let transaction = Transaction::from_slice(&raw).unwrap();
        let payment = pay(wallet.keys(), 333);
        prepare_payment_operation(&wallet, payment, false, 1, |_| {
            Ok(Built {
                transaction,
                spent: vec![0],
            })
        })
        .unwrap();

        wallet.reset_scan_to_genesis().unwrap();
        let foreign = WalletKeys::from_spending_key(SpendingKey::from_bytes([92; 32])).unwrap();
        wallet
            .scan_compact(&CompactBlock {
                height: 0,
                hash: protocol::block::BlockHash::from_bytes([1; 32]),
                actions: vec![
                    received_action(&foreign.default_address().unwrap(), 556),
                    own,
                ],
            })
            .unwrap();
        let moved = wallet.unspent().unwrap().remove(0);
        assert_eq!(moved.nullifier, input.nullifier);
        assert_eq!(moved.position, 1);
        assert_eq!(reserved_payment_positions(&wallet).unwrap(), vec![0, 1]);
    }

    #[test]
    fn payment_journal_survives_restart_and_explicit_repeat_excludes_reserved_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallet.redb");
        let wallet = payment_wallet(&path);
        let payment = pay(wallet.keys(), 123);
        let transaction = recorded_transaction(1);
        let original = prepare_payment_operation(&wallet, payment.clone(), false, 1, |excluded| {
            assert!(excluded.is_empty());
            Ok(Built {
                transaction: transaction.clone(),
                spent: vec![7],
            })
        })
        .unwrap();
        assert_eq!(wallet.operation(original.id).unwrap(), original);
        assert_eq!(wallet.locked_positions().unwrap(), vec![7]);
        drop(wallet);

        let wallet = Wallet::open(
            &path,
            protocol::block::BlockHash::ZERO,
            b"wallet test password",
        )
        .unwrap();
        let retry = prepare_payment_operation(&wallet, payment.clone(), false, 10_000, |_| {
            panic!("a recorded transaction must never be rebuilt, even after expiry")
        })
        .unwrap();
        assert_eq!(retry, original);
        let additional = prepare_payment_operation(&wallet, payment, true, 10_001, |excluded| {
            assert_eq!(excluded, [7]);
            Ok(Built {
                transaction: recorded_transaction(2),
                spent: vec![8],
            })
        })
        .unwrap();
        assert_ne!(additional.id, original.id);
        assert_eq!(wallet.operations().unwrap().len(), 2);
        assert_eq!(wallet.locked_positions().unwrap(), vec![7, 8]);
    }

    #[test]
    fn interrupted_unbroadcast_build_resumes_the_same_operation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallet.redb");
        let wallet = payment_wallet(&path);
        let payment = pay(wallet.keys(), 321);
        let mut interrupted = wallet.add_operation(Some(payment.clone()), 0, 1).unwrap();
        interrupted.status = OperationStatus::Building;
        interrupted.attempts = 1;
        interrupted.locked = vec![3];
        wallet.put_operation(&interrupted).unwrap();
        drop(wallet);
        let wallet = Wallet::open(
            &path,
            protocol::block::BlockHash::ZERO,
            b"wallet test password",
        )
        .unwrap();
        let resumed = prepare_payment_operation(&wallet, payment, false, 2, |excluded| {
            assert!(
                excluded.is_empty(),
                "unsigned interrupted reservations can be reused"
            );
            Ok(Built {
                transaction: recorded_transaction(3),
                spent: vec![3],
            })
        })
        .unwrap();
        assert_eq!(resumed.id, interrupted.id);
        assert_eq!(resumed.attempts, 2);
        assert_eq!(wallet.operations().unwrap().len(), 1);
    }

    #[test]
    fn concurrent_payment_preparation_builds_a_matching_payment_only_once() {
        let directory = tempfile::tempdir().unwrap();
        let wallet = payment_wallet(&directory.path().join("wallet.redb"));
        let payment = pay(wallet.keys(), 456);
        let start = Barrier::new(2);
        let builds = AtomicUsize::new(0);
        let ids = std::thread::scope(|scope| {
            let spawn = || {
                scope.spawn(|| {
                    start.wait();
                    prepare_payment_operation(&wallet, payment.clone(), false, 1, |_| {
                        builds.fetch_add(1, Ordering::SeqCst);
                        Ok(Built {
                            transaction: recorded_transaction(4),
                            spent: vec![4],
                        })
                    })
                    .unwrap()
                    .id
                })
            };
            let first = spawn();
            let second = spawn();
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(ids[0], ids[1]);
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert_eq!(wallet.operations().unwrap().len(), 1);
    }

    #[test]
    fn concurrent_additional_payments_observe_durable_capsule_reservations() {
        let directory = tempfile::tempdir().unwrap();
        let wallet = payment_wallet(&directory.path().join("wallet.redb"));
        let payment = pay(wallet.keys(), 789);
        let start = Barrier::new(2);
        let builds = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let spawn = || {
                scope.spawn(|| {
                    start.wait();
                    prepare_payment_operation(&wallet, payment.clone(), true, 1, |excluded| {
                        let index = builds.fetch_add(1, Ordering::SeqCst);
                        if index == 0 {
                            assert!(excluded.is_empty());
                        } else {
                            assert_eq!(excluded, [0]);
                        }
                        Ok(Built {
                            transaction: recorded_transaction(u8::try_from(index + 1).unwrap()),
                            spent: vec![u64::try_from(index).unwrap()],
                        })
                    })
                    .unwrap();
                })
            };
            let first = spawn();
            let second = spawn();
            first.join().unwrap();
            second.join().unwrap();
        });
        assert_eq!(wallet.locked_positions().unwrap(), vec![0, 1]);
    }

    #[test]
    fn recorded_missing_malformed_or_mismatched_payments_fail_closed() {
        let directory = tempfile::tempdir().unwrap();
        let wallet = payment_wallet(&directory.path().join("wallet.redb"));
        let payment = pay(wallet.keys(), 987);
        let mut operation = wallet.add_operation(Some(payment.clone()), 0, 1).unwrap();
        operation.status = OperationStatus::Submitted {
            txid: recorded_transaction(1).txid(),
            built_at: 0,
        };
        for raw in [
            None,
            Some(vec![1, 2]),
            Some(recorded_transaction(2).to_vec()),
        ] {
            operation.transaction = raw;
            wallet.put_operation(&operation).unwrap();
            assert!(
                prepare_payment_operation(&wallet, payment.clone(), false, 2, |_| {
                    panic!("a corrupt recorded payment must not be rebuilt")
                })
                .is_err()
            );
            assert_eq!(wallet.operation(operation.id).unwrap(), operation);
        }
    }

    #[test]
    fn conflicting_inputs_and_changed_operations_are_not_recorded_for_broadcast() {
        let directory = tempfile::tempdir().unwrap();
        let wallet = payment_wallet(&directory.path().join("wallet.redb"));
        let payment = pay(wallet.keys(), 987);
        prepare_payment_operation(&wallet, payment.clone(), false, 1, |_| {
            Ok(Built {
                transaction: recorded_transaction(1),
                spent: vec![1],
            })
        })
        .unwrap();
        assert!(
            prepare_payment_operation(&wallet, payment.clone(), true, 2, |_| {
                Ok(Built {
                    transaction: recorded_transaction(2),
                    spent: vec![1],
                })
            })
            .is_err()
        );
        assert!(prepare_payment_operation(&wallet, payment, true, 3, |_| {
            let mut changed = wallet.operations().unwrap().pop().unwrap();
            changed.status = OperationStatus::Cancelled;
            wallet.put_operation(&changed).unwrap();
            Ok(Built {
                transaction: recorded_transaction(3),
                spent: vec![3],
            })
        })
        .is_err());
        let operations = wallet.operations().unwrap();
        assert!(operations[1].transaction.is_none());
        assert!(operations[2].transaction.is_none());
        assert_eq!(wallet.locked_positions().unwrap(), vec![1]);
    }

    fn owned(rng: &mut ChaCha20Rng, keys: &WalletKeys, value: u64, position: u32) -> OwnedCapsule {
        let capsule = Capsule::new(
            *keys.default_address().unwrap().diversifier(),
            *keys.default_address().unwrap().pk_d(),
            RawCoin::from_raw(value).unwrap(),
            Rho::random(rng),
            RandomSeed::random(rng),
        )
        .unwrap();
        let nullifier = Nullifier::from_base(&pallas::Base::from(u64::from(position)));
        OwnedCapsule {
            legacy_address: false,
            capsule,
            position: u64::from(position),
            nullifier,
            height: 1,
            spent_at: None,
            txid: None,
            spent_by: None,
        }
    }

    #[test]
    fn selection_prefers_large_capsules_without_a_fee() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let keys = WalletKeys::from_spending_key(SpendingKey::random(&mut rng)).unwrap();
        let capsules = [
            owned(&mut rng, &keys, 100, 0),
            owned(&mut rng, &keys, 5_000_000, 1),
            owned(&mut rng, &keys, 3_000_000, 2),
        ];
        let refs: Vec<&OwnedCapsule> = capsules.iter().collect();
        let chosen = select_capsules(&refs, RawCoin::from_raw(4_000_000).unwrap(), 2).unwrap();
        assert_eq!(chosen.len(), 1, "the largest capsule covers the amount");
        assert_eq!(chosen[0].position, 1);

        let chosen = select_capsules(&refs, RawCoin::from_raw(6_000_000).unwrap(), 2).unwrap();
        assert_eq!(chosen.len(), 2, "two capsules needed");

        let err = select_capsules(&refs, RawCoin::from_raw(100_000_000).unwrap(), 2).unwrap_err();
        assert!(matches!(err, Error::InsufficientFunds { .. }));

        // Three recipients plus change need the four-action class even
        // from one capsule.
        let chosen = select_capsules(&refs, RawCoin::from_raw(1_000).unwrap(), 4).unwrap();
        assert_eq!(chosen.len(), 1);
    }

    fn pay(keys: &WalletKeys, amount: u64) -> Payment {
        Payment {
            recipient: keys.default_address().unwrap(),
            amount: RawCoin::from_raw(amount).unwrap(),
        }
    }

    #[test]
    fn single_payment_selection_uses_fewest_largest_capsules() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let keys = WalletKeys::from_spending_key(SpendingKey::random(&mut rng)).unwrap();
        let capsules: Vec<OwnedCapsule> = (0..6)
            .map(|i| owned(&mut rng, &keys, 1_000_000, i))
            .collect();

        let one = plan(
            &capsules,
            &pay(&keys, 500_000),
            RawCoin::ZERO,
            &[],
            u32::MAX,
        )
        .unwrap();
        assert_eq!(one.len(), 1);
    }

    #[test]
    fn selection_skips_excluded_and_unconfirmed_capsules() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let keys = WalletKeys::from_spending_key(SpendingKey::random(&mut rng)).unwrap();
        let mut capsules: Vec<OwnedCapsule> = (0..2)
            .map(|i| owned(&mut rng, &keys, 1_000_000, i))
            .collect();
        capsules[1].height = 10;
        let payment = pay(&keys, 1_500_000);
        assert!(plan(&capsules, &payment, RawCoin::ZERO, &[], u32::MAX).is_ok());
        for (excluded, max_height) in [(&[0][..], u32::MAX), (&[][..], 9)] {
            let err = plan(&capsules, &payment, RawCoin::ZERO, excluded, max_height).unwrap_err();
            assert!(matches!(err, Error::InsufficientFunds { .. }));
        }
    }
}
