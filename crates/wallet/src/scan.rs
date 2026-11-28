//! Trial decryption of one block into owned capsules.

use protocol::amount::RawCoin;
use protocol::block::Block;
use protocol::bytes::{Encodable, Reader, Writer};
use protocol::capsule::{Capsule, RandomSeed, Rho};
use protocol::compact::CompactBlock;
use protocol::encryption::MaskedCapsule;
use protocol::nullifier::Nullifier;
use protocol::transaction::{Transaction, TxId};
use subtle::{Choice, ConstantTimeEq};

use crate::keys::{ScanKeys, WalletKeys};
use crate::Result;

/// A capsule the wallet owns.
#[derive(Clone, Debug)]
pub struct OwnedCapsule {
    /// The capsule.
    pub capsule: Capsule,
    /// Its position in the commitment tree.
    pub position: u64,
    /// The nullifier spending it reveals.
    pub nullifier: Nullifier,
    /// Height of the block that created it.
    pub height: u32,
    /// Height of the block that spent it, once seen.
    pub spent_at: Option<u32>,
    /// The transaction that created it; unknown after a compact scan.
    pub txid: Option<TxId>,
    /// The transaction that spent it, once seen in a full scan.
    pub spent_by: Option<TxId>,
    /// Whether the stored payment used the old shared ML-KEM address key.
    /// Decoding this flag does not enable scanning or restoring that scheme.
    pub legacy_address: bool,
}

impl Encodable for OwnedCapsule {
    fn write(&self, w: &mut Writer) {
        self.capsule.write(w);
        w.put_u64_le(self.position);
        self.nullifier.write(w);
        w.put(&self.height.to_le_bytes());
        match self.spent_at {
            Some(h) => {
                w.put_u8(1).put(&h.to_le_bytes());
            }
            None => {
                w.put_u8(0);
            }
        }
        write_txid(w, self.txid);
        write_txid(w, self.spent_by);
        w.put_u8(u8::from(!self.legacy_address));
    }

    fn read(r: &mut Reader<'_>) -> protocol::Result<Self> {
        let capsule = Capsule::read(r)?;
        let position = r.take_u64_le()?;
        let nullifier = Nullifier::read(r)?;
        let height = u32::from_le_bytes(r.take_array()?);
        let spent_at = match r.take_u8()? {
            0 => None,
            1 => Some(u32::from_le_bytes(r.take_array()?)),
            _ => return Err(protocol::Error::Malformed("spent flag")),
        };
        let txid = read_txid(r)?;
        let spent_by = read_txid(r)?;
        // Original wallet rows end after spent_by and all used shared keys.
        // Rows are stored individually; this optional suffix is not a wire
        // transaction encoding or a concatenated list encoding.
        let legacy_address = match r.remaining() {
            0 => true,
            _ => match r.take_u8()? {
                0 => true,
                1 => false,
                _ => return Err(protocol::Error::Malformed("capsule address scheme")),
            },
        };
        Ok(Self {
            capsule,
            position,
            nullifier,
            height,
            spent_at,
            txid,
            spent_by,
            legacy_address,
        })
    }
}

/// An optional transaction id: a presence byte, then the id.
fn write_txid(w: &mut Writer, txid: Option<TxId>) {
    match txid {
        Some(id) => {
            w.put_u8(1).put(id.as_bytes());
        }
        None => {
            w.put_u8(0);
        }
    }
}

fn read_txid(r: &mut Reader<'_>) -> protocol::Result<Option<TxId>> {
    match r.take_u8()? {
        0 => Ok(None),
        1 => Ok(Some(TxId::from_bytes(r.take_array()?))),
        _ => Err(protocol::Error::Malformed("txid flag")),
    }
}

/// What scanning one block found.
#[derive(Debug, Default)]
pub struct BlockScan {
    /// Every commitment in the block, in transaction order.
    pub leaves: Vec<crypto::pallas::Base>,
    /// Capsules the wallet owns, with positions relative to `first_position`.
    pub found: Vec<OwnedCapsule>,
    /// Every nullifier the block spent, with the spending transaction
    /// when the scan knew it.
    pub spent: Vec<(Nullifier, Option<TxId>)>,
}

/// A prevalidated fallback for masked selection when no candidate matches.
struct StandIn {
    capsule: Capsule,
}

impl StandIn {
    fn new(keys: &WalletKeys) -> Result<Self> {
        let address = keys.default_address()?;
        Ok(Self {
            capsule: Capsule::new(
                *address.diversifier(),
                *address.pk_d(),
                RawCoin::ZERO,
                Rho::from_nullifier(&Nullifier::from_bytes(&[0; 32])?)?,
                RandomSeed::from_bytes([0; 32]),
            ),
        })
    }
}

/// One fixed detection slot per public output, including rejected/zero outputs.
/// Materializing the owned-only result is a separate, explicitly variable-work
/// release phase after all candidate trials for the block have completed.
struct DetectionSlot {
    capsule: OwnedCapsule,
    keep: Choice,
}

fn release_owned(slots: Vec<DetectionSlot>) -> Vec<OwnedCapsule> {
    slots
        .into_iter()
        .filter_map(|slot| bool::from(slot.keep).then_some(slot.capsule))
        .collect()
}

/// Decrypts the outputs `block` appends to the tree with `keys`: `tree`
/// lists those transactions in block order. Positions start at
/// `first_position`, the tree size before the
/// block. Spends are every nullifier the block itself reveals. Trial decryption
/// and nullifier derivation do comparable cryptographic work for owned and
/// foreign notes. Network fetch timing must still be isolated from scanning.
///
/// # Errors
/// Fails if a decrypted capsule cannot derive its nullifier.
/// This convenience wrapper scans the default address. Use [`scan_block_with_keys`] for other new address indices.
pub fn scan_block(
    keys: &WalletKeys,
    block: &Block,
    tree: &[&Transaction],
    first_position: u64,
) -> Result<BlockScan> {
    let scan_keys = ScanKeys::new(keys, 0, 1)?;
    scan_block_with_keys(keys, &scan_keys, block, tree, first_position)
}

/// Scans a full block using a previously derived, explicit address range.
/// Every configured candidate is tried. Birthdays and validity mask result
/// selection; owned-only allocation is deferred until detection is complete.
///
/// # Errors
/// Rejects a context for another wallet and propagates capsule/nullifier errors.
pub fn scan_block_with_keys(
    keys: &WalletKeys,
    scan_keys: &ScanKeys,
    block: &Block,
    tree: &[&Transaction],
    first_position: u64,
) -> Result<BlockScan> {
    scan_keys.check_wallet(keys)?;
    let mut scan = BlockScan::default();
    let output_count = tree
        .iter()
        .fold(0usize, |count, tx| count.saturating_add(tx.actions().len()));
    let mut slots = Vec::with_capacity(output_count);
    scan.leaves = Vec::with_capacity(output_count);
    for tx in block.transactions() {
        let txid = tx.txid();
        scan.spent.extend(
            tx.actions()
                .iter()
                .map(|a| (*a.body().nullifier(), Some(txid))),
        );
    }
    let stand_in = StandIn::new(keys)?;
    let fallback = MaskedCapsule::new_fallback(stand_in.capsule.clone());
    for tx in tree {
        let txid = tx.txid();
        for action in tx.actions() {
            let body = action.body();
            let position =
                first_position.saturating_add(u64::try_from(scan.leaves.len()).unwrap_or(u64::MAX));
            scan.leaves.push(*body.cmx().inner());
            let rho = Rho::from_nullifier(body.nullifier())?;
            let trial =
                scan_keys.trial_decrypt(block.header().height, &fallback, |ivk, receiver_key| {
                    ivk.trial_decrypt_capsule(
                        receiver_key,
                        body.encrypted_capsule(),
                        rho,
                        body.cmx(),
                    )
                });
            let nullifier = std::hint::black_box(trial.nullifier(keys.nullifier_key()));
            let (capsule, valid) = trial.into_parts();
            let keep = valid & !capsule.value().raw().ct_eq(&0);
            slots.push(DetectionSlot {
                capsule: OwnedCapsule {
                    capsule,
                    position,
                    nullifier,
                    height: block.header().height,
                    spent_at: None,
                    txid: Some(txid),
                    spent_by: None,
                    legacy_address: false,
                },
                keep,
            });
        }
    }
    // Intentional release boundary: result size and later wallet/database work
    // reveal aggregate ownership. Do not move this filtering into detection.
    scan.found = release_owned(slots);
    Ok(scan)
}

/// Detects owned capsules in one compact block. Produces the same leaves as
/// [`scan_block`] and the same owned capsules, without transaction identifiers,
/// since a compact block omits them. Its spent nullifiers are those
/// of its block-order actions. It includes the coinbase, which differs only
/// in dummy spends that never match a wallet capsule.
///
/// # Errors
/// Fails if a detected capsule cannot derive its nullifier.
/// This convenience wrapper scans the default address. Use [`scan_compact_block_with_keys`] for other new indices.
pub fn scan_compact_block(
    keys: &WalletKeys,
    block: &CompactBlock,
    first_position: u64,
) -> Result<BlockScan> {
    let scan_keys = ScanKeys::new(keys, 0, 1)?;
    scan_compact_block_with_keys(keys, &scan_keys, block, first_position)
}

/// Scans a compact block using a previously derived address range. Every
/// configured candidate must reconstruct and check the commitment. Owned-only
/// result materialization is deferred until detection of the block is complete.
///
/// # Errors
/// Rejects a context for another wallet and propagates capsule/nullifier errors.
pub fn scan_compact_block_with_keys(
    keys: &WalletKeys,
    scan_keys: &ScanKeys,
    block: &CompactBlock,
    first_position: u64,
) -> Result<BlockScan> {
    scan_keys.check_wallet(keys)?;
    let mut scan = BlockScan::default();
    let mut slots = Vec::with_capacity(block.actions.len());
    scan.leaves = Vec::with_capacity(block.actions.len());
    scan.spent = Vec::with_capacity(block.actions.len());
    let stand_in = StandIn::new(keys)?;
    let fallback = MaskedCapsule::new_fallback(stand_in.capsule.clone());
    for action in &block.actions {
        let position =
            first_position.saturating_add(u64::try_from(scan.leaves.len()).unwrap_or(u64::MAX));
        scan.leaves.push(*action.cmx.inner());
        scan.spent.push((action.nullifier, None));
        let rho = Rho::from_nullifier(&action.nullifier)?;
        let trial = scan_keys.trial_decrypt(block.height, &fallback, |ivk, receiver_key| {
            ivk.trial_detect_capsule(
                receiver_key,
                &action.kem_ciphertext,
                &action.enc_lead,
                rho,
                &action.cmx,
            )
        });
        let nullifier = std::hint::black_box(trial.nullifier(keys.nullifier_key()));
        let (capsule, valid) = trial.into_parts();
        let keep = valid & !capsule.value().raw().ct_eq(&0);
        slots.push(DetectionSlot {
            capsule: OwnedCapsule {
                capsule,
                position,
                nullifier,
                height: block.height,
                spent_at: None,
                txid: None,
                spent_by: None,
                legacy_address: false,
            },
            keep,
        });
    }
    scan.found = release_owned(slots);
    Ok(scan)
}

#[cfg(test)]
mod tests {
    use crypto::keys::SpendingKey;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    #[test]
    fn full_and_compact_scans_agree_for_owned_foreign_zero_and_mismatched_notes() {
        use circuit::proof::{ActionProofEnvelope, Proof};
        use crypto::commitment::{ValueCommitTrapdoor, ValueCommitment};
        use crypto::keys::SpendAuthorizingKey;
        use crypto::signature::{
            BindingSignature, RandomizedSigningKey, SpendAuthRandomizer, SpendAuthSignature,
        };
        use protocol::action::ActionBody;
        use protocol::block::{empty_header, BlockHash};
        use protocol::compact::CompactAction;
        use protocol::encryption::{encrypt_capsule, COMPACT_CAPSULE_LEAD};
        use protocol::transaction::Anchor;

        let mut rng = ChaCha20Rng::seed_from_u64(70);
        let keys = WalletKeys::from_spending_key(SpendingKey::random(&mut rng)).unwrap();
        let foreign = WalletKeys::from_spending_key(SpendingKey::random(&mut rng)).unwrap();
        let mut actions = Vec::new();
        let mut compact = CompactBlock {
            height: 7,
            hash: BlockHash::ZERO,
            actions: Vec::new(),
        };
        let mut expected_capsule = None;
        for (index, (recipient, value)) in [(&keys, 42), (&foreign, 43), (&keys, 0), (&keys, 44)]
            .into_iter()
            .enumerate()
        {
            let address = recipient.default_address().unwrap();
            let nf = Nullifier::from_base(&crypto::pallas::Base::from(index as u64 + 1));
            let capsule = Capsule::new(
                *address.diversifier(),
                *address.pk_d(),
                RawCoin::from_raw(value).unwrap(),
                Rho::from_nullifier(&nf).unwrap(),
                RandomSeed::random(&mut rng),
            );
            let cmx = capsule.cmx().unwrap();
            let cv = ValueCommitment::commit(0, &ValueCommitTrapdoor::random(&mut rng));
            let encrypted = encrypt_capsule(&capsule, address.kem_key(), &mut rng).unwrap();
            let rk = RandomizedSigningKey::new(
                &SpendAuthorizingKey::derive(keys.spending_key().unwrap()).unwrap(),
                &SpendAuthRandomizer::random(&mut rng),
            )
            .unwrap()
            .verification_key();
            // Authentication and decoding succeed for the final note, but its
            // action rho is inconsistent with its commitment.
            let action_nf = if index == 3 {
                Nullifier::from_bytes(&[0; 32]).unwrap()
            } else {
                nf
            };
            let mut lead = [0; COMPACT_CAPSULE_LEAD];
            lead.copy_from_slice(&encrypted.enc_ciphertext()[..COMPACT_CAPSULE_LEAD]);
            compact.actions.push(CompactAction {
                nullifier: action_nf,
                cmx,
                kem_ciphertext: encrypted.kem_ciphertext().clone(),
                enc_lead: lead,
            });
            actions.push(
                ActionBody::new(action_nf, rk, cmx, cv, encrypted)
                    .sign(SpendAuthSignature::from_bytes([0; 64])),
            );
            if index == 0 {
                expected_capsule = Some(capsule);
            }
        }
        let tx = Transaction::new(
            Anchor::from_base(crypto::pallas::Base::zero()),
            RawCoin::ZERO,
            actions,
            ActionProofEnvelope::new(&Proof::from_bytes(vec![
                0;
                protocol::consensus::proof_len(4)
                    .unwrap()
            ]))
            .unwrap(),
            BindingSignature::from_bytes([0; 64]),
        )
        .unwrap();
        let block = Block::new(empty_header(7, BlockHash::ZERO, *tx.anchor()), vec![tx]);
        let tree = vec![&block.transactions()[0]];
        let full = scan_block(&keys, &block, &tree, 20).unwrap();
        let light = scan_compact_block(&keys, &compact, 20).unwrap();
        assert_eq!(full.leaves, light.leaves);
        assert_eq!(
            full.spent.iter().map(|(nf, _)| *nf).collect::<Vec<_>>(),
            light.spent.iter().map(|(nf, _)| *nf).collect::<Vec<_>>()
        );
        for scan in [&full, &light] {
            assert_eq!(scan.found.len(), 1);
            let found = &scan.found[0];
            assert_eq!(found.position, 20);
            assert_eq!(found.capsule.value().raw(), 42);
            assert!(!found.legacy_address);
            assert_eq!(
                found.nullifier,
                expected_capsule
                    .as_ref()
                    .unwrap()
                    .nullifier(keys.nullifier_key())
                    .unwrap()
            );
        }
        assert_eq!(full.found[0].txid, Some(tree[0].txid()));
        assert_eq!(light.found[0].txid, None);
    }

    #[test]
    fn owned_capsule_rows_preserve_the_address_scheme_and_read_legacy_rows() {
        let keys = WalletKeys::from_spending_key(SpendingKey::from_bytes([91; 32])).unwrap();
        let capsule = StandIn::new(&keys).unwrap().capsule;
        let mut row = OwnedCapsule {
            nullifier: capsule.nullifier(keys.nullifier_key()).unwrap(),
            capsule,
            position: 10,
            height: 3,
            spent_at: Some(4),
            txid: Some(TxId::from_bytes([1; 32])),
            spent_by: Some(TxId::from_bytes([2; 32])),
            legacy_address: false,
        };
        let encoded = row.to_vec();
        let decoded = OwnedCapsule::from_slice(&encoded).unwrap();
        assert!(!decoded.legacy_address);
        assert_eq!(decoded.to_vec(), encoded);

        let legacy_bytes = &encoded[..encoded.len() - 1];
        let legacy = OwnedCapsule::from_slice(legacy_bytes).unwrap();
        assert!(legacy.legacy_address);
        row.legacy_address = true;
        assert_eq!(legacy.to_vec(), row.to_vec());
        assert!(
            OwnedCapsule::from_slice(&row.to_vec())
                .unwrap()
                .legacy_address
        );

        let mut unknown = legacy_bytes.to_vec();
        unknown.push(2);
        assert!(OwnedCapsule::from_slice(&unknown).is_err());
        let mut trailing = encoded;
        trailing.push(0);
        assert!(OwnedCapsule::from_slice(&trailing).is_err());
    }

    #[test]
    fn the_stand_in_has_a_valid_nullifier() {
        let keys =
            WalletKeys::from_spending_key(SpendingKey::random(&mut ChaCha20Rng::seed_from_u64(1)))
                .unwrap();
        let stand_in = StandIn::new(&keys).unwrap();
        let trial = protocol::encryption::MaskedCapsule::new_fallback(stand_in.capsule.clone());
        assert_eq!(
            trial.nullifier(keys.nullifier_key()),
            stand_in.capsule.nullifier(keys.nullifier_key()).unwrap()
        );
        let (_, valid) = trial.into_parts();
        assert!(!bool::from(valid));
        assert_eq!(stand_in.capsule.value().raw(), 0);
    }
}
