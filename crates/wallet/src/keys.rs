//! A wallet's key material, derived from its spending key.

use crypto::diversifier::DiversifierIndex;
use crypto::encryption::EncryptionSecretKey;
use crypto::hash::{blake2b_short, PIN};
use crypto::keys::{FullViewingKey, IncomingViewingKey, NullifierKey, SpendingKey};
use protocol::address::KryptosAddress;
use protocol::encryption::{MaskedNote, PreparedIvk};
use protocol::note::Note;
use subtle::ConstantTimeLess;

use crate::{Error, Result};

/// Maximum number of per-address keys in one wallet scan context.
/// Oversized ranges are rejected, never truncated.
pub const MAX_SCAN_ADDRESSES: u64 = 4096;

struct ScanCandidate {
    birthday_height: u32,
    receiver_key: EncryptionSecretKey,
    ivk: PreparedIvk,
}

/// Receiver keys for an explicit half-open range of address indices.
/// Construct once and reuse across blocks. Each action tries every configured
/// key; birthday eligibility masks acceptance without skipping a key trial.
pub struct ScanKeys {
    candidates: Vec<ScanCandidate>,
    fingerprint: [u8; 32],
    start: u64,
    end: u64,
}

impl ScanKeys {
    /// Derives every per-address key in `start..end`.
    ///
    /// # Errors
    /// Rejects reversed ranges or more than [`MAX_SCAN_ADDRESSES`] new keys,
    /// and propagates diversifier derivation errors.
    pub fn new(keys: &WalletKeys, start: u64, end: u64) -> Result<Self> {
        let count = end
            .checked_sub(start)
            .filter(|count| *count <= MAX_SCAN_ADDRESSES)
            .ok_or(crypto::Error::InvalidDerivation(
                "scan range must be ascending and contain at most 4096 addresses",
            ))?;
        let mut candidates = Vec::with_capacity(count as usize);
        let dk = keys.fvk.diversifier_key();
        for index in start..end {
            let diversifier = dk.diversifier(DiversifierIndex::from(index))?;
            candidates.push(ScanCandidate {
                birthday_height: 0,
                receiver_key: keys.fvk.receiver_key_for_diversifier(&diversifier).0,
                ivk: PreparedIvk::new(keys.incoming_viewing_key(), diversifier)?,
            });
        }
        Ok(Self {
            candidates,
            fingerprint: keys.fingerprint(),
            start,
            end,
        })
    }

    /// First per-address index covered by this context, inclusive.
    pub fn start(&self) -> u64 {
        self.start
    }

    /// End of the covered per-address range, exclusive.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Number of keys in the configured range.
    pub fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    pub(crate) fn set_birthdays(&mut self, birthdays: &[u32]) {
        for (candidate, height) in self.candidates.iter_mut().zip(birthdays) {
            candidate.birthday_height = *height;
        }
    }

    pub(crate) fn check_wallet(&self, keys: &WalletKeys) -> Result<()> {
        if self.fingerprint == keys.fingerprint() {
            Ok(())
        } else {
            Err(Error::WrongWallet)
        }
    }

    /// Every configured candidate is tried, regardless of its birthday or a
    /// previous match. Validity and birthday eligibility mask selection of the
    /// result, without ownership-dependent branches in this loop.
    pub(crate) fn trial_decrypt(
        &self,
        height: u32,
        fallback: &MaskedNote,
        mut decrypt: impl FnMut(&PreparedIvk, &EncryptionSecretKey) -> MaskedNote,
    ) -> MaskedNote {
        let mut selected = fallback.clone();
        for candidate in &self.candidates {
            let trial = std::hint::black_box(decrypt(&candidate.ivk, &candidate.receiver_key));
            let active = !height.ct_lt(&candidate.birthday_height);
            selected.conditional_assign(&trial, active);
        }
        selected
    }
}

impl core::fmt::Debug for ScanKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ScanKeys(<redacted>)")
    }
}

/// The keys a wallet uses, derived once.
pub struct WalletKeys {
    spending: Option<SpendingKey>,
    fvk: FullViewingKey,
    ivk: IncomingViewingKey,
}

impl WalletKeys {
    /// Every key, from the spending key.
    ///
    /// # Errors
    /// Fails if a derived key is degenerate.
    pub fn from_spending_key(sk: SpendingKey) -> Result<Self> {
        let fvk = FullViewingKey::derive(&sk)?;
        let ivk = fvk.incoming_viewing_key()?;
        Ok(Self {
            spending: Some(sk),
            fvk,
            ivk,
        })
    }

    /// Builds watch-only keys from a full viewing key.
    ///
    /// # Errors
    /// Fails if the viewing key derives a degenerate incoming key.
    pub fn from_full_viewing_key(fvk: FullViewingKey) -> Result<Self> {
        let ivk = fvk.incoming_viewing_key()?;
        Ok(Self {
            spending: None,
            fvk,
            ivk,
        })
    }

    /// The spending key.
    pub fn spending_key(&self) -> Option<&SpendingKey> {
        self.spending.as_ref()
    }

    /// Whether these keys can authorize a spend.
    pub fn can_spend(&self) -> bool {
        self.spending.is_some()
    }

    /// The full viewing key, without spend-authorizing capability.
    pub fn full_viewing_key(&self) -> &FullViewingKey {
        &self.fvk
    }

    /// The nullifier key used to track spent notes.
    pub fn nullifier_key(&self) -> &NullifierKey {
        self.fvk.nk()
    }

    /// Stable identifier used to bind wallet state to its derived keys.
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        blake2b_short(PIN, &[&self.fvk.to_bytes()])
    }

    /// The incoming viewing key, for trial decryption.
    pub fn incoming_viewing_key(&self) -> &IncomingViewingKey {
        &self.ivk
    }

    /// The address at a diversifier index.
    ///
    /// # Errors
    /// Fails if the index yields an invalid diversifier.
    pub fn address(&self, index: DiversifierIndex) -> Result<KryptosAddress> {
        Ok(KryptosAddress::from_index(&self.fvk, index)?)
    }

    /// Reconstructs the actual address that received a note, using the scheme
    /// recorded by scanning rather than guessing from its diversifier.
    ///
    /// # Errors
    /// Rejects a note whose recipient transmission key does not match ours.
    pub fn address_for_note(&self, note: &Note, legacy: bool) -> Result<KryptosAddress> {
        if legacy {
            return Err(Error::Corrupt("unsupported legacy address scheme"));
        }
        let address = KryptosAddress::derive(&self.fvk, *note.diversifier())?;
        if address.pk_d() != note.pk_d() {
            return Err(Error::WrongWallet);
        }
        Ok(address)
    }

    /// The address at index zero.
    ///
    /// # Errors
    /// See [`Self::address`].
    pub fn default_address(&self) -> Result<KryptosAddress> {
        self.address(DiversifierIndex::ZERO)
    }

    /// The diversifier index `address` was derived from, if it is one
    /// of ours.
    pub fn index_of(&self, address: &KryptosAddress) -> Option<DiversifierIndex> {
        self.fvk
            .diversifier_key()
            .index(address.diversifier())
            .ok()
            .filter(|index| self.address(*index).is_ok_and(|ours| &ours == address))
    }
}

impl core::fmt::Debug for WalletKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WalletKeys(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    #[test]
    fn keys_derive_consistent_addresses() {
        let sk = SpendingKey::random(&mut ChaCha20Rng::seed_from_u64(1));
        let keys = WalletKeys::from_spending_key(sk.clone()).unwrap();
        let again = WalletKeys::from_spending_key(sk).unwrap();
        assert_eq!(
            keys.default_address().unwrap(),
            again.default_address().unwrap()
        );
        assert_ne!(
            keys.default_address().unwrap(),
            keys.address(DiversifierIndex::from(1)).unwrap()
        );
        assert_ne!(
            keys.default_address().unwrap().encryption_key(),
            keys.address(DiversifierIndex::from(1))
                .unwrap()
                .encryption_key()
        );
        assert_eq!(format!("{keys:?}"), "WalletKeys(<redacted>)");
    }

    #[test]
    fn our_addresses_map_back_to_their_index() {
        let keys =
            WalletKeys::from_spending_key(SpendingKey::random(&mut ChaCha20Rng::seed_from_u64(3)))
                .unwrap();
        let other =
            WalletKeys::from_spending_key(SpendingKey::random(&mut ChaCha20Rng::seed_from_u64(4)))
                .unwrap();
        let index = DiversifierIndex::from(42);
        assert_eq!(keys.index_of(&keys.address(index).unwrap()), Some(index));
        assert_eq!(keys.index_of(&other.default_address().unwrap()), None);
    }

    #[test]
    fn scan_ranges_are_explicit_bounded_and_bound_to_the_wallet() {
        let keys = WalletKeys::from_spending_key(SpendingKey::from_bytes([84; 32])).unwrap();
        let other = WalletKeys::from_spending_key(SpendingKey::from_bytes([85; 32])).unwrap();
        assert!(ScanKeys::new(&keys, 2, 1).is_err());
        assert!(ScanKeys::new(&keys, 0, MAX_SCAN_ADDRESSES + 1).is_err());
        assert!(ScanKeys::new(&keys, 0, u64::MAX).is_err());
        let empty = ScanKeys::new(&keys, u64::MAX, u64::MAX).unwrap();
        assert_eq!(empty.candidate_count(), 0);
        let scan = ScanKeys::new(&keys, 42, 44).unwrap();
        assert_eq!(
            (scan.start(), scan.end(), scan.candidate_count()),
            (42, 44, 2)
        );
        assert!(scan.check_wallet(&keys).is_ok());
        assert!(matches!(scan.check_wallet(&other), Err(Error::WrongWallet)));
        assert_eq!(format!("{scan:?}"), "ScanKeys(<redacted>)");
    }

    #[test]
    fn every_candidate_runs_and_birthdays_only_mask_selection() {
        use crypto::encryption::EncryptionSecretKey;
        use protocol::amount::RawCoin;
        use protocol::encryption::encrypt_note;
        use protocol::note::{RandomSeed, Rho};

        let mut rng = ChaCha20Rng::seed_from_u64(193);
        let keys = WalletKeys::from_spending_key(SpendingKey::random(&mut rng)).unwrap();
        let address = keys.default_address().unwrap();
        let prepared =
            PreparedIvk::new(keys.incoming_viewing_key(), *address.diversifier()).unwrap();
        let (receiver_key, _): (EncryptionSecretKey, _) = keys
            .full_viewing_key()
            .receiver_key_for_diversifier(address.diversifier());
        let rho = Rho::from_nullifier(&protocol::nullifier::Nullifier::from_base(
            &crypto::pallas::Base::from(37u64),
        ))
        .unwrap();
        let fallback_note = Note::new(
            *address.diversifier(),
            *address.pk_d(),
            RawCoin::ZERO,
            Rho::from_nullifier(&protocol::nullifier::Nullifier::from_base(
                &crypto::pallas::Base::from(0u64),
            ))
            .unwrap(),
            RandomSeed::from_bytes([0; 32]),
        )
        .unwrap();
        let fallback = MaskedNote::new_fallback(fallback_note);
        let fixtures = [11, 22, 33].map(|value| {
            let note = Note::new(
                *address.diversifier(),
                *address.pk_d(),
                RawCoin::from_raw(value).unwrap(),
                rho,
                RandomSeed::random(&mut rng),
            )
            .unwrap();
            let encrypted = encrypt_note(&note, address.encryption_key(), &mut rng).unwrap();
            (encrypted, note.commitment())
        });
        let mut scan = ScanKeys::new(&keys, 0, 3).unwrap();
        scan.set_birthdays(&[5, 8, 100]);

        for (height, expected_value) in [(0, 0), (7, 11), (8, 22), (100, 33)] {
            let mut calls = 0;
            let selected = scan.trial_decrypt(height, &fallback, |_, _| {
                // Synthetic valid results isolate aggregation from key matching.
                let (encrypted, cmx) = &fixtures[calls];
                calls += 1;
                prepared.trial_decrypt_note(&receiver_key, encrypted, rho, cmx)
            });
            assert_eq!(calls, scan.candidate_count());
            let nullifier = selected.nullifier(keys.nullifier_key());
            let (note, valid) = selected.into_parts();
            assert_eq!(bool::from(valid), expected_value != 0);
            assert_eq!(note.value().raw(), expected_value);
            assert_eq!(nullifier, note.nullifier(keys.nullifier_key()));
        }

        let mut calls = 0;
        let rejected = scan.trial_decrypt(100, &fallback, |_, _| {
            calls += 1;
            fallback.clone()
        });
        assert_eq!(calls, scan.candidate_count());
        assert!(!bool::from(rejected.into_parts().1));

        let empty = ScanKeys::new(&keys, 0, 0).unwrap();
        let selected = empty.trial_decrypt(100, &fallback, |_, _| {
            panic!("an empty context must not invoke the trial callback")
        });
        let (note, valid) = selected.into_parts();
        assert!(!bool::from(valid));
        assert_eq!(note.value(), RawCoin::ZERO);
    }
}
