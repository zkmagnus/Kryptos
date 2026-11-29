//! Capsules: private value-bearing objects in the shielded pool.
//!
//! A capsule is `(d, pk_d, value, rho, rseed)`. From `rseed` and `rho` the
//! capsule derives its commitment trapdoor `rcm` and the nullifier nonce `psi`.
//!
//! ```text
//! cm  = Poseidon(g_d.x, g_d.y, pk_d.x, pk_d.y, value, rho, psi, rcm)
//! nf  = Poseidon(nk, rho, psi, cm)
//! ```
//!
//! `rho` of an output capsule is the nullifier of the capsule spent in the same
//! action, including the dummy spend in a coinbase action. Consensus rejects
//! repeated action nullifiers, so miners cannot reuse an output's `rho`.

use crypto::commitment::{CapsuleCommitInputs, CapsuleCommitTrapdoor, CapsuleCommitment};
use crypto::encoding::{base_from_bytes, base_to_bytes};
use crypto::encryption::EphemeralSecretKey;
use crypto::hash::{prf_expand, wide_to_base, wide_to_scalar};
use crypto::keys::{DiversifiedTransmissionKey, Diversifier, NullifierKey};
use crypto::pallas;
use crypto::poseidon::nullifier;
use ff::Field;
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::amount::RawCoin;
use crate::bytes::{Encodable, Reader, Writer};
use crate::nullifier::Nullifier;
use crate::Result;

/// `PRF^expand` tag deriving `esk` from the random seed.
const ESK_TAG: u8 = 0x04;
/// `PRF^expand` tag deriving `rcm` from the random seed.
const RCM_TAG: u8 = 0x05;
/// `PRF^expand` tag deriving `psi` from the random seed.
const PSI_TAG: u8 = 0x09;

/// Byte length of a random seed.
pub const RANDOM_SEED_LEN: usize = 32;

/// The 32-byte seed from which a capsule's randomness is derived.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RandomSeed([u8; RANDOM_SEED_LEN]);

impl RandomSeed {
    /// Samples a fresh seed.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut bytes = [0u8; RANDOM_SEED_LEN];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Wraps raw bytes, as recovered from a decrypted capsule plaintext.
    pub fn from_bytes(bytes: [u8; RANDOM_SEED_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw bytes, for the capsule plaintext.
    pub fn as_bytes(&self) -> &[u8; RANDOM_SEED_LEN] {
        &self.0
    }

    /// `esk`: the ephemeral secret used to encrypt this capsule.
    pub fn esk(&self, rho: &Rho) -> EphemeralSecretKey {
        EphemeralSecretKey::from_scalar(wide_to_scalar(&self.expand(ESK_TAG, rho)))
    }

    #[allow(clippy::indexing_slicing)] // Fixed positions in a 33-byte PRF input.
    fn expand(&self, tag: u8, rho: &Rho) -> [u8; crypto::hash::WIDE_OUTPUT_LEN] {
        let mut input = [0u8; 33];
        input[0] = tag;
        input[1..].copy_from_slice(&rho.to_bytes());
        prf_expand(&self.0, &input)
    }

    /// `rcm`: the capsule commitment trapdoor.
    pub fn rcm(&self, rho: &Rho) -> CapsuleCommitTrapdoor {
        CapsuleCommitTrapdoor::from_base(wide_to_base(&self.expand(RCM_TAG, rho)))
    }

    /// `psi`: the nullifier nonce.
    pub fn psi(&self, rho: &Rho) -> pallas::Base {
        wide_to_base(&self.expand(PSI_TAG, rho))
    }
}

impl core::fmt::Debug for RandomSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RandomSeed(<redacted>)")
    }
}

/// `rho`: the uniqueness nonce of a capsule, the nullifier of the capsule that
/// was spent to create it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rho(pallas::Base);

impl Rho {
    /// A capsule created by spending the capsule with nullifier `nf`.
    ///
    /// # Errors
    /// Cannot fail for a well-formed nullifier.
    pub fn from_nullifier(nf: &Nullifier) -> Result<Self> {
        nf.to_base().map(Self)
    }

    /// Wraps an already validated field element for decoding and masked trials.
    /// Real outputs, including coinbase outputs, use the action nullifier.
    pub(crate) fn from_base(value: pallas::Base) -> Self {
        Self(value)
    }

    /// A random `rho`, for dummy capsules that are never spent.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        Self(pallas::Base::random(rng))
    }

    /// Canonical encoding.
    pub fn to_bytes(&self) -> [u8; 32] {
        base_to_bytes(&self.0)
    }

    /// The field element.
    pub fn inner(&self) -> &pallas::Base {
        &self.0
    }
}

impl Encodable for CapsuleCommitment {
    fn write(&self, w: &mut Writer) {
        w.put(&self.to_bytes());
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self::from_bytes(&r.take_array()?)?)
    }
}

/// A capsule in the shielded pool.
///
/// The full encoding is for wallet persistence. Incoming payments must pass
/// the recipient and on-chain commitment checks in [`crate::encryption`].
#[derive(Clone)]
pub struct Capsule {
    diversifier: Diversifier,
    g_d: pallas::Point,
    pk_d: DiversifiedTransmissionKey,
    value: RawCoin,
    rho: Rho,
    rseed: RandomSeed,
}

impl Capsule {
    /// Builds a capsule from its parts.
    ///
    /// # Errors
    /// Fails if the diversifier maps to the identity.
    pub fn new(
        diversifier: Diversifier,
        pk_d: DiversifiedTransmissionKey,
        value: RawCoin,
        rho: Rho,
        rseed: RandomSeed,
    ) -> Result<Self> {
        let g_d = diversifier.base()?;
        Ok(Self::from_validated_parts(
            diversifier,
            g_d,
            pk_d,
            value,
            rho,
            rseed,
        ))
    }

    /// Uses the corresponding, already validated diversified base. Masked
    /// scanning supplies and selects both fields together without hashing again.
    pub(crate) fn from_validated_parts(
        diversifier: Diversifier,
        g_d: pallas::Point,
        pk_d: DiversifiedTransmissionKey,
        value: RawCoin,
        rho: Rho,
        rseed: RandomSeed,
    ) -> Self {
        Self {
            diversifier,
            g_d,
            pk_d,
            value,
            rho,
            rseed,
        }
    }

    /// The recipient address.
    pub fn diversifier(&self) -> &Diversifier {
        &self.diversifier
    }

    /// The validated diversified base, cached during construction.
    pub fn g_d(&self) -> &pallas::Point {
        &self.g_d
    }

    /// The diversified transmission key.
    pub fn pk_d(&self) -> &DiversifiedTransmissionKey {
        &self.pk_d
    }

    /// The value.
    pub fn value(&self) -> RawCoin {
        self.value
    }

    /// The uniqueness nonce.
    pub fn rho(&self) -> &Rho {
        &self.rho
    }

    /// The random seed.
    pub fn rseed(&self) -> &RandomSeed {
        &self.rseed
    }

    /// `psi`, derived from the seed and `rho`.
    pub fn psi(&self) -> pallas::Base {
        self.rseed.psi(&self.rho)
    }

    /// The ephemeral secret key used to encrypt this capsule.
    pub fn esk(&self) -> EphemeralSecretKey {
        self.rseed.esk(&self.rho)
    }

    /// The capsule commitment `cm`.
    pub fn commitment(&self) -> CapsuleCommitment {
        let inputs = CapsuleCommitInputs {
            g_d: &self.g_d,
            pk_d: self.pk_d().as_point(),
            value: self.value.raw(),
            rho: &self.rho.0,
            psi: &self.psi(),
        };
        CapsuleCommitment::commit(&inputs, &self.rseed.rcm(&self.rho))
    }

    /// The nullifier that spending this capsule reveals.
    pub fn nullifier(&self, nk: &NullifierKey) -> Nullifier {
        let cm = self.commitment();
        Nullifier::from_base(&nullifier(
            &nk.expose(),
            &self.rho.0,
            &self.psi(),
            cm.inner(),
        ))
    }
}

impl core::fmt::Debug for Capsule {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Capsule(<redacted>)")
    }
}

impl Encodable for Capsule {
    fn write(&self, w: &mut Writer) {
        w.put(self.diversifier.as_bytes())
            .put(&self.pk_d.to_bytes())
            .put_u64_le(self.value.raw())
            .put(&self.rho.to_bytes())
            .put(self.rseed.as_bytes());
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let diversifier = Diversifier::from_bytes(r.take_array()?);
        let pk_d = DiversifiedTransmissionKey::from_bytes(&r.take_array()?)?;
        let value = RawCoin::from_raw(r.take_u64_le()?)?;
        let rho = Rho::from_base(base_from_bytes(&r.take_array()?)?);
        let rseed = RandomSeed::from_bytes(r.take_array()?);
        Self::new(diversifier, pk_d, value, rho, rseed)
    }
}

#[cfg(test)]
mod tests {
    use crate::address::KryptosAddress as Address;
    use crate::amount::RawCoin;
    use crypto::keys::{Diversifier, FullViewingKey, SpendingKey};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    struct Fixture {
        fvk: FullViewingKey,
        capsule: Capsule,
    }

    fn fixture(seed: u64) -> Fixture {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let fvk = FullViewingKey::derive(&SpendingKey::random(&mut rng)).unwrap();
        let recipient = Address::derive(&fvk, Diversifier::random(&mut rng)).unwrap();
        let rho = Rho::from_base(pallas::Base::from(seed));
        let capsule = Capsule::new(
            *recipient.diversifier(),
            *recipient.pk_d(),
            RawCoin::from_raw(1_000).unwrap(),
            rho,
            RandomSeed::random(&mut rng),
        )
        .unwrap();
        Fixture { fvk, capsule }
    }

    #[test]
    fn commitment_is_deterministic() {
        let f = fixture(1);
        assert_eq!(f.capsule.commitment(), f.capsule.commitment());
    }

    #[test]
    fn commitment_changes_with_every_field() {
        let f = fixture(2);
        let base = f.capsule.commitment();
        let mut rng = ChaCha20Rng::seed_from_u64(99);

        let other_value = Capsule::new(
            f.capsule.diversifier,
            f.capsule.pk_d,
            RawCoin::from_raw(1_001).unwrap(),
            f.capsule.rho,
            f.capsule.rseed.clone(),
        )
        .unwrap();
        assert_ne!(base, other_value.commitment(), "value");

        let other_rho = Capsule::new(
            f.capsule.diversifier,
            f.capsule.pk_d,
            f.capsule.value,
            Rho::from_base(pallas::Base::from(7u64)),
            f.capsule.rseed.clone(),
        )
        .unwrap();
        assert_ne!(base, other_rho.commitment(), "rho");

        let other_seed = Capsule::new(
            f.capsule.diversifier,
            f.capsule.pk_d,
            f.capsule.value,
            f.capsule.rho,
            RandomSeed::random(&mut rng),
        )
        .unwrap();
        assert_ne!(base, other_seed.commitment(), "rseed");

        let other_recipient = Capsule::new(
            fixture(3).capsule.diversifier,
            fixture(3).capsule.pk_d,
            f.capsule.value,
            f.capsule.rho,
            f.capsule.rseed.clone(),
        )
        .unwrap();
        assert_ne!(base, other_recipient.commitment(), "recipient");
    }

    #[test]
    fn nullifier_is_deterministic_and_key_dependent() {
        let f = fixture(4);
        let nf = f.capsule.nullifier(f.fvk.nk());
        assert_eq!(nf, f.capsule.nullifier(f.fvk.nk()));
        let other_key = fixture(5).fvk;
        assert_ne!(nf, f.capsule.nullifier(other_key.nk()));
    }

    #[test]
    fn distinct_capsules_have_distinct_nullifiers() {
        let (a, b) = (fixture(6), fixture(7));
        assert_ne!(
            a.capsule.nullifier(a.fvk.nk()),
            b.capsule.nullifier(a.fvk.nk())
        );
    }

    #[test]
    fn rho_chains_from_nullifier() {
        let f = fixture(8);
        let nf = f.capsule.nullifier(f.fvk.nk());
        let rho = Rho::from_nullifier(&nf).unwrap();
        assert_eq!(rho.to_bytes(), nf.to_bytes());
    }

    #[test]
    fn rcm_and_psi_depend_on_rho() {
        let seed = RandomSeed::from_bytes([9; 32]);
        let (r1, r2) = (
            Rho::from_base(pallas::Base::from(1u64)),
            Rho::from_base(pallas::Base::from(2u64)),
        );
        assert_ne!(seed.psi(&r1), seed.psi(&r2));
        let capsule = |rho| {
            Capsule::new(
                fixture(9).capsule.diversifier,
                fixture(9).capsule.pk_d,
                RawCoin::ZERO,
                rho,
                RandomSeed::from_bytes([9; 32]),
            )
            .unwrap()
        };
        assert_ne!(capsule(r1).commitment(), capsule(r2).commitment());
    }

    #[test]
    fn esk_differs_from_rcm_and_depends_on_rho() {
        let seed = RandomSeed::from_bytes([3; RANDOM_SEED_LEN]);
        let (r1, r2) = (
            Rho::from_base(pallas::Base::from(1u64)),
            Rho::from_base(pallas::Base::from(2u64)),
        );
        assert_ne!(seed.expand(ESK_TAG, &r1), seed.expand(RCM_TAG, &r1));
        assert_ne!(seed.esk(&r1).to_bytes(), seed.esk(&r2).to_bytes());
        assert_eq!(seed.esk(&r1).to_bytes(), seed.esk(&r1).to_bytes());
        assert_eq!(
            fixture(10).capsule.esk().to_bytes(),
            fixture(10).capsule.esk().to_bytes()
        );
    }

    #[test]
    fn commitment_encoding_roundtrips_and_rejects_noncanonical_fields() {
        let f = fixture(11);
        let cm = f.capsule.commitment();
        assert_eq!(CapsuleCommitment::from_slice(&cm.to_vec()), Ok(cm));
        assert!(CapsuleCommitment::from_bytes(&[0xFF; 32]).is_err());
    }

    #[test]
    fn random_rho_differs_per_call() {
        let mut rng = ChaCha20Rng::seed_from_u64(12);
        assert_ne!(Rho::random(&mut rng), Rho::random(&mut rng));
    }

    #[test]
    fn capsule_encoding_roundtrips_and_preserves_the_commitment() {
        let f = fixture(13);
        let decoded = Capsule::from_slice(&f.capsule.to_vec()).unwrap();
        assert_eq!(decoded.diversifier(), f.capsule.diversifier());
        assert_eq!(decoded.pk_d(), f.capsule.pk_d());
        assert_eq!(decoded.value(), f.capsule.value());
        assert_eq!(decoded.rho(), f.capsule.rho());
        assert_eq!(decoded.g_d(), f.capsule.g_d());
        assert_eq!(*decoded.g_d(), decoded.diversifier().base().unwrap());
        assert_eq!(decoded.commitment(), f.capsule.commitment());
    }

    #[test]
    fn capsule_encoding_rejects_every_truncation_and_trailing_bytes() {
        let mut bytes = fixture(14).capsule.to_vec();
        for len in 0..bytes.len() {
            assert!(
                Capsule::from_slice(bytes.get(..len).unwrap()).is_err(),
                "length {len}"
            );
        }
        bytes.push(0);
        assert!(Capsule::from_slice(&bytes).is_err());
    }

    #[test]
    fn capsule_encoding_rejects_noncanonical_rho_and_invalid_recipient_keys() {
        let bytes = fixture(15).capsule.to_vec();
        let mut bad_rho = bytes.clone();
        bad_rho.get_mut(51..83).unwrap().fill(0xff);
        assert!(matches!(
            Capsule::from_slice(&bad_rho),
            Err(crate::Error::Crypto(crypto::Error::InvalidBase))
        ));

        // Pallas encodes the identity as all-zero bytes.
        let mut identity_key = bytes.clone();
        identity_key.get_mut(11..43).unwrap().fill(0);
        assert!(matches!(
            Capsule::from_slice(&identity_key),
            Err(crate::Error::Crypto(crypto::Error::DegenerateKey))
        ));

        let mut noncanonical_key = bytes;
        noncanonical_key.get_mut(11..43).unwrap().fill(0xff);
        assert!(Capsule::from_slice(&noncanonical_key).is_err());
    }

    #[test]
    fn capsule_encoding_accepts_the_full_u64_amount_range() {
        // RawCoin and the circuit deliberately support all u64 amounts.
        // There is no larger amount representable in this eight-byte field.
        let mut bytes = fixture(16).capsule.to_vec();
        bytes
            .get_mut(43..51)
            .unwrap()
            .copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(Capsule::from_slice(&bytes).unwrap().value(), RawCoin::MAX);
    }

    #[test]
    fn capsule_debug_redacts_all_fields() {
        assert_eq!(format!("{:?}", fixture(17).capsule), "Capsule(<redacted>)");
    }

    #[test]
    fn random_seed_debug_is_redacted() {
        assert_eq!(
            format!("{:?}", RandomSeed::from_bytes([0; 32])),
            "RandomSeed(<redacted>)"
        );
    }
}
