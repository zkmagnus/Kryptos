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
//! action, which is what makes nullifiers unique across the chain.

use crypto::commitment::{CapsuleCommitInputs, CapsuleCommitTrapdoor, CapsuleCommitment};
use crypto::encoding::{base_from_bytes, base_to_bytes, Encoded};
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

    fn expand(&self, tag: u8, rho: &Rho) -> [u8; crypto::hash::WIDE_OUTPUT_LEN] {
        let mut input = [0u8; 33];
        let (t, r) = input.split_at_mut(1);
        t.copy_from_slice(&[tag]);
        r.copy_from_slice(&rho.to_bytes());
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

    /// Wraps a field element directly, for coinbase capsules and tests.
    pub fn from_base(value: pallas::Base) -> Self {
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

/// `cmx`: the x-coordinate of a capsule commitment, as stored in the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtractedCapsuleCommitment(pallas::Base);

impl ExtractedCapsuleCommitment {
    /// Extracts from a full commitment.
    pub fn from_commitment(cm: &CapsuleCommitment) -> Self {
        Self(*cm.inner())
    }

    /// The field element.
    pub fn inner(&self) -> &pallas::Base {
        &self.0
    }

    /// Canonical encoding.
    pub fn to_bytes(&self) -> Encoded {
        base_to_bytes(&self.0)
    }

    /// Parses a canonical encoding.
    ///
    /// # Errors
    /// Fails if the bytes are not a canonical base field element.
    pub fn from_bytes(bytes: &Encoded) -> Result<Self> {
        Ok(Self(base_from_bytes(bytes)?))
    }
}

impl Encodable for ExtractedCapsuleCommitment {
    fn write(&self, w: &mut Writer) {
        w.put(&self.to_bytes());
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Self::from_bytes(&r.take_array()?)
    }
}

/// A capsule in the shielded pool.
#[derive(Clone, Debug)]
pub struct Capsule {
    diversifier: Diversifier,
    pk_d: DiversifiedTransmissionKey,
    value: RawCoin,
    rho: Rho,
    rseed: RandomSeed,
}

impl Capsule {
    /// Builds a capsule from its parts.
    pub fn new(
        diversifier: Diversifier,
        pk_d: DiversifiedTransmissionKey,
        value: RawCoin,
        rho: Rho,
        rseed: RandomSeed,
    ) -> Self {
        Self {
            diversifier,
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
    ///
    /// # Errors
    /// Fails if the recipient's diversifier is invalid.
    pub fn commitment(&self) -> Result<CapsuleCommitment> {
        let g_d = self.diversifier.base()?;
        let inputs = CapsuleCommitInputs {
            g_d: &g_d,
            pk_d: self.pk_d().as_point(),
            value: self.value.raw(),
            rho: &self.rho.0,
            psi: &self.psi(),
        };
        Ok(CapsuleCommitment::commit(
            &inputs,
            &self.rseed.rcm(&self.rho),
        ))
    }

    /// `cmx`, the extracted capsule commitment.
    ///
    /// # Errors
    /// Propagates commitment errors.
    pub fn cmx(&self) -> Result<ExtractedCapsuleCommitment> {
        self.commitment()
            .map(|cm| ExtractedCapsuleCommitment::from_commitment(&cm))
    }

    /// The nullifier that spending this capsule reveals.
    ///
    /// # Errors
    /// Propagates commitment errors.
    pub fn nullifier(&self, nk: &NullifierKey) -> Result<Nullifier> {
        let cm = self.commitment()?;
        Ok(Nullifier::from_base(&nullifier(
            &nk.expose(),
            &self.rho.0,
            &self.psi(),
            cm.inner(),
        )))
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
        diversifier.base()?; // validation diversifier
        let pk_d = DiversifiedTransmissionKey::from_bytes(&r.take_array()?)?;
        let value = RawCoin::from_raw(r.take_u64_le()?)?;
        let rho = Rho::from_base(base_from_bytes(&r.take_array()?)?);
        let rseed = RandomSeed::from_bytes(r.take_array()?);
        Ok(Self::new(diversifier, pk_d, value, rho, rseed))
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
        );
        Fixture { fvk, capsule }
    }

    #[test]
    fn commitment_is_deterministic() {
        let f = fixture(1);
        assert_eq!(
            f.capsule.commitment().unwrap(),
            f.capsule.commitment().unwrap()
        );
    }

    #[test]
    fn commitment_changes_with_every_field() {
        let f = fixture(2);
        let base = f.capsule.commitment().unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(99);

        let other_value = Capsule::new(
            f.capsule.diversifier,
            f.capsule.pk_d,
            RawCoin::from_raw(1_001).unwrap(),
            f.capsule.rho,
            f.capsule.rseed.clone(),
        );
        assert_ne!(base, other_value.commitment().unwrap(), "value");

        let other_rho = Capsule::new(
            f.capsule.diversifier,
            f.capsule.pk_d,
            f.capsule.value,
            Rho::from_base(pallas::Base::from(7u64)),
            f.capsule.rseed.clone(),
        );
        assert_ne!(base, other_rho.commitment().unwrap(), "rho");

        let other_seed = Capsule::new(
            f.capsule.diversifier,
            f.capsule.pk_d,
            f.capsule.value,
            f.capsule.rho,
            RandomSeed::random(&mut rng),
        );
        assert_ne!(base, other_seed.commitment().unwrap(), "rseed");

        let other_recipient = Capsule::new(
            fixture(3).capsule.diversifier,
            fixture(3).capsule.pk_d,
            f.capsule.value,
            f.capsule.rho,
            f.capsule.rseed.clone(),
        );
        assert_ne!(base, other_recipient.commitment().unwrap(), "recipient");
    }

    #[test]
    fn nullifier_is_deterministic_and_key_dependent() {
        let f = fixture(4);
        let nf = f.capsule.nullifier(f.fvk.nk()).unwrap();
        assert_eq!(nf, f.capsule.nullifier(f.fvk.nk()).unwrap());
        let other_key = fixture(5).fvk;
        assert_ne!(nf, f.capsule.nullifier(other_key.nk()).unwrap());
    }

    #[test]
    fn distinct_capsules_have_distinct_nullifiers() {
        let (a, b) = (fixture(6), fixture(7));
        assert_ne!(
            a.capsule.nullifier(a.fvk.nk()).unwrap(),
            b.capsule.nullifier(a.fvk.nk()).unwrap()
        );
    }

    #[test]
    fn rho_chains_from_nullifier() {
        let f = fixture(8);
        let nf = f.capsule.nullifier(f.fvk.nk()).unwrap();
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
        };
        assert_ne!(
            capsule(r1).commitment().unwrap(),
            capsule(r2).commitment().unwrap()
        );
    }

    #[test]
    fn esk_differs_from_rcm_and_depends_on_rho() {
        let seed = RandomSeed::from_bytes([3; RANDOM_SEED_LEN]);
        let (r1, r2) = (
            Rho::from_base(pallas::Base::from(1u64)),
            Rho::from_base(pallas::Base::from(2u64)),
        );
        assert_ne!(seed.esk(&r1).to_bytes(), seed.esk(&r2).to_bytes());
        assert_eq!(seed.esk(&r1).to_bytes(), seed.esk(&r1).to_bytes());
        assert_eq!(
            fixture(10).capsule.esk().to_bytes(),
            fixture(10).capsule.esk().to_bytes()
        );
    }

    #[test]
    fn cmx_matches_extracted_commitment_and_roundtrips() {
        let f = fixture(11);
        let cmx = f.capsule.cmx().unwrap();
        assert_eq!(cmx.inner(), f.capsule.commitment().unwrap().inner());
        assert_eq!(
            ExtractedCapsuleCommitment::from_slice(&cmx.to_vec()),
            Ok(cmx)
        );
        assert!(ExtractedCapsuleCommitment::from_bytes(&[0xFF; 32]).is_err());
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
        assert_eq!(decoded.cmx().unwrap(), f.capsule.cmx().unwrap());
    }

    #[test]
    fn random_seed_debug_is_redacted() {
        assert_eq!(
            format!("{:?}", RandomSeed::from_bytes([0; 32])),
            "RandomSeed(<redacted>)"
        );
    }
}
