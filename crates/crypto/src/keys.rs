//! The spending key hierarchy and diversified addresses.
//!
//! ```text
//! SpendingKey (32 random bytes)
//!   ├─ SpendAuthKey        ask   scalar   PRF_expand(sk, [ASK_TAG])
//!   ├─ NullifierKey         nk    base     PRF_expand(sk, [NK_TAG])
//!   ├─ ReceivingKey        encryption_seed      PRF_expand(sk, [ENCRYPTION_TAG])
//!   │    └─ Pallas encryption (ek, dk)
//!   └─ CommitIvkRandomness  rivk  base     PRF_expand(sk, [RIVK_TAG])
//!
//! SpendValidatingKey ak = [ask] G_spend        (`RedPallas` basepoint)
//! FullViewingKey    = (ak, nk, rivk)
//! IncomingViewingKey ivk = H_ivk(ak, nk, rivk)
//! DiversifiedEncryptionPublicKey pk_d = [ivk] g_d,   g_d = HashToCurve(d)
//! ```
//!
//! The independent receiving branch contains no spend or nullifier key.
//! Protocol addresses bind Pallas diversified ownership keys. Their separate
//! Pallas encryption keys derive from full viewing key material, a diversifier, and
//! optionally a chain ID; Pallas encryption protects note encryption only. The root
//! receiving branch is an independent encryption capability, not a protocol
//! address or spending authority.
//!
//! Secret key material is zeroized on drop; public keys need no erasure.

use ff::{Field, PrimeField};
use pasta_curves::pallas;
use rand_core::{CryptoRng, RngCore};
use reddsa::orchard::SpendAuth;
use reddsa::{SigningKey, VerificationKey};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::curve::{base_to_scalar, diversified_base, extract_x, is_identity};
use crate::diversifier::DiversifierKey;
use crate::encoding::{
    base_from_bytes, base_to_bytes, point_from_bytes, point_to_bytes, Encoded, ENCODED_LEN,
};
use crate::encryption::{EncryptionPublicKey, EncryptionSecretKey, ENCRYPTION_SEED_LEN};
use crate::hash::{
    blake2b_short, prf_expand, wide_to_base, wide_to_scalar, DK, DK_V2, ENCRYPTION_ADDRESS_SEED,
    ENCRYPTION_ADDRESS_SEED_V2,
};
use crate::poseidon::ivk as poseidon_ivk;
use crate::secret::{SecretBase, SecretScalar};
use crate::{Error, Result};

/// Byte length of a spending key.
pub const SPENDING_KEY_LEN: usize = 32;
/// Byte length of a diversifier.
pub const DIVERSIFIER_LEN: usize = 11;

/// `PRF^expand` tag for the spend authorizing key.
const ASK_TAG: u8 = 0x06;
/// `PRF^expand` tag for the nullifier key.
const NK_TAG: u8 = 0x07;
/// `PRF^expand` tag for the ivk commitment randomness.
const RIVK_TAG: u8 = 0x08;
/// `PRF^expand` tag for the Pallas encryption seed.
const ENCRYPTION_TAG: u8 = 0x0A;

const _: () = assert!(ENCRYPTION_SEED_LEN == crate::hash::WIDE_OUTPUT_LEN);
/// The root secret. Everything else is derived from it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SpendingKey([u8; SPENDING_KEY_LEN]);

impl SpendingKey {
    /// Samples a fresh spending key.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut key = Self([0u8; SPENDING_KEY_LEN]);
        rng.fill_bytes(&mut key.0);
        key
    }

    /// Wraps raw bytes as a spending key.
    pub fn from_bytes(bytes: [u8; SPENDING_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw bytes, for encrypted storage.
    pub fn to_bytes(&self) -> [u8; SPENDING_KEY_LEN] {
        self.0
    }

    fn expand(&self, tag: u8) -> Zeroizing<[u8; crate::hash::WIDE_OUTPUT_LEN]> {
        Zeroizing::new(prf_expand(&self.0, &[tag]))
    }
}

impl ConstantTimeEq for SpendingKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl core::fmt::Debug for SpendingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SpendingKey(<redacted>)")
    }
}

/// `ask`: the scalar that authorizes spends. Never zero.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct SpendAuthKey(SecretScalar);

/// Compatibility name for [`SpendAuthKey`].
pub type SpendAuthorizingKey = SpendAuthKey;

impl SpendAuthKey {
    /// Derives `ask` from the spending key.
    ///
    /// # Errors
    /// Returns [`Error::DegenerateKey`] if the derived scalar is zero.
    pub fn derive(sk: &SpendingKey) -> Result<Self> {
        let ask = Zeroizing::new(SecretScalar::new(wide_to_scalar(&sk.expand(ASK_TAG))));
        if bool::from(ask.expose().is_zero()) {
            return Err(Error::DegenerateKey);
        }
        Ok(Self(*ask))
    }

    /// The public validating key `ak = [ask] G_spend`.
    pub fn validating_key(&self) -> SpendValidatingKey {
        SpendValidatingKey(VerificationKey::from(&self.signing_key()))
    }

    /// The inner scalar, for randomization.
    pub(crate) fn expose(&self) -> pallas::Scalar {
        self.0.expose()
    }

    /// The `reddsa` signing key for `ask`.
    ///
    /// `ask` is non-zero and canonical by construction, so conversion
    /// cannot fail; the fallback is unreachable and covered by tests.
    fn signing_key(&self) -> SigningKey<SpendAuth> {
        signing_key_from_scalar(&self.expose()).unwrap_or_else(|_| SigningKey::new(ZeroRng))
    }
}

/// Builds a `reddsa` signing key from a scalar.
///
/// # Errors
/// Returns [`Error::DegenerateKey`] for the zero scalar.
pub(crate) fn signing_key_from_scalar(scalar: &pallas::Scalar) -> Result<SigningKey<SpendAuth>> {
    // `reddsa` accepts the zero scalar; we do not, since its key is the identity.
    if bool::from(scalar.is_zero()) {
        return Err(Error::DegenerateKey);
    }
    let encoded = Zeroizing::new(scalar.to_repr());
    SigningKey::try_from(*encoded).map_err(|_| Error::DegenerateKey)
}

/// An independent receiving capability: a secret Pallas encryption seed and its key pair.
///
/// The seed is derived under its own PRF tag and never contains the spending
/// root, spend authorizing key, or nullifier key. Only the public encapsulation
/// key and the receiving capability can be borrowed.
/// These API boundaries prevent accidental use as a spending root; resisting
/// recovery of the root or sibling keys relies on the PRF's security.
///
/// ```
/// use crypto::keys::{NullifierKey, ReceivingKey, SpendAuthKey, SpendingKey};
///
/// let spending = SpendingKey::from_bytes([42; 32]);
/// let ask = SpendAuthKey::derive(&spending)?;
/// let nk = NullifierKey::derive(&spending);
/// let receiving = ReceivingKey::derive(&spending);
/// let public_key = receiving.public_key();
/// let decapsulation_key = receiving.secret_key();
/// # let _ = (ask, nk, public_key, decapsulation_key);
/// # Ok::<(), crypto::Error>(())
/// ```
///
/// A decapsulation key cannot be used to derive spend authority:
///
/// ```compile_fail
/// use crypto::keys::{NullifierKey, ReceivingKey, SpendAuthKey, SpendingKey};
///
/// let spending = SpendingKey::from_bytes([42; 32]);
/// let receiving = ReceivingKey::derive(&spending);
/// let ask = SpendAuthKey::derive(receiving.secret_key());
/// ```
///
/// It cannot be used to derive the nullifier key either:
///
/// ```compile_fail
/// use crypto::keys::{NullifierKey, ReceivingKey, SpendAuthKey, SpendingKey};
///
/// let spending = SpendingKey::from_bytes([42; 32]);
/// let receiving = ReceivingKey::derive(&spending);
/// let nk = NullifierKey::derive(receiving.secret_key());
/// ```
#[derive(ZeroizeOnDrop)]
pub struct ReceivingKey {
    encryption_seed: Zeroizing<[u8; ENCRYPTION_SEED_LEN]>,
    #[zeroize(skip)]
    ek: EncryptionPublicKey,
    dk: EncryptionSecretKey,
}

impl ReceivingKey {
    /// Derives the independent Pallas encryption receiving key pair.
    pub fn derive(sk: &SpendingKey) -> Self {
        let encryption_seed = sk.expand(ENCRYPTION_TAG);
        let (dk, ek) = EncryptionSecretKey::from_seed(&encryption_seed);
        Self {
            encryption_seed,
            ek,
            dk,
        }
    }

    /// The public encapsulation key, suitable for sharing with senders.
    pub fn public_key(&self) -> &EncryptionPublicKey {
        &self.ek
    }

    /// The secret decapsulation capability, which grants no spend authority.
    pub fn secret_key(&self) -> &EncryptionSecretKey {
        &self.dk
    }
}

impl core::fmt::Debug for ReceivingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReceivingKey(<redacted>)")
    }
}

/// An RNG that yields zeros, used only for an unreachable fallback.
struct ZeroRng;

impl RngCore for ZeroRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        dest.fill(0);
        Ok(())
    }
}

impl CryptoRng for ZeroRng {}

/// `ak`: the public counterpart of `ask`, a `RedPallas` verification key.
#[derive(Clone, Debug, PartialEq)]
pub struct SpendValidatingKey(VerificationKey<SpendAuth>);

impl Eq for SpendValidatingKey {}

impl SpendValidatingKey {
    /// Compressed encoding.
    pub fn to_bytes(&self) -> Encoded {
        self.0.into()
    }

    /// Decodes a compressed point.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPoint`] on a non-canonical encoding.
    pub fn from_bytes(bytes: &Encoded) -> Result<Self> {
        VerificationKey::try_from(*bytes)
            .map(Self)
            .map_err(|_| Error::InvalidPoint)
    }

    /// The inner verification key.
    pub(crate) fn inner(&self) -> &VerificationKey<SpendAuth> {
        &self.0
    }

    /// The point `ak`.
    ///
    /// # Errors
    /// Cannot fail for a key built by this type.
    pub fn to_point(&self) -> Result<pallas::Point> {
        point_from_bytes(&self.to_bytes())
    }

    /// The x-coordinate of `ak`, an input to the ivk derivation.
    ///
    /// # Errors
    /// Cannot fail for a key built by this type.
    pub fn x(&self) -> Result<pallas::Base> {
        self.to_point().map(|p| extract_x(&p))
    }
}

/// `nk`: the key that makes nullifiers unlinkable to note commitments.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct NullifierKey(SecretBase);

impl NullifierKey {
    /// Derives `nk` from the spending key.
    pub fn derive(sk: &SpendingKey) -> Self {
        Self(SecretBase::new(wide_to_base(&sk.expand(NK_TAG))))
    }

    /// The inner field element, for nullifier derivation.
    pub fn expose(&self) -> pallas::Base {
        self.0.expose()
    }

    /// The canonical field encoding.
    pub fn to_bytes(&self) -> Encoded {
        base_to_bytes(&self.0.expose())
    }

    /// Parses the canonical field encoding.
    ///
    /// # Errors
    /// Fails on a non-canonical encoding.
    pub fn from_bytes(bytes: &Encoded) -> Result<Self> {
        Ok(Self(SecretBase::new(base_from_bytes(bytes)?)))
    }
}

/// `rivk`: randomness for the ivk commitment.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct CommitIvkRandomness(SecretBase);

impl CommitIvkRandomness {
    /// Derives `rivk` from the spending key.
    pub fn derive(sk: &SpendingKey) -> Self {
        Self(SecretBase::new(wide_to_base(&sk.expand(RIVK_TAG))))
    }

    /// The inner field element, for the circuit witness.
    pub fn expose(&self) -> pallas::Base {
        self.0.expose()
    }

    /// The canonical field encoding.
    pub fn to_bytes(&self) -> Encoded {
        base_to_bytes(&self.0.expose())
    }

    /// Parses the canonical field encoding.
    ///
    /// # Errors
    /// Fails on a non-canonical encoding.
    pub fn from_bytes(bytes: &Encoded) -> Result<Self> {
        Ok(Self(SecretBase::new(base_from_bytes(bytes)?)))
    }
}

/// Byte length of a serialized full viewing key: `ak || nk || rivk`.
pub const FULL_VIEWING_KEY_LEN: usize = 3 * ENCODED_LEN;

/// The full viewing key: detects incoming notes and tracks spends, cannot spend.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct FullViewingKey {
    #[zeroize(skip)]
    ak: SpendValidatingKey,
    nk: NullifierKey,
    rivk: CommitIvkRandomness,
}

impl FullViewingKey {
    /// Derives the full viewing key from the spending key.
    ///
    /// # Errors
    /// Propagates [`Error::DegenerateKey`] from `ask` derivation.
    pub fn derive(sk: &SpendingKey) -> Result<Self> {
        Ok(Self {
            ak: SpendAuthorizingKey::derive(sk)?.validating_key(),
            nk: NullifierKey::derive(sk),
            rivk: CommitIvkRandomness::derive(sk),
        })
    }

    /// Assembles a key from its parts, as parsed from an export.
    pub fn from_parts(ak: SpendValidatingKey, nk: NullifierKey, rivk: CommitIvkRandomness) -> Self {
        Self { ak, nk, rivk }
    }

    /// The canonical encoding `ak || nk || rivk`.
    pub fn to_bytes(&self) -> [u8; FULL_VIEWING_KEY_LEN] {
        let mut out = [0u8; FULL_VIEWING_KEY_LEN];
        let [rivk, ak, nk] = self.viewing_key_material();
        for (slot, part) in out.chunks_exact_mut(ENCODED_LEN).zip([ak, nk, rivk]) {
            slot.copy_from_slice(&part);
        }
        out
    }

    /// Parses the canonical encoding.
    ///
    /// # Errors
    /// Fails if any part is not a canonical key or field element.
    pub fn from_bytes(bytes: &[u8; FULL_VIEWING_KEY_LEN]) -> Result<Self> {
        let mut parts = bytes.chunks_exact(ENCODED_LEN).map(|chunk| {
            let mut part = [0u8; ENCODED_LEN];
            part.copy_from_slice(chunk);
            part
        });
        let (Some(ak), Some(nk), Some(rivk)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Error::InvalidDerivation("full viewing key length"));
        };
        Ok(Self::from_parts(
            SpendValidatingKey::from_bytes(&ak)?,
            NullifierKey::from_bytes(&nk)?,
            CommitIvkRandomness::from_bytes(&rivk)?,
        ))
    }

    /// The spend validating key.
    pub fn ak(&self) -> &SpendValidatingKey {
        &self.ak
    }

    /// The nullifier key.
    pub fn nk(&self) -> &NullifierKey {
        &self.nk
    }

    /// The ivk commitment randomness.
    pub fn rivk(&self) -> &CommitIvkRandomness {
        &self.rivk
    }

    /// The Pallas encryption key pair for one address diversifier.
    ///
    /// Different diversifiers use separate encapsulation keys, so the public
    /// key does not link different addresses. The full viewing key can derive
    /// these keys again after recovery; the diversifier alone cannot.
    pub fn receiver_key_for_diversifier(
        &self,
        diversifier: &Diversifier,
    ) -> (EncryptionSecretKey, EncryptionPublicKey) {
        let mut material = self.viewing_key_material();
        let [rivk, ak, nk] = &material;
        let mut key = blake2b_short(
            ENCRYPTION_ADDRESS_SEED,
            &[rivk, ak, nk, diversifier.as_bytes()],
        );
        let mut seed = prf_expand(&key, &[ENCRYPTION_TAG]);
        let pair = EncryptionSecretKey::from_seed(&seed);
        material.zeroize();
        key.zeroize();
        seed.zeroize();
        pair
    }

    /// The Pallas encryption key pair for an address isolated to one chain and key scheme.
    ///
    /// The chain identifier is normally the chain's genesis hash. This
    /// versioned derivation keeps the same diversifier and Pallas transmission
    /// key while separating the Pallas encryption keys across chains.
    pub fn receiver_key_for_diversifier_on_chain(
        &self,
        diversifier: &Diversifier,
        chain_id: &[u8; 32],
    ) -> (EncryptionSecretKey, EncryptionPublicKey) {
        const SCHEME_VERSION: [u8; 1] = [1];

        let mut material = self.viewing_key_material();
        let [rivk, ak, nk] = &material;
        let mut key = blake2b_short(
            ENCRYPTION_ADDRESS_SEED_V2,
            &[
                &SCHEME_VERSION,
                chain_id,
                rivk,
                ak,
                nk,
                diversifier.as_bytes(),
            ],
        );
        let mut seed = prf_expand(&key, &[ENCRYPTION_TAG]);
        let pair = EncryptionSecretKey::from_seed(&seed);
        material.zeroize();
        key.zeroize();
        seed.zeroize();
        pair
    }

    /// Derives the diversifier key, which maps indices to diversifiers.
    pub fn diversifier_key(&self) -> DiversifierKey {
        let material = Zeroizing::new(self.viewing_key_material());
        let [rivk, ak, nk] = &*material;
        let key = Zeroizing::new(blake2b_short(DK, &[rivk, ak, nk]));
        DiversifierKey::from_bytes(*key)
    }

    /// Derives the version-2 diversifier key scoped to one chain.
    pub fn diversifier_key_on_chain(&self, chain_id: &[u8; 32]) -> DiversifierKey {
        const SCHEME_VERSION: [u8; 1] = [1];

        let mut material = self.viewing_key_material();
        let [rivk, ak, nk] = &material;
        let mut key = blake2b_short(DK_V2, &[&SCHEME_VERSION, chain_id, rivk, ak, nk]);
        let result = DiversifierKey::from_bytes(key);
        material.zeroize();
        key.zeroize();
        result
    }

    /// The inputs shared by every key derived from the full viewing key.
    fn viewing_key_material(&self) -> [Encoded; 3] {
        [self.rivk.to_bytes(), self.ak.to_bytes(), self.nk.to_bytes()]
    }

    /// Derives the incoming viewing key, `Poseidon(ak.x, nk, rivk) mod r`,
    /// exactly as the circuit recomputes it.
    ///
    /// # Errors
    /// Returns [`Error::DegenerateKey`] if the derived scalar is zero.
    pub fn incoming_viewing_key(&self) -> Result<IncomingViewingKey> {
        let ivk = base_to_scalar(&poseidon_ivk(
            &self.ak.x()?,
            &self.nk.expose(),
            &self.rivk.expose(),
        ));
        if bool::from(ivk.is_zero()) {
            return Err(Error::DegenerateKey);
        }
        Ok(IncomingViewingKey(SecretScalar::new(ivk)))
    }
}

/// `ivk`: detects and decrypts incoming notes. Never zero.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct IncomingViewingKey(SecretScalar);

impl IncomingViewingKey {
    /// The diversified transmission key `pk_d = [ivk] g_d`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidDiversifier`] if `g_d` is the identity.
    #[allow(clippy::arithmetic_side_effects)] // group arithmetic is modular
    pub fn transmission_key(&self, d: &Diversifier) -> Result<DiversifiedEncryptionPublicKey> {
        let g_d = d.base()?;
        Ok(DiversifiedEncryptionPublicKey(g_d * self.0.expose()))
    }

    /// Constant-time equality, for wallets comparing keys.
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }

    /// The inner scalar, for key agreement.
    pub(crate) fn expose(&self) -> pallas::Scalar {
        self.0.expose()
    }
}

/// An 11-byte diversifier selecting one of a key's many addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Diversifier([u8; DIVERSIFIER_LEN]);

impl Diversifier {
    /// Wraps raw bytes. Validity is checked by [`Self::base`].
    pub fn from_bytes(bytes: [u8; DIVERSIFIER_LEN]) -> Self {
        Self(bytes)
    }

    /// Samples a random diversifier.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut bytes = [0u8; DIVERSIFIER_LEN];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; DIVERSIFIER_LEN] {
        &self.0
    }

    /// The diversified base `g_d`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidDiversifier`] if the base is the identity.
    pub fn base(&self) -> Result<pallas::Point> {
        let g_d = diversified_base(&self.0);
        if is_identity(&g_d) {
            return Err(Error::InvalidDiversifier);
        }
        Ok(g_d)
    }
}

/// `pk_d`: the public key part of a payment address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiversifiedEncryptionPublicKey(pallas::Point);

impl ConditionallySelectable for DiversifiedEncryptionPublicKey {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(pallas::Point::conditional_select(&a.0, &b.0, choice))
    }
}

impl DiversifiedEncryptionPublicKey {
    /// Compressed encoding.
    pub fn to_bytes(&self) -> Encoded {
        point_to_bytes(&self.0)
    }

    /// Decodes a compressed point.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPoint`] on a non-canonical encoding and
    /// [`Error::DegenerateKey`] for the identity.
    pub fn from_bytes(bytes: &Encoded) -> Result<Self> {
        let point = crate::encoding::point_from_bytes(bytes)?;
        if is_identity(&point) {
            return Err(Error::DegenerateKey);
        }
        Ok(Self(point))
    }

    /// The inner point.
    pub fn as_point(&self) -> &pallas::Point {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use group::Group;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    fn sk(seed: u64) -> SpendingKey {
        SpendingKey::random(&mut ChaCha20Rng::seed_from_u64(seed))
    }

    #[test]
    fn spending_key_roundtrips_bytes() {
        let key = sk(1);
        assert!(bool::from(
            SpendingKey::from_bytes(key.to_bytes()).ct_eq(&key)
        ));
    }

    #[test]
    fn spending_key_debug_is_redacted() {
        assert_eq!(format!("{:?}", sk(1)), "SpendingKey(<redacted>)");
    }

    #[test]
    fn derivation_is_deterministic() {
        let (a, b) = (
            FullViewingKey::derive(&sk(2)).unwrap(),
            FullViewingKey::derive(&sk(2)).unwrap(),
        );
        assert_eq!(a.ak(), b.ak());
        assert!(bool::from(
            a.incoming_viewing_key()
                .unwrap()
                .ct_eq(&b.incoming_viewing_key().unwrap())
        ));
    }

    #[test]
    fn different_spending_keys_give_different_keys() {
        let (a, b) = (
            FullViewingKey::derive(&sk(3)).unwrap(),
            FullViewingKey::derive(&sk(4)).unwrap(),
        );
        assert_ne!(a.ak(), b.ak());
        assert_ne!(a.nk().expose(), b.nk().expose());
    }

    #[test]
    fn sub_keys_are_independent() {
        // ask, nk and rivk come from different PRF tags, so their bytes differ.
        let key = sk(5);
        let nk = NullifierKey::derive(&key).to_bytes();
        let rivk = CommitIvkRandomness::derive(&key).to_bytes();
        assert_ne!(nk, rivk);
    }

    #[test]
    fn independent_root_branches_have_pinned_vectors() {
        // Independently computed with Python hashlib.blake2b(root || tag,
        // digest_size=64, person=b"ExpandSeed______"), then reduced modulo
        // the appropriate Pallas field for ask and nk. Synthetic root only.
        let key = SpendingKey::from_bytes([42; SPENDING_KEY_LEN]);
        let ask = SpendAuthKey::derive(&key).unwrap();
        let nk = NullifierKey::derive(&key);
        let receiving = ReceivingKey::derive(&key);
        assert_eq!(
            crate::encoding::to_hex(&ask.expose().to_repr()),
            "dda8a4a1fda16a301c10d897eff3f2fc8a632ba34937dbca3d8ca7051381d234"
        );
        assert_eq!(
            crate::encoding::to_hex(&nk.to_bytes()),
            "e5bb4b087739536cab49d2ce00508c8c41c032fff5cbb167ec72d5398d1cff03"
        );
        assert_eq!(
            crate::encoding::to_hex(receiving.encryption_seed.as_ref()),
            concat!(
                "0a01fa48e0b81d6e4fa6d744c12348e6f567c35812fd5e3449af78543c70d3c2",
                "55164279edff4078bc6c16bf23c20942d0f2dd08e2362d6492dcdc0423d78a37"
            )
        );
        assert_ne!(*key.expand(ASK_TAG), *key.expand(NK_TAG));
        assert_ne!(*key.expand(ASK_TAG), *receiving.encryption_seed);
        assert_ne!(*key.expand(NK_TAG), *receiving.encryption_seed);
    }

    #[test]
    fn root_branches_are_deterministic_and_change_with_the_root() {
        let first = SpendingKey::from_bytes([42; SPENDING_KEY_LEN]);
        let same = SpendingKey::from_bytes([42; SPENDING_KEY_LEN]);
        let other = SpendingKey::from_bytes([43; SPENDING_KEY_LEN]);
        let ask = SpendAuthKey::derive(&first).unwrap();
        let nk = NullifierKey::derive(&first);
        let receiving = ReceivingKey::derive(&first);
        let same_receiving = ReceivingKey::derive(&same);
        let other_receiving = ReceivingKey::derive(&other);
        assert_eq!(ask.expose(), SpendAuthKey::derive(&same).unwrap().expose());
        assert_eq!(nk.to_bytes(), NullifierKey::derive(&same).to_bytes());
        assert_eq!(*receiving.encryption_seed, *same_receiving.encryption_seed);
        assert_eq!(receiving.public_key(), same_receiving.public_key());
        assert_ne!(ask.expose(), SpendAuthKey::derive(&other).unwrap().expose());
        assert_ne!(nk.to_bytes(), NullifierKey::derive(&other).to_bytes());
        assert_ne!(*receiving.encryption_seed, *other_receiving.encryption_seed);
        assert_ne!(receiving.public_key(), other_receiving.public_key());
    }

    #[test]
    fn receiving_key_matches_seed_only_keygen_and_decapsulates() {
        let receiving = ReceivingKey::derive(&SpendingKey::from_bytes([42; SPENDING_KEY_LEN]));
        let (seed_receiver, seed_public) =
            EncryptionSecretKey::from_seed(&receiving.encryption_seed);
        assert_eq!(receiving.public_key(), &seed_public);
        let (ciphertext, shared) = receiving
            .public_key()
            .encapsulate(&mut ChaCha20Rng::seed_from_u64(27))
            .unwrap();
        assert_eq!(
            receiving
                .secret_key()
                .decapsulate(&ciphertext)
                .unwrap()
                .as_bytes(),
            shared.as_bytes()
        );
        assert_eq!(
            seed_receiver.decapsulate(&ciphertext).unwrap().as_bytes(),
            shared.as_bytes()
        );
        let other = ReceivingKey::derive(&SpendingKey::from_bytes([43; SPENDING_KEY_LEN]));
        assert_ne!(
            other
                .secret_key()
                .decapsulate(&ciphertext)
                .unwrap()
                .as_bytes(),
            shared.as_bytes()
        );
    }

    #[test]
    fn root_and_derived_secrets_zeroize_and_redact_debug() {
        fn requires_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        requires_zeroize_on_drop::<SpendingKey>();
        requires_zeroize_on_drop::<SpendAuthKey>();
        requires_zeroize_on_drop::<NullifierKey>();
        requires_zeroize_on_drop::<ReceivingKey>();
        requires_zeroize_on_drop::<EncryptionSecretKey>();

        let mut root = SpendingKey::from_bytes([42; SPENDING_KEY_LEN]);
        let mut ask = SpendAuthKey::derive(&root).unwrap();
        let mut nk = NullifierKey::derive(&root);
        let mut receiving = ReceivingKey::derive(&root);
        for secret in [&ask as &dyn core::fmt::Debug, &nk, &receiving] {
            assert!(format!("{secret:?}").contains("<redacted>"));
        }
        assert_eq!(format!("{receiving:?}"), "ReceivingKey(<redacted>)");
        root.zeroize();
        ask.zeroize();
        nk.zeroize();
        receiving.encryption_seed.zeroize();
        assert_eq!(root.to_bytes(), [0; SPENDING_KEY_LEN]);
        assert_eq!(ask.expose(), pallas::Scalar::ZERO);
        assert_eq!(nk.expose(), pallas::Base::ZERO);
        assert_eq!(*receiving.encryption_seed, [0; ENCRYPTION_SEED_LEN]);
    }

    #[test]
    fn transmission_keys_differ_per_diversifier() {
        let ivk = FullViewingKey::derive(&sk(6))
            .unwrap()
            .incoming_viewing_key()
            .unwrap();
        let d1 = Diversifier::from_bytes([1; DIVERSIFIER_LEN]);
        let d2 = Diversifier::from_bytes([2; DIVERSIFIER_LEN]);
        assert_ne!(
            ivk.transmission_key(&d1).unwrap(),
            ivk.transmission_key(&d2).unwrap()
        );
    }

    #[test]
    fn transmission_keys_differ_per_ivk() {
        let d = Diversifier::random(&mut ChaCha20Rng::seed_from_u64(7));
        let a = FullViewingKey::derive(&sk(8))
            .unwrap()
            .incoming_viewing_key()
            .unwrap();
        let b = FullViewingKey::derive(&sk(9))
            .unwrap()
            .incoming_viewing_key()
            .unwrap();
        assert_ne!(
            a.transmission_key(&d).unwrap(),
            b.transmission_key(&d).unwrap()
        );
    }

    #[test]
    fn transmission_key_roundtrips_bytes() {
        let ivk = FullViewingKey::derive(&sk(10))
            .unwrap()
            .incoming_viewing_key()
            .unwrap();
        let pk_d = ivk
            .transmission_key(&Diversifier::from_bytes([0; DIVERSIFIER_LEN]))
            .unwrap();
        assert_eq!(
            DiversifiedEncryptionPublicKey::from_bytes(&pk_d.to_bytes()),
            Ok(pk_d)
        );
    }

    #[test]
    fn transmission_key_rejects_identity_and_garbage() {
        let identity = point_to_bytes(&pallas::Point::identity());
        assert_eq!(
            DiversifiedEncryptionPublicKey::from_bytes(&identity),
            Err(Error::DegenerateKey)
        );
        assert_eq!(
            DiversifiedEncryptionPublicKey::from_bytes(&[0xFF; 32]),
            Err(Error::InvalidPoint)
        );
    }

    #[test]
    fn diversifier_base_is_never_identity_for_samples() {
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        for _ in 0..16 {
            assert!(Diversifier::random(&mut rng).base().is_ok());
        }
    }

    #[test]
    fn validating_key_is_ask_times_spend_auth_base() {
        let ask = SpendAuthorizingKey::derive(&sk(12)).unwrap();
        let ak = ask.validating_key();
        assert_eq!(ak, FullViewingKey::derive(&sk(12)).unwrap().ak().clone());
        let expected = crate::curve::Generator::SpendAuth.point() * ask.expose();
        assert_eq!(ak.to_bytes(), point_to_bytes(&expected));
        assert_eq!(SpendValidatingKey::from_bytes(&ak.to_bytes()), Ok(ak));
    }

    #[test]
    fn validating_key_rejects_garbage() {
        assert_eq!(
            SpendValidatingKey::from_bytes(&[0xFF; 32]),
            Err(Error::InvalidPoint)
        );
    }

    #[test]
    fn signing_key_from_zero_scalar_is_rejected() {
        assert!(signing_key_from_scalar(&pallas::Scalar::ZERO).is_err());
        assert!(signing_key_from_scalar(&pallas::Scalar::ONE).is_ok());
    }

    #[test]
    fn diversified_receiver_keys_are_distinct_and_survive_viewing_key_export() {
        let fvk = FullViewingKey::derive(&sk(23)).unwrap();
        let again = FullViewingKey::from_bytes(&fvk.to_bytes()).unwrap();
        let other = FullViewingKey::derive(&sk(24)).unwrap();
        let d0 = Diversifier::from_bytes([0; DIVERSIFIER_LEN]);
        let d1 = Diversifier::from_bytes([1; DIVERSIFIER_LEN]);
        let a = fvk.receiver_key_for_diversifier(&d0).1;
        assert_eq!(a, again.receiver_key_for_diversifier(&d0).1);
        assert_ne!(a, fvk.receiver_key_for_diversifier(&d1).1);
        assert_ne!(a, other.receiver_key_for_diversifier(&d0).1);
    }

    #[test]
    fn chain_bound_receiver_key_has_a_pinned_v2_vector() {
        let fvk = FullViewingKey::derive(&sk(26)).unwrap();
        let diversifier = Diversifier::from_bytes([3; DIVERSIFIER_LEN]);
        let chain_id = [4; 32];
        let indexed = fvk
            .diversifier_key_on_chain(&chain_id)
            .diversifier(crate::diversifier::DiversifierIndex::from(3))
            .unwrap();
        assert_ne!(
            indexed,
            fvk.diversifier_key()
                .diversifier(crate::diversifier::DiversifierIndex::from(3))
                .unwrap()
        );
        assert_eq!(
            crate::encoding::to_hex(indexed.as_bytes()),
            "f78201e25a7127bc6e4bec"
        );
        let first = fvk
            .receiver_key_for_diversifier_on_chain(&diversifier, &chain_id)
            .1;
        let again = FullViewingKey::from_bytes(&fvk.to_bytes())
            .unwrap()
            .receiver_key_for_diversifier_on_chain(&diversifier, &chain_id)
            .1;
        let other_chain = fvk
            .receiver_key_for_diversifier_on_chain(&diversifier, &[5; 32])
            .1;
        assert_eq!(first, again);
        assert_ne!(first, other_chain);
        // Pinned Pallas receiving-key digest, independently reproduced from
        // the chain-bound seed derivation and Pallas scalar multiplication.
        assert_eq!(
            crate::encoding::to_hex(&blake2b_short(crate::hash::PIN, &[&first.to_bytes()])),
            "850ea7e1fbc2f368ab1677945492428b7fda2312bce0a91840d7cae7b9515a90"
        );
    }

    #[test]
    fn diversified_receiver_key_only_decapsulates_its_own_address() {
        let fvk = FullViewingKey::derive(&sk(25)).unwrap();
        let d0 = Diversifier::from_bytes([0; DIVERSIFIER_LEN]);
        let d1 = Diversifier::from_bytes([1; DIVERSIFIER_LEN]);
        let (receiver, public) = fvk.receiver_key_for_diversifier(&d0);
        let (other, _) = fvk.receiver_key_for_diversifier(&d1);
        let (ciphertext, shared) = public
            .encapsulate(&mut ChaCha20Rng::seed_from_u64(25))
            .unwrap();
        assert_eq!(
            receiver.decapsulate(&ciphertext).unwrap().as_bytes(),
            shared.as_bytes()
        );
        assert_ne!(
            other.decapsulate(&ciphertext).unwrap().as_bytes(),
            shared.as_bytes()
        );
    }

    #[test]
    fn full_viewing_keys_round_trip_and_reject_garbage() {
        let sk = SpendingKey::random(&mut ChaCha20Rng::seed_from_u64(9));
        let fvk = FullViewingKey::derive(&sk).unwrap();
        let bytes = fvk.to_bytes();
        let again = FullViewingKey::from_bytes(&bytes).unwrap();
        assert_eq!(again.to_bytes(), bytes);
        let ivk = fvk.incoming_viewing_key().unwrap();
        assert!(bool::from(
            again.incoming_viewing_key().unwrap().ct_eq(&ivk)
        ));
        assert!(FullViewingKey::from_bytes(&[0xff; FULL_VIEWING_KEY_LEN]).is_err());
    }
}
