//! ML-KEM key agreement and authenticated encryption for capsules.
//!
//! ```text
//! sender:    (ct, shared) = ML-KEM-768.Encaps(ek)
//! receiver:  shared = ML-KEM-768.Decaps(dk, ct)
//! key        = BLAKE2b-256(shared || ct, personal = NoteEncKDF______)
//! enc_capsule   = ChaCha20-Poly1305(key, nonce = 0, capsule)
//! ```
//!
//! Each capsule uses fresh encapsulation randomness, so its AEAD key is used once.
//! Application-owned secret buffers are zeroized; dependency internals follow
//! their own erasure guarantees. Low-level Pallas agreement helpers remain
//! available for existing callers.

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ff::Field;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{
    Ciphertext, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, MlKem768Params,
};
use pasta_curves::pallas;
use rand_core::{CryptoRng, OsRng, RngCore};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::curve::is_identity;
use crate::encoding::{point_from_bytes, point_to_bytes, Encoded};
use crate::hash::{blake2b_short, CAPSULE_COMMITMENT_KDF, CAPSULE_KDF, SHORT_OUTPUT_LEN};
use crate::keys::{DiversifiedTransmissionKey, IncomingViewingKey};
use crate::secret::SecretScalar;
use crate::{Error, Result};

/// Byte length of an ML-KEM-768 encapsulation key.
pub const KEM_ENCAPSULATION_KEY_LEN: usize = 1184;
/// Byte length of the seed pair (`d || z`) used by deterministic ML-KEM keygen.
pub const KEM_SEED_LEN: usize = 64;
/// Byte length of an ML-KEM-768 ciphertext.
pub const KEM_CIPHERTEXT_LEN: usize = 1088;
/// Byte length of the ML-KEM shared secret.
pub const KEM_SHARED_SECRET_LEN: usize = 32;

/// Receiver's ML-KEM decapsulation key. It can read incoming capsules but
/// does not grant spend authority.
#[derive(Clone, ZeroizeOnDrop)]
pub struct ReceiverKey(ml_kem::kem::DecapsulationKey<MlKem768Params>);

/// Public ML-KEM encapsulation key placed in a payment address.
#[derive(Clone)]
pub struct TransmissionKey(ml_kem::kem::EncapsulationKey<MlKem768Params>);

/// Encapsulation sent to a receiver to establish a shared secret.
#[derive(Clone, PartialEq, Eq)]
pub struct KemCiphertext(Ciphertext<MlKem768>);

/// Shared secret established by ML-KEM.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KemSharedSecret([u8; KEM_SHARED_SECRET_LEN]);

impl ReceiverKey {
    /// Deterministically derives the ML-KEM-768 key pair from `d || z`.
    pub fn from_seed(seed: &[u8; KEM_SEED_LEN]) -> (Self, TransmissionKey) {
        let (d_bytes, z_bytes) = seed.split_at(KEM_SEED_LEN / 2);
        let mut d = ml_kem::B32::default();
        let mut z = ml_kem::B32::default();
        d.as_mut_slice().copy_from_slice(d_bytes);
        z.as_mut_slice().copy_from_slice(z_bytes);
        let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
        d.as_mut_slice().zeroize();
        z.as_mut_slice().zeroize();
        (Self(dk), TransmissionKey(ek))
    }

    /// Decapsulates an ML-KEM ciphertext.
    pub fn decapsulate(&self, ciphertext: &KemCiphertext) -> Result<KemSharedSecret> {
        let mut shared = self
            .0
            .decapsulate(&ciphertext.0)
            .map_err(|_| Error::DecryptionFailed)?;
        let mut bytes = Zeroizing::new([0u8; KEM_SHARED_SECRET_LEN]);
        bytes.copy_from_slice(shared.as_slice());
        shared.as_mut_slice().zeroize();
        Ok(KemSharedSecret(*bytes))
    }
}

impl TransmissionKey {
    /// Canonical FIPS 203 encoding of the encapsulation key.
    pub fn to_bytes(&self) -> [u8; KEM_ENCAPSULATION_KEY_LEN] {
        let encoded = self.0.as_bytes();
        let mut bytes = [0u8; KEM_ENCAPSULATION_KEY_LEN];
        bytes.copy_from_slice(encoded.as_slice());
        bytes
    }

    /// Parses an encapsulation key from its fixed-size FIPS 203 encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; KEM_ENCAPSULATION_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| Error::InvalidDerivation("ML-KEM encapsulation key length"))?;
        let key = ml_kem::kem::EncapsulationKey::<MlKem768Params>::from_bytes(bytes.into());
        // Decode-then-encode rejects coefficients outside FIPS 203's canonical
        // range: decoding reduces them, so their re-encoding differs.
        if key.as_bytes().as_slice() != bytes {
            return Err(Error::InvalidDerivation(
                "non-canonical ML-KEM encapsulation key",
            ));
        }
        Ok(Self(key))
    }

    /// Encapsulates a fresh shared secret to this key.
    pub fn encapsulate(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(KemCiphertext, KemSharedSecret)> {
        let (ciphertext, shared) = self.0.encapsulate(rng).map_err(|_| Error::DegenerateKey)?;
        Ok(wrap_encapsulation(ciphertext, shared))
    }

    /// Encapsulates using caller-supplied 32-byte randomness.
    ///
    /// `randomness` must be uniformly random and unique for this key. Reusing
    /// it repeats both the ML-KEM ciphertext and shared secret. This is intended
    /// for deterministic re-encapsulation from secret, high-entropy capsule data;
    /// callers must not pass public or low-entropy values.
    ///
    /// # Errors
    /// Fails if the underlying ML-KEM implementation rejects the input.
    pub fn encapsulate_deterministic(
        &self,
        randomness: &[u8; KEM_SHARED_SECRET_LEN],
    ) -> Result<(KemCiphertext, KemSharedSecret)> {
        let mut randomness = ml_kem::B32::try_from(randomness.as_slice())
            .map_err(|_| Error::InvalidDerivation("ML-KEM encapsulation randomness length"))?;
        let result = self.0.encapsulate_deterministic(&randomness);
        randomness.as_mut_slice().zeroize();
        let (ciphertext, shared) = result.map_err(|_| Error::DegenerateKey)?;
        Ok(wrap_encapsulation(ciphertext, shared))
    }
}

fn wrap_encapsulation(
    ciphertext: Ciphertext<MlKem768>,
    mut shared: ml_kem::SharedKey<MlKem768>,
) -> (KemCiphertext, KemSharedSecret) {
    let mut bytes = Zeroizing::new([0u8; KEM_SHARED_SECRET_LEN]);
    bytes.copy_from_slice(shared.as_slice());
    shared.as_mut_slice().zeroize();
    (KemCiphertext(ciphertext), KemSharedSecret(*bytes))
}

impl KemCiphertext {
    /// Canonical ML-KEM ciphertext encoding.
    pub fn to_bytes(&self) -> [u8; KEM_CIPHERTEXT_LEN] {
        let mut bytes = [0u8; KEM_CIPHERTEXT_LEN];
        bytes.copy_from_slice(self.0.as_slice());
        bytes
    }

    /// Decodes an ML-KEM ciphertext of the required fixed length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let ciphertext = Ciphertext::<MlKem768>::try_from(bytes)
            .map_err(|_| Error::InvalidDerivation("ML-KEM ciphertext length"))?;
        Ok(Self(ciphertext))
    }
}

impl KemSharedSecret {
    /// Borrows the raw 32-byte shared secret.
    pub fn as_bytes(&self) -> &[u8; KEM_SHARED_SECRET_LEN] {
        &self.0
    }

    /// Derives the capsule encryption key, binding the KEM ciphertext and capsule
    /// commitment into the KDF.
    pub fn capsule_commitment_key(
        &self,
        ciphertext: &KemCiphertext,
        cmx: &[u8; 32],
    ) -> SymmetricKey {
        SymmetricKey(blake2b_short(
            CAPSULE_COMMITMENT_KDF,
            &[&self.0, &ciphertext.to_bytes(), cmx],
        ))
    }

    fn capsule_key(&self, ciphertext: &KemCiphertext) -> SymmetricKey {
        SymmetricKey(blake2b_short(
            CAPSULE_KDF,
            &[&self.0, &ciphertext.to_bytes()],
        ))
    }
}

/// Encrypts an opaque capsule to an ML-KEM public key with fresh OS randomness.
///
/// Returns the KEM ciphertext and the AEAD ciphertext including its tag.
/// The caller retains responsibility for erasing the borrowed plaintext.
///
/// # Errors
/// Fails if randomness is unavailable, encapsulation fails, or the capsule is
/// too large for the AEAD.
pub fn encrypt_capsule(ek: &TransmissionKey, capsule: &[u8]) -> Result<(KemCiphertext, Vec<u8>)> {
    let mut randomness = Zeroizing::new([0u8; KEM_SHARED_SECRET_LEN]);
    OsRng
        .try_fill_bytes(randomness.as_mut())
        .map_err(|_| Error::Internal("capsule randomness unavailable"))?;
    let (ciphertext, shared) = ek.encapsulate_deterministic(&randomness)?;
    let key = shared.capsule_key(&ciphertext);
    let capacity = capsule
        .len()
        .checked_add(TAG_LEN)
        .ok_or(Error::Internal("capsule too large"))?;
    let mut enc_capsule = Zeroizing::new(Vec::with_capacity(capacity));
    enc_capsule.extend_from_slice(capsule);
    key.cipher()
        .encrypt_in_place(&zero_nonce(), b"", &mut *enc_capsule)
        .map_err(|_| Error::Internal("capsule encryption failed"))?;
    Ok((ciphertext, core::mem::take(&mut *enc_capsule)))
}

/// Authenticates and decrypts a capsule using only its ML-KEM decapsulation key.
///
/// A wrong key, changed KEM ciphertext, or invalid AEAD tag returns `None`.
/// The returned plaintext is erased when dropped.
pub fn decrypt_capsule(
    dk: &ReceiverKey,
    ct: &KemCiphertext,
    enc_capsule: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let shared = dk.decapsulate(ct).ok()?;
    let key = shared.capsule_key(ct);
    let mut capsule = Zeroizing::new(enc_capsule.to_vec());
    key.cipher()
        .decrypt_in_place(&zero_nonce(), b"", &mut *capsule)
        .ok()?;
    Some(capsule)
}

impl core::fmt::Debug for KemCiphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemCiphertext(..)")
    }
}

impl core::fmt::Debug for KemSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KemSharedSecret(<redacted>)")
    }
}

impl PartialEq for TransmissionKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for TransmissionKey {}

impl core::fmt::Debug for TransmissionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TransmissionKey(..)")
    }
}

impl core::fmt::Debug for ReceiverKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReceiverKey(<redacted>)")
    }
}

#[cfg(test)]
mod ml_kem_tests {
    use super::*;
    use crate::keys::{ReceivingKey, SpendingKey};

    #[test]
    fn capsules_roundtrip_with_only_the_receiving_key() {
        // The root is dropped before encryption/decryption; no ask or nk is
        // derived or retained by the receiver.
        let receiving = ReceivingKey::derive(&SpendingKey::from_bytes([42; 32]));
        let public = TransmissionKey::from_bytes(&receiving.ek().to_bytes()).unwrap();
        for capsule in [vec![], b"private capsule".to_vec(), (0u8..=255).collect()] {
            let (ct, enc_capsule) = encrypt_capsule(&public, &capsule).unwrap();
            assert_eq!(enc_capsule.len(), capsule.len() + TAG_LEN);
            let decoded_ct = KemCiphertext::from_bytes(&ct.to_bytes()).unwrap();
            let plaintext = decrypt_capsule(receiving.dk(), &decoded_ct, &enc_capsule).unwrap();
            assert_eq!(plaintext.as_slice(), capsule);
        }
    }

    #[test]
    fn encrypting_the_same_capsule_uses_fresh_encapsulation() {
        let receiving = ReceivingKey::derive(&SpendingKey::from_bytes([42; 32]));
        let (first_ct, first_capsule) = encrypt_capsule(receiving.ek(), b"same capsule").unwrap();
        let (next_ct, next_capsule) = encrypt_capsule(receiving.ek(), b"same capsule").unwrap();
        assert_ne!(first_ct, next_ct);
        assert_ne!(first_capsule, next_capsule);
        assert!(decrypt_capsule(receiving.dk(), &first_ct, &next_capsule).is_none());
        assert!(decrypt_capsule(receiving.dk(), &next_ct, &first_capsule).is_none());
    }

    #[test]
    fn capsule_decryption_rejects_wrong_keys_and_tampering() {
        let receiving = ReceivingKey::derive(&SpendingKey::from_bytes([42; 32]));
        let wrong = ReceivingKey::derive(&SpendingKey::from_bytes([43; 32]));
        let (ct, enc_capsule) = encrypt_capsule(receiving.ek(), b"authenticated capsule").unwrap();
        assert!(decrypt_capsule(wrong.dk(), &ct, &enc_capsule).is_none());

        let mut altered_ct = ct.to_bytes();
        altered_ct[0] ^= 1;
        let altered_ct = KemCiphertext::from_bytes(&altered_ct).unwrap();
        assert!(decrypt_capsule(receiving.dk(), &altered_ct, &enc_capsule).is_none());

        // Check changes in both the encrypted plaintext and its AEAD tag.
        for index in [0, enc_capsule.len() - 1] {
            let mut altered_capsule = enc_capsule.clone();
            altered_capsule[index] ^= 1;
            assert!(decrypt_capsule(receiving.dk(), &ct, &altered_capsule).is_none());
        }
        for length in [0, TAG_LEN - 1, enc_capsule.len() - 1] {
            assert!(decrypt_capsule(receiving.dk(), &ct, &enc_capsule[..length]).is_none());
        }
        let mut extended = enc_capsule;
        extended.push(0);
        assert!(decrypt_capsule(receiving.dk(), &ct, &extended).is_none());
    }

    #[test]
    fn deterministic_encapsulation_matches_nist_ml_kem_768_vector() {
        let vector = include_str!("testdata/mlkem768_acvp_tc26.txt");
        let field = |name: &str| {
            let mut found = false;
            let mut value = String::new();
            for line in vector.lines() {
                if let Some(first) = line.strip_prefix(name) {
                    value.push_str(first);
                    found = true;
                } else if found {
                    if line.starts_with('#') || line.contains('=') {
                        break;
                    }
                    value.push_str(line);
                }
            }
            assert!(found, "missing ACVP field {name}");
            crate::encoding::from_hex(&value).unwrap()
        };
        let ek: [u8; KEM_ENCAPSULATION_KEY_LEN] = field("ek=").try_into().unwrap();
        let expected_ciphertext = field("ct=");
        let expected_shared_secret = field("ss=");
        let m: [u8; KEM_SHARED_SECRET_LEN] = field("m=").try_into().unwrap();
        let key = TransmissionKey::from_bytes(&ek).unwrap();

        let (ciphertext, shared_secret) = key.encapsulate_deterministic(&m).unwrap();
        assert_eq!(ciphertext.to_bytes().as_slice(), expected_ciphertext);
        assert_eq!(shared_secret.as_bytes().as_slice(), expected_shared_secret);

        let (again, again_secret) = key.encapsulate_deterministic(&m).unwrap();
        assert_eq!(again, ciphertext);
        assert_eq!(again_secret.as_bytes(), shared_secret.as_bytes());
    }

    #[test]
    fn encapsulation_key_encoding_must_have_canonical_coefficients() {
        let (_, key) = ReceiverKey::from_seed(&[7; KEM_SEED_LEN]);
        assert_eq!(TransmissionKey::from_bytes(&key.to_bytes()).unwrap(), key);

        // Encode coefficient q=3329 in the first 12-bit slot.
        let mut noncanonical = key.to_bytes();
        noncanonical[0] = 3329u16 as u8;
        noncanonical[1] = (noncanonical[1] & 0xf0) | ((3329u16 >> 8) as u8);
        assert!(TransmissionKey::from_bytes(&noncanonical).is_err());
    }
}

/// Byte length of the authentication tag appended to every ciphertext.
pub const TAG_LEN: usize = 16;
/// Byte length of a symmetric key.
pub const SYMMETRIC_KEY_LEN: usize = SHORT_OUTPUT_LEN;

/// `esk`: the sender's ephemeral secret.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralSecretKey(SecretScalar);

impl EphemeralSecretKey {
    /// Wraps a scalar, normally derived from the capsule's random seed.
    pub fn from_scalar(scalar: pallas::Scalar) -> Self {
        Self(SecretScalar::new(scalar))
    }

    /// Samples a fresh secret, for tests and dummy outputs.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        Self::from_scalar(pallas::Scalar::random(rng))
    }

    /// Canonical encoding of the ephemeral secret scalar.
    pub fn to_bytes(&self) -> Encoded {
        crate::encoding::scalar_to_bytes(&self.0.expose())
    }

    /// Decodes a canonical scalar.
    ///
    /// # Errors
    /// Returns [`Error::InvalidScalar`] on a non-canonical encoding.
    pub fn from_bytes(bytes: &Encoded) -> Result<Self> {
        crate::encoding::scalar_from_bytes(bytes).map(Self::from_scalar)
    }

    /// `epk = [esk] g_d`.
    #[allow(clippy::arithmetic_side_effects)] // group arithmetic is modular
    pub fn public_key(&self, g_d: &pallas::Point) -> EphemeralPublicKey {
        EphemeralPublicKey(g_d * self.0.expose())
    }

    /// `shared = [esk] pk_d`.
    #[allow(clippy::arithmetic_side_effects)] // group arithmetic is modular
    pub fn agree(&self, pk_d: &DiversifiedTransmissionKey) -> SharedSecret {
        SharedSecret(pk_d.as_point() * self.0.expose())
    }
}

/// `epk`: the public half of the ephemeral key, sent in the action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EphemeralPublicKey(pallas::Point);

impl EphemeralPublicKey {
    /// `shared = [ivk] epk`.
    #[allow(clippy::arithmetic_side_effects)] // group arithmetic is modular
    pub fn agree(&self, ivk: &IncomingViewingKey) -> SharedSecret {
        SharedSecret(self.0 * ivk.expose())
    }

    /// Compressed encoding.
    pub fn to_bytes(&self) -> Encoded {
        point_to_bytes(&self.0)
    }

    /// Decodes a compressed point, rejecting the identity.
    ///
    /// # Errors
    /// Returns [`Error::InvalidPoint`] on a non-canonical encoding and
    /// [`Error::DegenerateKey`] for the identity.
    pub fn from_bytes(bytes: &Encoded) -> Result<Self> {
        let point = point_from_bytes(bytes)?;
        if is_identity(&point) {
            return Err(Error::DegenerateKey);
        }
        Ok(Self(point))
    }
}

/// The Diffie-Hellman shared secret between sender and receiver.
pub struct SharedSecret(pallas::Point);

impl SharedSecret {
    /// Derives the symmetric capsule encryption key.
    pub fn kdf(&self, epk: &EphemeralPublicKey) -> SymmetricKey {
        SymmetricKey(blake2b_short(
            CAPSULE_COMMITMENT_KDF,
            &[&point_to_bytes(&self.0), &epk.to_bytes()],
        ))
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// A single-use symmetric key for ChaCha20-Poly1305.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey([u8; SYMMETRIC_KEY_LEN]);

impl SymmetricKey {
    /// Samples a random symmetric key.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut bytes = [0u8; SYMMETRIC_KEY_LEN];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(Key::from_slice(&self.0))
    }

    /// Encrypts `plaintext`. The output is `plaintext.len() + TAG_LEN` bytes.
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        // Encryption only fails when the plaintext exceeds 2^38 bytes.
        self.cipher()
            .encrypt(&zero_nonce(), plaintext)
            .unwrap_or_default()
    }

    /// Decrypts and authenticates `ciphertext`.
    ///
    /// # Errors
    /// Returns [`Error::DecryptionFailed`] if the tag does not match.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.cipher()
            .decrypt(&zero_nonce(), ciphertext)
            .map_err(|_| Error::DecryptionFailed)
    }

    /// Decrypts a fixed-size ciphertext and returns an authentication mask.
    ///
    /// This low-level scanner primitive performs the same decryption and tag
    /// calculation whether authentication succeeds or fails. It recomputes the
    /// tag with the existing AEAD implementation and compares it in constant
    /// time, without allocating a plaintext buffer on the heap.
    ///
    /// The returned plaintext is **untrusted** until the mask is combined with
    /// every required protocol check. Callers must not branch on or expose it
    /// before masked trial selection is complete. General callers should use
    /// [`Self::decrypt`], which only returns authenticated plaintext.
    ///
    /// This does not establish whole-scanner or hardware-independent
    /// constant-time execution.
    ///
    /// # Panics
    /// Panics if the public buffer length exceeds the cipher's message limit.
    pub fn decrypt_trial<const N: usize>(
        &self,
        ciphertext: &[u8; N],
        tag: &[u8; TAG_LEN],
    ) -> (Zeroizing<[u8; N]>, Choice) {
        let plaintext = self.decrypt_lead_fixed(ciphertext);
        let mut reencrypted = Zeroizing::new(*plaintext);
        // Re-encryption reconstructs the supplied ciphertext for every key.
        // The AEAD's only failure condition here concerns the public length.
        let mut expected_tag = self
            .cipher()
            .encrypt_in_place_detached(&zero_nonce(), b"", reencrypted.as_mut())
            .expect("fixed trial length is within the AEAD message limit");
        let authenticated = expected_tag.as_slice().ct_eq(tag);
        expected_tag.as_mut_slice().zeroize();
        (plaintext, authenticated)
    }

    /// Decrypts a fixed-size ciphertext fragment without authenticating it.
    ///
    /// The buffer is always decrypted into a fixed-size, zeroizing allocation
    /// on the stack. Callers must authenticate or check the protocol commitment
    /// before accepting or exposing any plaintext, as for [`Self::decrypt_lead`].
    ///
    /// # Panics
    /// Panics if the public buffer length exceeds the cipher's message limit.
    #[must_use]
    pub fn decrypt_lead_fixed<const N: usize>(&self, lead: &[u8; N]) -> Zeroizing<[u8; N]> {
        let mut cipher = ChaCha20::new(Key::from_slice(&self.0), &Nonce::default());
        // Block zero holds the Poly1305 key; payload starts at block one.
        cipher.seek(64u32);
        let mut out = Zeroizing::new(*lead);
        cipher.apply_keystream(out.as_mut());
        out
    }

    /// Decrypts a leading fragment of a ciphertext without the
    /// authentication tag, for compact-block detection.
    ///
    /// The AEAD reserves the first `ChaCha20` block for the Poly1305 key
    /// and encrypts the plaintext from block one, so this seeks to byte 64
    /// of the keystream before `XOR`ing. The caller must confirm the capsule
    /// against its commitment, since nothing here is authenticated.
    #[must_use]
    pub fn decrypt_lead(&self, lead: &[u8]) -> Vec<u8> {
        let mut cipher = ChaCha20::new(Key::from_slice(&self.0), &Nonce::default());
        // Byte 64 is the start of block one; block zero is the MAC key.
        cipher.seek(64u32);
        let mut out = lead.to_vec();
        cipher.apply_keystream(&mut out);
        out
    }
}

impl core::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SymmetricKey(<redacted>)")
    }
}

fn zero_nonce() -> Nonce {
    Nonce::default()
}

#[cfg(test)]
mod tests {
    use group::Group;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::keys::{Diversifier, FullViewingKey, SpendingKey};

    struct Receiver {
        ivk: IncomingViewingKey,
        g_d: pallas::Point,
        pk_d: DiversifiedTransmissionKey,
    }

    fn receiver(seed: u64) -> Receiver {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let ivk = FullViewingKey::derive(&SpendingKey::random(&mut rng))
            .unwrap()
            .incoming_viewing_key()
            .unwrap();
        let d = Diversifier::random(&mut rng);
        Receiver {
            g_d: d.base().unwrap(),
            pk_d: ivk.transmission_key(&d).unwrap(),
            ivk,
        }
    }

    #[test]
    fn sender_and_receiver_derive_the_same_key() {
        let r = receiver(1);
        let esk = EphemeralSecretKey::random(&mut ChaCha20Rng::seed_from_u64(2));
        let epk = esk.public_key(&r.g_d);
        let sender_key = esk.agree(&r.pk_d).kdf(&epk);
        let receiver_key = epk.agree(&r.ivk).kdf(&epk);
        assert_eq!(sender_key.0, receiver_key.0);
    }

    #[test]
    fn wrong_receiver_derives_a_different_key() {
        let (a, b) = (receiver(3), receiver(4));
        let esk = EphemeralSecretKey::random(&mut ChaCha20Rng::seed_from_u64(5));
        let epk = esk.public_key(&a.g_d);
        assert_ne!(
            esk.agree(&a.pk_d).kdf(&epk).0,
            epk.agree(&b.ivk).kdf(&epk).0
        );
    }

    #[test]
    fn encrypt_then_decrypt_roundtrips_and_detects_tampering() {
        let key = SymmetricKey::random(&mut ChaCha20Rng::seed_from_u64(6));
        let ct = key.encrypt(b"hello");
        assert_eq!(ct.len(), 5 + TAG_LEN);
        assert_eq!(key.decrypt(&ct), Ok(b"hello".to_vec()));

        let mut tampered = ct.clone();
        tampered[0] ^= 1;
        assert_eq!(key.decrypt(&tampered), Err(Error::DecryptionFailed));

        let other = SymmetricKey::random(&mut ChaCha20Rng::seed_from_u64(7));
        assert_eq!(other.decrypt(&ct), Err(Error::DecryptionFailed));
    }

    #[test]
    fn decrypt_lead_matches_the_aead_on_the_leading_bytes() {
        let key = SymmetricKey::random(&mut ChaCha20Rng::seed_from_u64(20));
        let plaintext: Vec<u8> = (0u8..80).collect();
        let ciphertext = key.encrypt(&plaintext);
        for lead in [0usize, 1, 52, 80] {
            let recovered = key.decrypt_lead(&ciphertext[..lead]);
            assert_eq!(recovered, &plaintext[..lead], "lead {lead}");
        }
    }

    fn check_fixed_trial<const N: usize>() {
        // Public synthetic material only; never use these repeated test keys.
        let key = SymmetricKey::random(&mut ChaCha20Rng::seed_from_u64(21));
        let wrong_key = SymmetricKey::random(&mut ChaCha20Rng::seed_from_u64(22));
        let plaintext: [u8; N] = core::array::from_fn(|i| (i % 251) as u8);
        let ciphertext = key.encrypt(&plaintext);
        let payload: [u8; N] = ciphertext[..N].try_into().unwrap();
        let tag: [u8; TAG_LEN] = ciphertext[N..].try_into().unwrap();

        assert_eq!(*key.decrypt_lead_fixed(&payload), plaintext);
        let (recovered, authenticated) = key.decrypt_trial(&payload, &tag);
        assert!(bool::from(authenticated));
        assert_eq!(*recovered, plaintext);
        assert_eq!(key.decrypt(&ciphertext).unwrap(), plaintext);

        let (_, wrong_key_mask) = wrong_key.decrypt_trial(&payload, &tag);
        assert!(!bool::from(wrong_key_mask));

        for position in 0..TAG_LEN {
            let mut changed_tag = tag;
            changed_tag[position] ^= 1;
            let (untrusted, authenticated) = key.decrypt_trial(&payload, &changed_tag);
            assert!(!bool::from(authenticated));
            // Failed authentication does not skip payload decryption. Only
            // masked protocol selection may use these untrusted bytes.
            assert_eq!(*untrusted, plaintext);
            let mut changed = ciphertext.clone();
            changed[N + position] ^= 1;
            assert_eq!(key.decrypt(&changed), Err(Error::DecryptionFailed));
        }

        for position in 0..N {
            let mut changed = payload;
            changed[position] ^= 1;
            let (_, authenticated) = key.decrypt_trial(&changed, &tag);
            assert!(!bool::from(authenticated));
        }
    }

    #[test]
    fn fixed_trials_match_aead_and_reject_tampering_at_block_boundaries() {
        check_fixed_trial::<0>();
        check_fixed_trial::<1>();
        check_fixed_trial::<15>();
        check_fixed_trial::<16>();
        check_fixed_trial::<31>();
        check_fixed_trial::<32>();
        check_fixed_trial::<51>();
        check_fixed_trial::<52>();
        check_fixed_trial::<63>();
        check_fixed_trial::<64>();
        check_fixed_trial::<65>();
        check_fixed_trial::<80>();
        check_fixed_trial::<127>();
        check_fixed_trial::<128>();
        check_fixed_trial::<129>();
    }

    #[test]
    fn ephemeral_keys_roundtrip_bytes_and_reject_identity() {
        let esk = EphemeralSecretKey::random(&mut ChaCha20Rng::seed_from_u64(8));
        assert_eq!(
            EphemeralSecretKey::from_bytes(&esk.to_bytes())
                .unwrap()
                .to_bytes(),
            esk.to_bytes()
        );
        let epk = esk.public_key(&receiver(9).g_d);
        assert_eq!(EphemeralPublicKey::from_bytes(&epk.to_bytes()), Ok(epk));
        let identity = point_to_bytes(&pallas::Point::identity());
        assert_eq!(
            EphemeralPublicKey::from_bytes(&identity),
            Err(Error::DegenerateKey)
        );
    }

    #[test]
    fn secrets_are_redacted_in_debug() {
        let esk = EphemeralSecretKey::random(&mut ChaCha20Rng::seed_from_u64(10));
        let shared = esk.agree(&receiver(11).pk_d);
        assert_eq!(format!("{shared:?}"), "SharedSecret(<redacted>)");
        assert_eq!(
            format!("{:?}", shared.kdf(&esk.public_key(&receiver(11).g_d))),
            "SymmetricKey(<redacted>)"
        );
    }
}
