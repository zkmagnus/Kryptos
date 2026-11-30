//! Pallas ephemeral key agreement and authenticated encryption for notes.
//!
//! The sender sends a fresh ephemeral Pallas public key and derives a shared
//! secret with the recipient's independent encryption key. The receiver derives
//! the same secret with its receiving scalar. Domain-separated BLAKE2b binds
//! both public keys before ChaCha20-Poly1305 encrypts the note.
//!
//! Each note uses fresh encapsulation randomness, so its AEAD key is used once.
//! Application-owned secret buffers are zeroized; dependency internals follow
//! their own erasure guarantees. This construction provides classical security.

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ff::Field;
use group::Group;
use pasta_curves::pallas;
use rand_core::{CryptoRng, OsRng, RngCore};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::curve::is_identity;
use crate::encoding::{point_from_bytes, point_to_bytes, Encoded};
use crate::hash::{
    blake2b_short, blake2b_wide, wide_to_scalar, Domain, ENCRYPTION_AGREEMENT,
    ENCRYPTION_EPHEMERAL_SCALAR, ENCRYPTION_RECEIVER_SCALAR, NOTE_COMMITMENT_KDF, NOTE_KDF,
    SHORT_OUTPUT_LEN,
};
use crate::keys::{DiversifiedEncryptionPublicKey, IncomingViewingKey};
use crate::secret::SecretScalar;
use crate::{Error, Result};

/// Byte length of a compressed Pallas receiving public key.
pub const ENCRYPTION_KEY_LEN: usize = 32;
/// Byte length of the wide seed used for deterministic receiving key derivation.
pub const ENCRYPTION_SEED_LEN: usize = 64;
/// Byte length of a compressed ephemeral Pallas public key.
pub const ENCRYPTION_CIPHERTEXT_LEN: usize = 32;
/// Byte length of the derived shared secret.
pub const ENCRYPTION_SHARED_SECRET_LEN: usize = 32;

/// Receiver's independent Pallas encryption scalar. It grants no spend authority.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncryptionSecretKey {
    secret: SecretScalar,
    #[zeroize(skip)]
    public: [u8; ENCRYPTION_KEY_LEN],
}

/// Public Pallas encryption key placed in a payment address.
#[derive(Clone)]
pub struct EncryptionPublicKey(pallas::Point);

impl PartialEq for EncryptionPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}
impl Eq for EncryptionPublicKey {}
impl core::fmt::Debug for EncryptionPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncryptionPublicKey(..)")
    }
}
impl core::fmt::Debug for EncryptionSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncryptionSecretKey(<redacted>)")
    }
}

/// Ephemeral public key sent to a receiver to establish a shared secret.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionCiphertext(EphemeralPublicKey);

/// Shared secret established by ephemeral Pallas key agreement.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EncryptionSharedSecret([u8; ENCRYPTION_SHARED_SECRET_LEN]);

/// Hashes secret input into a nonzero scalar under a purpose-specific domain.
fn agreement_scalar(domain: Domain, inputs: &[&[u8]]) -> Zeroizing<SecretScalar> {
    let wide = Zeroizing::new(blake2b_wide(domain, inputs));
    let scalar = Zeroizing::new(SecretScalar::new(wide_to_scalar(&wide)));
    // A zero scalar would reveal the shared secret. Select one in that
    // negligible case, without a secret-dependent branch.
    Zeroizing::new(SecretScalar::new(pallas::Scalar::conditional_select(
        &scalar.expose(),
        &pallas::Scalar::ONE,
        scalar.expose().is_zero(),
    )))
}

impl EncryptionSecretKey {
    /// Deterministically derives an independent Pallas encryption key pair.
    #[allow(clippy::arithmetic_side_effects)] // Group arithmetic is modular.
    pub fn from_seed(seed: &[u8; ENCRYPTION_SEED_LEN]) -> (Self, EncryptionPublicKey) {
        let secret = agreement_scalar(ENCRYPTION_RECEIVER_SCALAR, &[seed]);
        let public = EncryptionPublicKey(pallas::Point::generator() * secret.expose());
        (
            Self {
                secret: *secret,
                public: public.to_bytes(),
            },
            public,
        )
    }

    /// Derives a shared secret from a validated ephemeral public key.
    ///
    /// Every parsed ciphertext is a nonidentity point in the prime-order group,
    /// so agreement is infallible. The result type is retained for callers.
    #[allow(clippy::arithmetic_side_effects)] // Group arithmetic is modular.
    pub fn decapsulate(&self, ciphertext: &EncryptionCiphertext) -> Result<EncryptionSharedSecret> {
        Ok(agreement_secret(
            &(ciphertext.0 .0 * self.secret.expose()),
            &self.public,
            ciphertext,
        ))
    }
}

impl EncryptionPublicKey {
    /// Canonical compressed encoding of the receiving public key.
    pub fn to_bytes(&self) -> [u8; ENCRYPTION_KEY_LEN] {
        point_to_bytes(&self.0)
    }

    /// Parses a canonical nonidentity Pallas receiving public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: &Encoded = bytes
            .try_into()
            .map_err(|_| Error::InvalidDerivation("receiving public key length"))?;
        Ok(Self(EphemeralPublicKey::from_bytes(bytes)?.0))
    }

    /// Establishes a fresh shared secret with this key.
    pub fn encapsulate(
        &self,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(EncryptionCiphertext, EncryptionSharedSecret)> {
        let mut randomness = Zeroizing::new([0u8; ENCRYPTION_SHARED_SECRET_LEN]);
        rng.try_fill_bytes(randomness.as_mut())
            .map_err(|_| Error::Internal("note randomness unavailable"))?;
        self.encapsulate_deterministic(&randomness)
    }

    /// Establishes a shared secret using caller-supplied 32-byte randomness.
    ///
    /// `randomness` must be uniformly random and unique for this key. Reusing
    /// it repeats both the ephemeral public key and shared secret. Callers
    /// must not pass public or low-entropy values.
    #[allow(clippy::arithmetic_side_effects)] // Group arithmetic is modular.
    pub fn encapsulate_deterministic(
        &self,
        randomness: &[u8; ENCRYPTION_SHARED_SECRET_LEN],
    ) -> Result<(EncryptionCiphertext, EncryptionSharedSecret)> {
        let secret = agreement_scalar(ENCRYPTION_EPHEMERAL_SCALAR, &[randomness]);
        let ciphertext = EncryptionCiphertext(EphemeralPublicKey(
            pallas::Point::generator() * secret.expose(),
        ));
        let shared = agreement_secret(&(self.0 * secret.expose()), &self.to_bytes(), &ciphertext);
        Ok((ciphertext, shared))
    }
}

fn agreement_secret(
    point: &pallas::Point,
    recipient: &[u8; ENCRYPTION_KEY_LEN],
    ciphertext: &EncryptionCiphertext,
) -> EncryptionSharedSecret {
    let encoded = Zeroizing::new(point_to_bytes(point));
    EncryptionSharedSecret(blake2b_short(
        ENCRYPTION_AGREEMENT,
        &[encoded.as_ref(), recipient, &ciphertext.to_bytes()],
    ))
}

impl EncryptionCiphertext {
    /// Canonical encoding of the ephemeral Pallas public key.
    pub fn to_bytes(&self) -> [u8; ENCRYPTION_CIPHERTEXT_LEN] {
        self.0.to_bytes()
    }

    /// Decodes a canonical nonidentity ephemeral Pallas public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: &Encoded = bytes
            .try_into()
            .map_err(|_| Error::InvalidDerivation("ephemeral public key length"))?;
        Ok(Self(EphemeralPublicKey::from_bytes(bytes)?))
    }
}

impl EncryptionSharedSecret {
    /// Borrows the raw 32-byte shared secret.
    pub fn as_bytes(&self) -> &[u8; ENCRYPTION_SHARED_SECRET_LEN] {
        &self.0
    }

    /// Derives the note encryption key, binding the encryption ciphertext and note
    /// commitment into the KDF.
    pub fn note_commitment_key(
        &self,
        ciphertext: &EncryptionCiphertext,
        cmx: &[u8; 32],
    ) -> SymmetricKey {
        SymmetricKey(blake2b_short(
            NOTE_COMMITMENT_KDF,
            &[&self.0, &ciphertext.to_bytes(), cmx],
        ))
    }

    fn note_key(&self, ciphertext: &EncryptionCiphertext) -> SymmetricKey {
        SymmetricKey(blake2b_short(NOTE_KDF, &[&self.0, &ciphertext.to_bytes()]))
    }
}

/// Encrypts an opaque note to a Pallas receiving public key with fresh OS randomness.
///
/// Returns the encryption ciphertext and the AEAD ciphertext including its tag.
/// The caller retains responsibility for erasing the borrowed plaintext.
///
/// # Errors
/// Fails if randomness is unavailable, encapsulation fails, or the note is
/// too large for the AEAD.
pub fn encrypt_note(
    ek: &EncryptionPublicKey,
    note: &[u8],
) -> Result<(EncryptionCiphertext, Vec<u8>)> {
    let mut randomness = Zeroizing::new([0u8; ENCRYPTION_SHARED_SECRET_LEN]);
    OsRng
        .try_fill_bytes(randomness.as_mut())
        .map_err(|_| Error::Internal("note randomness unavailable"))?;
    let (ciphertext, shared) = ek.encapsulate_deterministic(&randomness)?;
    let key = shared.note_key(&ciphertext);
    let capacity = note
        .len()
        .checked_add(TAG_LEN)
        .ok_or(Error::Internal("note too large"))?;
    let mut enc_note = Zeroizing::new(Vec::with_capacity(capacity));
    enc_note.extend_from_slice(note);
    key.cipher()
        .encrypt_in_place(&zero_nonce(), b"", &mut *enc_note)
        .map_err(|_| Error::Internal("note encryption failed"))?;
    Ok((ciphertext, core::mem::take(&mut *enc_note)))
}

/// Authenticates and decrypts a note using only its Pallas receiving key.
///
/// A wrong key, changed encryption ciphertext, or invalid AEAD tag returns `None`.
/// The returned plaintext is erased when dropped.
pub fn decrypt_note(
    dk: &EncryptionSecretKey,
    ct: &EncryptionCiphertext,
    enc_note: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let shared = dk.decapsulate(ct).ok()?;
    let key = shared.note_key(ct);
    let mut note = Zeroizing::new(enc_note.to_vec());
    key.cipher()
        .decrypt_in_place(&zero_nonce(), b"", &mut *note)
        .ok()?;
    Some(note)
}

impl core::fmt::Debug for EncryptionCiphertext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncryptionCiphertext(..)")
    }
}

impl core::fmt::Debug for EncryptionSharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncryptionSharedSecret(<redacted>)")
    }
}

#[cfg(test)]
mod agreement_tests {
    use super::*;
    use crate::keys::{ReceivingKey, SpendingKey};

    #[test]
    fn notes_roundtrip_with_only_the_receiving_key() {
        // The root is dropped before encryption/decryption; no ask or nk is
        // derived or retained by the receiver.
        let receiving = ReceivingKey::derive(&SpendingKey::from_bytes([42; 32]));
        let public = EncryptionPublicKey::from_bytes(&receiving.public_key().to_bytes()).unwrap();
        for note in [vec![], b"private note".to_vec(), (0u8..=255).collect()] {
            let (ct, enc_note) = encrypt_note(&public, &note).unwrap();
            assert_eq!(enc_note.len(), note.len() + TAG_LEN);
            let decoded_ct = EncryptionCiphertext::from_bytes(&ct.to_bytes()).unwrap();
            let plaintext = decrypt_note(receiving.secret_key(), &decoded_ct, &enc_note).unwrap();
            assert_eq!(plaintext.as_slice(), note);
        }
    }

    #[test]
    fn encrypting_the_same_note_uses_fresh_encapsulation() {
        let receiving = ReceivingKey::derive(&SpendingKey::from_bytes([42; 32]));
        let (first_ct, first_note) = encrypt_note(receiving.public_key(), b"same note").unwrap();
        let (next_ct, next_note) = encrypt_note(receiving.public_key(), b"same note").unwrap();
        assert_ne!(first_ct, next_ct);
        assert_ne!(first_note, next_note);
        assert!(decrypt_note(receiving.secret_key(), &first_ct, &next_note).is_none());
        assert!(decrypt_note(receiving.secret_key(), &next_ct, &first_note).is_none());
    }

    #[test]
    fn note_decryption_rejects_wrong_keys_and_tampering() {
        let receiving = ReceivingKey::derive(&SpendingKey::from_bytes([42; 32]));
        let wrong = ReceivingKey::derive(&SpendingKey::from_bytes([43; 32]));
        let (ct, enc_note) = encrypt_note(receiving.public_key(), b"authenticated note").unwrap();
        assert!(decrypt_note(wrong.secret_key(), &ct, &enc_note).is_none());

        let (altered_ct, _) = receiving
            .public_key()
            .encapsulate_deterministic(&[19; 32])
            .unwrap();
        assert!(decrypt_note(receiving.secret_key(), &altered_ct, &enc_note).is_none());

        // Check changes in both the encrypted plaintext and its AEAD tag.
        for index in [0, enc_note.len() - 1] {
            let mut altered_note = enc_note.clone();
            altered_note[index] ^= 1;
            assert!(decrypt_note(receiving.secret_key(), &ct, &altered_note).is_none());
        }
        for length in [0, TAG_LEN - 1, enc_note.len() - 1] {
            assert!(decrypt_note(receiving.secret_key(), &ct, &enc_note[..length]).is_none());
        }
        let mut extended = enc_note;
        extended.push(0);
        assert!(decrypt_note(receiving.secret_key(), &ct, &extended).is_none());
    }

    #[test]
    fn deterministic_agreement_roundtrips_and_separates_randomness_and_recipients() {
        let (receiver, key) = EncryptionSecretKey::from_seed(&[7; ENCRYPTION_SEED_LEN]);
        let (_, other_key) = EncryptionSecretKey::from_seed(&[8; ENCRYPTION_SEED_LEN]);
        let (ct, shared) = key.encapsulate_deterministic(&[9; 32]).unwrap();
        let (again_ct, again_shared) = key.encapsulate_deterministic(&[9; 32]).unwrap();
        assert_eq!(ct, again_ct);
        assert_eq!(shared.as_bytes(), again_shared.as_bytes());
        assert_eq!(
            shared.as_bytes(),
            receiver.decapsulate(&ct).unwrap().as_bytes()
        );
        let (different_ct, different_shared) = key.encapsulate_deterministic(&[10; 32]).unwrap();
        assert_ne!(ct, different_ct);
        assert_ne!(shared.as_bytes(), different_shared.as_bytes());
        let (_, other_shared) = other_key.encapsulate_deterministic(&[9; 32]).unwrap();
        assert_ne!(shared.as_bytes(), other_shared.as_bytes());
    }

    #[test]
    fn key_and_ciphertext_encodings_reject_identity_noncanonical_and_wrong_lengths() {
        let (_, key) = EncryptionSecretKey::from_seed(&[7; ENCRYPTION_SEED_LEN]);
        assert_eq!(
            EncryptionPublicKey::from_bytes(&key.to_bytes()).unwrap(),
            key
        );
        for invalid in [
            &[0u8; 32][..],
            &[0xff; 32][..],
            &[1; 31][..],
            &[1; 33][..],
            &[],
        ] {
            assert!(EncryptionPublicKey::from_bytes(invalid).is_err());
            assert!(EncryptionCiphertext::from_bytes(invalid).is_err());
        }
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
    /// Wraps a scalar, normally derived from the note's random seed.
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
    pub fn agree(&self, pk_d: &DiversifiedEncryptionPublicKey) -> SharedSecret {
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
    /// Derives the symmetric note encryption key.
    pub fn kdf(&self, epk: &EphemeralPublicKey) -> SymmetricKey {
        SymmetricKey(blake2b_short(
            NOTE_COMMITMENT_KDF,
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
    /// of the keystream before `XOR`ing. The caller must confirm the note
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
        pk_d: DiversifiedEncryptionPublicKey,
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
