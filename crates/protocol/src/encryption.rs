//! Capsule plaintext layout, encryption, and trial decryption.
//!
//! ```text
//! capsule plaintext  = version(1) || d(11) || value(8 LE) || rseed(32)
//! ```
//!
//! The receiver decapsulates with its ML-KEM key and uses `ivk` to reconstruct
//! the recipient. It rebuilds the capsule and checks it against the public
//! commitment.

use crypto::encryption::{
    KemCiphertext, KemSharedSecret, ReceiverKey, TransmissionKey, KEM_CIPHERTEXT_LEN, TAG_LEN,
};
use crypto::keys::{DiversifiedTransmissionKey, Diversifier, IncomingViewingKey, DIVERSIFIER_LEN};
use rand_core::{CryptoRng, RngCore};

use crate::amount::RawCoin;
use crate::bytes::{Encodable, Reader, Writer};
use crate::capsule::{Capsule, ExtractedCapsuleCommitment, RandomSeed, Rho, RANDOM_SEED_LEN};
use crate::{Error, Result};

/// The only plaintext version currently defined.
const PLAINTEXT_VERSION: u8 = 0x01;
/// Version of the recipient-only encrypted capsule encoding.
pub const ENCRYPTED_CAPSULE_VERSION: u8 = 1;

/// Byte length of a capsule plaintext.
pub const CAPSULE_PLAINTEXT_LEN: usize = 1 + DIVERSIFIER_LEN + 8 + RANDOM_SEED_LEN;
/// Byte length of a capsule ciphertext.
pub const CAPSULE_CIPHERTEXT_LEN: usize = CAPSULE_PLAINTEXT_LEN + TAG_LEN;
/// Byte length of an encoded [`EncryptedCapsule`].
pub const ENCRYPTED_CAPSULE_LEN: usize = 1 + KEM_CIPHERTEXT_LEN + CAPSULE_CIPHERTEXT_LEN;
/// Bytes of the capsule ciphertext a light client needs to detect and
/// rebuild a capsule: version, diversifier, value and seed.
pub const COMPACT_CAPSULE_LEAD: usize = 1 + DIVERSIFIER_LEN + 8 + RANDOM_SEED_LEN;

/// The encrypted form of a capsule as it appears in an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedCapsule {
    kem_ciphertext: KemCiphertext,
    enc_ciphertext: [u8; CAPSULE_CIPHERTEXT_LEN],
}

impl EncryptedCapsule {
    /// The ML-KEM encapsulation sent to the receiver.
    pub fn kem_ciphertext(&self) -> &KemCiphertext {
        &self.kem_ciphertext
    }

    /// The capsule ciphertext.
    pub fn enc_ciphertext(&self) -> &[u8; CAPSULE_CIPHERTEXT_LEN] {
        &self.enc_ciphertext
    }

    /// Builds from parts already validated elsewhere.
    pub fn from_parts(
        kem_ciphertext: KemCiphertext,
        enc_ciphertext: [u8; CAPSULE_CIPHERTEXT_LEN],
    ) -> Self {
        Self {
            kem_ciphertext,
            enc_ciphertext,
        }
    }
}

impl Encodable for EncryptedCapsule {
    fn write(&self, w: &mut Writer) {
        w.put_u8(ENCRYPTED_CAPSULE_VERSION)
            .put(&self.kem_ciphertext.to_bytes())
            .put(&self.enc_ciphertext);
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        if r.take_u8()? != ENCRYPTED_CAPSULE_VERSION {
            return Err(Error::Malformed("unsupported encrypted-capsule version"));
        }
        let kem_ciphertext = KemCiphertext::from_bytes(r.take(KEM_CIPHERTEXT_LEN)?)?;
        Ok(Self::from_parts(kem_ciphertext, r.take_array()?))
    }
}

/// Encrypts `capsule` for its recipient.
///
/// # Errors
/// Fails if the capsule's recipient has an invalid diversifier.
pub fn encrypt_capsule(
    capsule: &Capsule,
    ek: &TransmissionKey,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<EncryptedCapsule> {
    let (kem_ciphertext, shared_secret) = ek.encapsulate(rng)?;
    encrypt_capsule_with_kem(capsule, kem_ciphertext, &shared_secret)
}

fn encrypt_capsule_with_kem(
    capsule: &Capsule,
    kem_ciphertext: KemCiphertext,
    shared_secret: &KemSharedSecret,
) -> Result<EncryptedCapsule> {
    let cmx = capsule.cmx()?.to_bytes();
    let key = shared_secret.capsule_commitment_key(&kem_ciphertext, &cmx);
    let enc_ciphertext = fixed(key.encrypt(&CapsulePlaintext::from_capsule(capsule).encode()))?;

    Ok(EncryptedCapsule {
        kem_ciphertext,
        enc_ciphertext,
    })
}

/// A transmission key derived once for the diversifier of a scan candidate.
pub struct PreparedIvk {
    diversifier: Diversifier,
    pk_d: DiversifiedTransmissionKey,
}

impl PreparedIvk {
    /// Prepares the recipient derivation shared by all trials for this address.
    ///
    /// # Errors
    /// Returns an error if the diversifier is invalid.
    pub fn new(ivk: &IncomingViewingKey, diversifier: Diversifier) -> Result<Self> {
        Ok(Self {
            diversifier,
            pk_d: ivk.transmission_key(&diversifier)?,
        })
    }

    /// Trials a full ciphertext and checks its commitment and recipient.
    ///
    /// # Errors
    /// Fails if the ciphertext or recipient does not match the prepared address.
    pub fn decrypt_capsule(
        &self,
        receiver_key: &ReceiverKey,
        encrypted: &EncryptedCapsule,
        rho: Rho,
        cmx: &ExtractedCapsuleCommitment,
    ) -> Result<Capsule> {
        self.finish_trial(decrypt_plaintext(receiver_key, encrypted, cmx), rho, cmx)
    }

    /// Trials a compact ciphertext and checks its commitment and recipient.
    ///
    /// # Errors
    /// Fails if the compact lead or recipient does not match the prepared address.
    pub fn detect_capsule(
        &self,
        receiver_key: &ReceiverKey,
        kem_ciphertext: &KemCiphertext,
        enc_lead: &[u8; COMPACT_CAPSULE_LEAD],
        rho: Rho,
        cmx: &ExtractedCapsuleCommitment,
    ) -> Result<Capsule> {
        self.finish_trial(
            detect_plaintext(receiver_key, kem_ciphertext, enc_lead, cmx),
            rho,
            cmx,
        )
    }

    fn finish_trial(
        &self,
        plaintext: Result<CapsulePlaintext>,
        rho: Rho,
        cmx: &ExtractedCapsuleCommitment,
    ) -> Result<Capsule> {
        let capsule = finish_trial_decryption(plaintext, |_| Ok(self.pk_d), rho, cmx)?;
        if capsule.diversifier() != &self.diversifier {
            return Err(Error::CapsuleDecryption("diversifier mismatch"));
        }
        Ok(capsule)
    }
}

/// Trial-decrypts as the receiver.
///
/// `rho` and `cmx` come from the action carrying the ciphertext.
///
/// # Errors
/// Returns [`crypto::Error::DecryptionFailed`] when the capsule is not
/// for this key, or [`Error::CapsuleDecryption`] if it decrypts but does not
/// match the action.
pub fn decrypt_capsule_with_ivk(
    ivk: &IncomingViewingKey,
    receiver_key: &ReceiverKey,
    encrypted: &EncryptedCapsule,
    rho: Rho,
    cmx: &ExtractedCapsuleCommitment,
) -> Result<Capsule> {
    finish_trial_decryption(
        decrypt_plaintext(receiver_key, encrypted, cmx),
        |diversifier| ivk.transmission_key(diversifier),
        rho,
        cmx,
    )
}

fn decrypt_plaintext(
    receiver_key: &ReceiverKey,
    encrypted: &EncryptedCapsule,
    cmx: &ExtractedCapsuleCommitment,
) -> Result<CapsulePlaintext> {
    let shared_secret = receiver_key.decapsulate(&encrypted.kem_ciphertext)?;
    let key = shared_secret.capsule_commitment_key(&encrypted.kem_ciphertext, &cmx.to_bytes());
    key.decrypt(&encrypted.enc_ciphertext)
        .map_err(Error::from)
        .and_then(|bytes| CapsulePlaintext::decode(&bytes))
}

/// Detects and rebuilds a capsule from the leading bytes of its ciphertext,
/// as a light client does over a compact block.
///
/// The lead is decrypted with the receiver's key but not authenticated,
/// so the capsule is accepted only once it matches the action's commitment.
///
/// # Errors
/// Returns [`crypto::Error::DecryptionFailed`] when the capsule is not
/// for this key, or [`Error::CapsuleDecryption`] if the lead decrypts but
/// does not match the commitment.
pub fn detect_capsule_with_ivk(
    ivk: &IncomingViewingKey,
    receiver_key: &ReceiverKey,
    kem_ciphertext: &KemCiphertext,
    enc_lead: &[u8; COMPACT_CAPSULE_LEAD],
    rho: Rho,
    cmx: &ExtractedCapsuleCommitment,
) -> Result<Capsule> {
    finish_trial_decryption(
        detect_plaintext(receiver_key, kem_ciphertext, enc_lead, cmx),
        |diversifier| ivk.transmission_key(diversifier),
        rho,
        cmx,
    )
}

fn detect_plaintext(
    receiver_key: &ReceiverKey,
    kem_ciphertext: &KemCiphertext,
    enc_lead: &[u8; COMPACT_CAPSULE_LEAD],
    cmx: &ExtractedCapsuleCommitment,
) -> Result<CapsulePlaintext> {
    let shared_secret = receiver_key.decapsulate(kem_ciphertext)?;
    let key = shared_secret.capsule_commitment_key(kem_ciphertext, &cmx.to_bytes());
    CapsulePlaintext::decode(&key.decrypt_lead(enc_lead))
}

/// Every trial reconstructs one commitment, even when authentication or
/// parsing failed. Unprepared callers also derive the recipient key here.
/// This balances expensive cryptographic work; it is not a constant-time API.
fn finish_trial_decryption(
    plaintext: Result<CapsulePlaintext>,
    transmission_key: impl FnOnce(&Diversifier) -> crypto::Result<DiversifiedTransmissionKey>,
    rho: Rho,
    cmx: &ExtractedCapsuleCommitment,
) -> Result<Capsule> {
    let (candidate, error) = match plaintext {
        Ok(plaintext) => (plaintext, None),
        Err(error) => (
            CapsulePlaintext {
                diversifier: Diversifier::from_bytes([0; DIVERSIFIER_LEN]),
                value: RawCoin::ZERO,
                rseed: RandomSeed::from_bytes([0; RANDOM_SEED_LEN]),
            },
            Some(error),
        ),
    };
    let pk_d = transmission_key(&candidate.diversifier)?;
    // Keep the reconstruction observable to the optimizer even when an earlier
    // error means its result will be discarded. This is workload balancing,
    // not a guarantee of constant-time execution.
    let checked = std::hint::black_box(finish_decryption(candidate, pk_d, rho, cmx));
    match error {
        Some(error) => Err(error),
        None => checked,
    }
}

/// Rebuilds the capsule and checks it against the action's public data.
fn finish_decryption(
    plaintext: CapsulePlaintext,
    pk_d: DiversifiedTransmissionKey,
    rho: Rho,
    cmx: &ExtractedCapsuleCommitment,
) -> Result<Capsule> {
    let capsule = Capsule::new(
        plaintext.diversifier,
        pk_d,
        plaintext.value,
        rho,
        plaintext.rseed,
    );

    if capsule.cmx()? != *cmx {
        return Err(Error::CapsuleDecryption("commitment mismatch"));
    }
    Ok(capsule)
}

/// The decrypted contents of a capsule ciphertext.
#[derive(Debug)]
struct CapsulePlaintext {
    diversifier: Diversifier,
    value: RawCoin,
    rseed: RandomSeed,
}

impl CapsulePlaintext {
    fn from_capsule(capsule: &Capsule) -> Self {
        Self {
            diversifier: *capsule.diversifier(),
            value: capsule.value(),
            rseed: capsule.rseed().clone(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(CAPSULE_PLAINTEXT_LEN);
        w.put_u8(PLAINTEXT_VERSION)
            .put(self.diversifier.as_bytes())
            .put_u64_le(self.value.raw())
            .put(self.rseed.as_bytes());
        w.into_bytes()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.take_u8()? != PLAINTEXT_VERSION {
            return Err(Error::CapsuleDecryption("unknown plaintext version"));
        }
        let diversifier = Diversifier::from_bytes(r.take_array()?);
        let value = RawCoin::from_raw(r.take_u64_le()?)?;
        let rseed = RandomSeed::from_bytes(r.take_array()?);
        r.finish()?;
        Ok(Self {
            diversifier,
            value,
            rseed,
        })
    }
}

/// Converts a ciphertext into its fixed-size array.
fn fixed<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| Error::Malformed("unexpected ciphertext length"))
}

#[cfg(test)]
mod tests {
    use crate::address::KryptosAddress as Address;
    use crate::amount::RawCoin;
    use crypto::encryption::ReceiverKey;
    use crypto::keys::{FullViewingKey, SpendingKey};
    use crypto::pallas;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    struct Party {
        ivk: IncomingViewingKey,
        receiver_key: ReceiverKey,
        address: Address,
    }

    fn party(rng: &mut ChaCha20Rng) -> Party {
        let fvk = FullViewingKey::derive(&SpendingKey::random(rng)).unwrap();
        let ivk = fvk.incoming_viewing_key().unwrap();
        let address = Address::derive(&fvk, Diversifier::random(rng)).unwrap();
        let (receiver_key, _) = fvk.receiver_key_for_diversifier(address.diversifier());
        Party {
            ivk,
            receiver_key,
            address,
        }
    }

    struct Scenario {
        rng: ChaCha20Rng,
        shared_secret: KemSharedSecret,
        receiver: Party,
        capsule: Capsule,
        cmx: ExtractedCapsuleCommitment,
        encrypted: EncryptedCapsule,
    }

    fn scenario(seed: u64) -> Scenario {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let receiver = party(&mut rng);
        let rho = Rho::from_base(pallas::Base::from(seed));
        let capsule = Capsule::new(
            *receiver.address.diversifier(),
            *receiver.address.pk_d(),
            RawCoin::from_raw(4_200).unwrap(),
            rho,
            RandomSeed::random(&mut rng),
        );
        let cmx = capsule.cmx().unwrap();
        let encrypted = encrypt_capsule(&capsule, receiver.address.kem_key(), &mut rng).unwrap();
        let shared_secret = receiver
            .receiver_key
            .decapsulate(encrypted.kem_ciphertext())
            .unwrap();
        Scenario {
            rng,
            shared_secret,
            receiver,
            capsule,
            cmx,
            encrypted,
        }
    }

    fn assert_same_capsule(a: &Capsule, b: &Capsule) {
        assert_eq!(a.diversifier(), b.diversifier());
        assert_eq!(a.pk_d(), b.pk_d());
        assert_eq!(a.value(), b.value());
        assert_eq!(a.rho(), b.rho());
        assert_eq!(a.rseed().as_bytes(), b.rseed().as_bytes());
    }

    #[test]
    fn authenticated_malformed_plaintext_is_rejected_after_trial_reconstruction() {
        let s = scenario(31);
        let key = s
            .shared_secret
            .capsule_commitment_key(s.encrypted.kem_ciphertext(), &s.cmx.to_bytes());
        let mut plaintext = CapsulePlaintext::from_capsule(&s.capsule).encode();
        plaintext[0] = 0xff;
        let bad = EncryptedCapsule::from_parts(
            s.encrypted.kem_ciphertext().clone(),
            fixed(key.encrypt(&plaintext)).unwrap(),
        );
        assert_eq!(
            decrypt_capsule_with_ivk(
                &s.receiver.ivk,
                &s.receiver.receiver_key,
                &bad,
                *s.capsule.rho(),
                &s.cmx
            )
            .unwrap_err(),
            Error::CapsuleDecryption("unknown plaintext version")
        );
        let lead = bad.enc_ciphertext()[..COMPACT_CAPSULE_LEAD]
            .try_into()
            .unwrap();
        assert_eq!(
            detect_capsule_with_ivk(
                &s.receiver.ivk,
                &s.receiver.receiver_key,
                bad.kem_ciphertext(),
                &lead,
                *s.capsule.rho(),
                &s.cmx
            )
            .unwrap_err(),
            Error::CapsuleDecryption("unknown plaintext version")
        );
    }

    #[test]
    fn sizes_are_fixed() {
        assert_eq!(
            CAPSULE_PLAINTEXT_LEN,
            1 + DIVERSIFIER_LEN + 8 + RANDOM_SEED_LEN
        );
        assert_eq!(CAPSULE_CIPHERTEXT_LEN, CAPSULE_PLAINTEXT_LEN + TAG_LEN);
    }

    #[test]
    fn receiver_decrypts_with_ivk() {
        let s = scenario(1);
        let capsule = decrypt_capsule_with_ivk(
            &s.receiver.ivk,
            &s.receiver.receiver_key,
            &s.encrypted,
            *s.capsule.rho(),
            &s.cmx,
        )
        .unwrap();
        assert_same_capsule(&capsule, &s.capsule);
    }

    #[test]
    fn kem_decryption_does_not_change_the_capsule_owner() {
        let mut s = scenario(23);
        let stranger = party(&mut s.rng);
        let encrypted =
            encrypt_capsule(&s.capsule, stranger.address.kem_key(), &mut s.rng).unwrap();
        let capsule = decrypt_capsule_with_ivk(
            &s.receiver.ivk,
            &stranger.receiver_key,
            &encrypted,
            *s.capsule.rho(),
            &s.cmx,
        )
        .unwrap();
        assert_same_capsule(&capsule, &s.capsule);
        assert_eq!(
            decrypt_capsule_with_ivk(
                &stranger.ivk,
                &stranger.receiver_key,
                &encrypted,
                *s.capsule.rho(),
                &s.cmx,
            )
            .unwrap_err(),
            Error::CapsuleDecryption("commitment mismatch")
        );

        let prepared = PreparedIvk::new(&s.receiver.ivk, *s.capsule.diversifier()).unwrap();
        assert_same_capsule(
            &prepared
                .decrypt_capsule(&stranger.receiver_key, &encrypted, *s.capsule.rho(), &s.cmx)
                .unwrap(),
            &s.capsule,
        );
        let wrong = PreparedIvk::new(&stranger.ivk, *s.capsule.diversifier()).unwrap();
        assert!(wrong
            .decrypt_capsule(&stranger.receiver_key, &encrypted, *s.capsule.rho(), &s.cmx,)
            .is_err());
        let lead = encrypted.enc_ciphertext()[..COMPACT_CAPSULE_LEAD]
            .try_into()
            .unwrap();
        assert!(wrong
            .detect_capsule(
                &stranger.receiver_key,
                encrypted.kem_ciphertext(),
                &lead,
                *s.capsule.rho(),
                &s.cmx,
            )
            .is_err());
    }

    #[test]
    fn wrong_keys_fail_to_decrypt() {
        let mut s = scenario(3);
        let stranger = party(&mut s.rng);
        let (stranger_receiver, _) = FullViewingKey::derive(&SpendingKey::random(&mut s.rng))
            .unwrap()
            .receiver_key_for_diversifier(s.capsule.diversifier());
        let ivk_result = decrypt_capsule_with_ivk(
            &stranger.ivk,
            &stranger_receiver,
            &s.encrypted,
            *s.capsule.rho(),
            &s.cmx,
        );
        assert_eq!(
            ivk_result.unwrap_err(),
            Error::Crypto(crypto::Error::DecryptionFailed)
        );
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let s = scenario(5);
        let mut enc = *s.encrypted.enc_ciphertext();
        enc[10] ^= 1;
        let tampered = EncryptedCapsule::from_parts(s.encrypted.kem_ciphertext().clone(), enc);
        assert!(decrypt_capsule_with_ivk(
            &s.receiver.ivk,
            &s.receiver.receiver_key,
            &tampered,
            *s.capsule.rho(),
            &s.cmx
        )
        .is_err());
    }

    #[test]
    fn mismatched_commitment_is_rejected() {
        let s = scenario(6);
        let wrong_cmx = ExtractedCapsuleCommitment::from_bytes(&[1; 32]).unwrap();
        let result = decrypt_capsule_with_ivk(
            &s.receiver.ivk,
            &s.receiver.receiver_key,
            &s.encrypted,
            *s.capsule.rho(),
            &wrong_cmx,
        );
        assert_eq!(
            result.unwrap_err(),
            Error::Crypto(crypto::Error::DecryptionFailed)
        );
    }

    #[test]
    fn mismatched_rho_is_rejected() {
        // A different rho changes the commitment, so the cmx check catches it.
        let s = scenario(7);
        let other_rho = Rho::from_base(pallas::Base::from(999u64));
        assert!(decrypt_capsule_with_ivk(
            &s.receiver.ivk,
            &s.receiver.receiver_key,
            &s.encrypted,
            other_rho,
            &s.cmx
        )
        .is_err());
    }

    #[test]
    fn plaintext_roundtrips_and_rejects_bad_version_and_length() {
        let s = scenario(8);
        let encoded = CapsulePlaintext::from_capsule(&s.capsule).encode();
        assert_eq!(encoded.len(), CAPSULE_PLAINTEXT_LEN);
        let decoded = CapsulePlaintext::decode(&encoded).unwrap();
        assert_eq!(decoded.value, s.capsule.value());

        let mut bad_version = encoded.clone();
        bad_version[0] = 0x02;
        assert_eq!(
            CapsulePlaintext::decode(&bad_version).unwrap_err(),
            Error::CapsuleDecryption("unknown plaintext version")
        );
        assert!(matches!(
            CapsulePlaintext::decode(&encoded[..10]),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn plaintext_accepts_the_full_raw_amount_range() {
        let s = scenario(9);
        let mut encoded = CapsulePlaintext::from_capsule(&s.capsule).encode();
        encoded[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            CapsulePlaintext::decode(&encoded).unwrap().value.raw(),
            u64::MAX
        );
    }

    #[test]
    fn encrypted_capsule_roundtrips_and_rejects_previous_formats() {
        let s = scenario(11);
        let bytes = s.encrypted.to_vec();
        assert_eq!(bytes.len(), ENCRYPTED_CAPSULE_LEN);
        assert_eq!(bytes.len(), 1 + KEM_CIPHERTEXT_LEN + CAPSULE_CIPHERTEXT_LEN);
        assert_eq!(bytes[0], ENCRYPTED_CAPSULE_VERSION);
        assert_eq!(
            EncryptedCapsule::from_slice(&bytes),
            Ok(s.encrypted.clone())
        );
        for old_version in [2, 3] {
            let mut old = bytes.clone();
            old[0] = old_version;
            assert_eq!(
                EncryptedCapsule::from_slice(&old),
                Err(Error::Malformed("unsupported encrypted-capsule version"))
            );
        }
        assert!(EncryptedCapsule::from_slice(&bytes[..bytes.len() - 1]).is_err());
    }
}
