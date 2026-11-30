//! Note plaintext layout, encryption, and trial decryption.
//!
//! ```text
//! note plaintext  = version(1) || d(11) || value(8 LE) || rseed(32)
//! ```
//!
//! The receiver agrees with the ephemeral Pallas key and uses `ivk` to reconstruct
//! the recipient. It rebuilds the note and checks it against the public
//! commitment.

use crypto::commitment::NoteCommitment;
use crypto::encryption::{
    EncryptionCiphertext, EncryptionPublicKey, EncryptionSecretKey, EncryptionSharedSecret,
    ENCRYPTION_CIPHERTEXT_LEN, TAG_LEN,
};
use crypto::keys::{
    DiversifiedEncryptionPublicKey, Diversifier, IncomingViewingKey, NullifierKey, DIVERSIFIER_LEN,
};
use crypto::pallas;
use rand_core::{CryptoRng, RngCore};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::amount::RawCoin;
use crate::bytes::{Encodable, Reader, Writer};
use crate::note::{Note, RandomSeed, Rho, RANDOM_SEED_LEN};
use crate::nullifier::Nullifier;
use crate::{Error, Result};

/// The only plaintext version currently defined.
const PLAINTEXT_VERSION: u8 = 0x01;
/// Version of the recipient-only encrypted note encoding using Pallas agreement.
pub const ENCRYPTED_NOTE_VERSION: u8 = 1;

/// Byte length of a note plaintext.
pub const NOTE_PLAINTEXT_LEN: usize = 1 + DIVERSIFIER_LEN + 8 + RANDOM_SEED_LEN;
/// Byte length of a note ciphertext.
pub const NOTE_CIPHERTEXT_LEN: usize = NOTE_PLAINTEXT_LEN + TAG_LEN;
/// Byte length of an encoded [`EncryptedNote`].
pub const ENCRYPTED_NOTE_LEN: usize = 1 + ENCRYPTION_CIPHERTEXT_LEN + NOTE_CIPHERTEXT_LEN;
/// Bytes of the note ciphertext a light client needs to detect and
/// rebuild a note: version, diversifier, value and seed.
pub const COMPACT_NOTE_LEAD: usize = 1 + DIVERSIFIER_LEN + 8 + RANDOM_SEED_LEN;

/// The encrypted form of a note as it appears in an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNote {
    encryption_ciphertext: EncryptionCiphertext,
    enc_ciphertext: [u8; NOTE_CIPHERTEXT_LEN],
}

impl EncryptedNote {
    /// The ephemeral Pallas encryption key sent to the receiver.
    pub fn encryption_ciphertext(&self) -> &EncryptionCiphertext {
        &self.encryption_ciphertext
    }

    /// The note ciphertext.
    pub fn enc_ciphertext(&self) -> &[u8; NOTE_CIPHERTEXT_LEN] {
        &self.enc_ciphertext
    }

    /// Builds from parts already validated elsewhere.
    pub fn from_parts(
        encryption_ciphertext: EncryptionCiphertext,
        enc_ciphertext: [u8; NOTE_CIPHERTEXT_LEN],
    ) -> Self {
        Self {
            encryption_ciphertext,
            enc_ciphertext,
        }
    }
}

impl Encodable for EncryptedNote {
    fn write(&self, w: &mut Writer) {
        w.put_u8(ENCRYPTED_NOTE_VERSION)
            .put(&self.encryption_ciphertext.to_bytes())
            .put(&self.enc_ciphertext);
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        if r.take_u8()? != ENCRYPTED_NOTE_VERSION {
            return Err(Error::Malformed("unsupported encrypted-note version"));
        }
        let encryption_ciphertext =
            EncryptionCiphertext::from_bytes(r.take(ENCRYPTION_CIPHERTEXT_LEN)?)?;
        Ok(Self::from_parts(encryption_ciphertext, r.take_array()?))
    }
}

/// Encrypts `note` for its recipient.
///
/// # Errors
/// Fails if key agreement or fixed-size encryption fails.
pub fn encrypt_note(
    note: &Note,
    ek: &EncryptionPublicKey,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<EncryptedNote> {
    let (encryption_ciphertext, shared_secret) = ek.encapsulate(rng)?;
    encrypt_note_with_key(note, encryption_ciphertext, &shared_secret)
}

fn encrypt_note_with_key(
    note: &Note,
    encryption_ciphertext: EncryptionCiphertext,
    shared_secret: &EncryptionSharedSecret,
) -> Result<EncryptedNote> {
    let cmx = note.commitment().to_bytes();
    let key = shared_secret.note_commitment_key(&encryption_ciphertext, &cmx);
    let plaintext = NotePlaintext::from_note(note).encode();
    let enc_ciphertext = fixed(key.encrypt(plaintext.as_ref()))?;

    Ok(EncryptedNote {
        encryption_ciphertext,
        enc_ciphertext,
    })
}

/// A fixed-size candidate together with its masked detection result.
///
/// The candidate must only be accepted when its validity mask is set. Invalid
/// trials still carry a candidate so their reconstruction and selection do not
/// need authentication-dependent branches or allocations.
#[derive(Clone)]
pub struct MaskedNote {
    candidate: Note,
    commitment: pallas::Base,
    valid: Choice,
}

impl MaskedNote {
    /// Initializes a selection slot with a validly formed, unowned fallback.
    ///
    /// The fallback is never reported as a match unless a later valid trial is
    /// selected. Note construction has already validated its diversifier.
    pub fn new_fallback(candidate: Note) -> Self {
        let commitment = *candidate.commitment().inner();
        Self {
            candidate,
            commitment,
            valid: Choice::from(0),
        }
    }

    /// Selects every candidate field when the trial is valid and active.
    ///
    /// All fields are traversed regardless of the masks. A false mask preserves
    /// the current slot, including when an earlier candidate already matched.
    #[allow(clippy::indexing_slicing)] // Array indices are fixed public positions.
    pub fn conditional_assign(&mut self, other: &Self, active: Choice) {
        let select = other.valid & active;
        let diversifier = Diversifier::from_bytes(std::array::from_fn(|i| {
            u8::conditional_select(
                &self.candidate.diversifier().as_bytes()[i],
                &other.candidate.diversifier().as_bytes()[i],
                select,
            )
        }));
        let g_d =
            pallas::Point::conditional_select(self.candidate.g_d(), other.candidate.g_d(), select);
        let pk_d = DiversifiedEncryptionPublicKey::conditional_select(
            self.candidate.pk_d(),
            other.candidate.pk_d(),
            select,
        );
        // Every u64 is a representable amount; from_raw cannot fail.
        let value = RawCoin::from_raw(u64::conditional_select(
            &self.candidate.value().raw(),
            &other.candidate.value().raw(),
            select,
        ))
        .unwrap_or(RawCoin::ZERO);
        let rho = Rho::from_base(pallas::Base::conditional_select(
            self.candidate.rho().inner(),
            other.candidate.rho().inner(),
            select,
        ));
        let rseed = Zeroizing::new(std::array::from_fn(|i| {
            u8::conditional_select(
                &self.candidate.rseed().as_bytes()[i],
                &other.candidate.rseed().as_bytes()[i],
                select,
            )
        }));
        self.candidate = Note::from_validated_parts(
            diversifier,
            g_d,
            pk_d,
            value,
            rho,
            RandomSeed::from_bytes(*rseed),
        );
        self.commitment =
            pallas::Base::conditional_select(&self.commitment, &other.commitment, select);
        self.valid |= select;
    }

    /// Computes a nullifier with the already reconstructed commitment.
    ///
    /// This avoids deriving a curve point from a match-selected diversifier.
    /// Compute it for both matching and nonmatching slots before release.
    pub fn nullifier(&self, nk: &NullifierKey) -> Nullifier {
        Nullifier::from_base(&crypto::poseidon::nullifier(
            &nk.expose(),
            self.candidate.rho().inner(),
            &self.candidate.psi(),
            &self.commitment,
        ))
    }

    /// Returns the selected candidate and mask at an explicit release boundary.
    ///
    /// Callers must retain the mask until fixed-work detection is complete and
    /// must never persist or credit a candidate whose mask is false.
    pub fn into_parts(self) -> (Note, Choice) {
        (self.candidate, self.valid)
    }
}

/// Recipient data derived once for the diversifier of a scan candidate.
pub struct PreparedIvk {
    diversifier: Diversifier,
    pk_d: DiversifiedEncryptionPublicKey,
    g_d: pallas::Point,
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
            g_d: diversifier.base()?,
        })
    }

    /// Reconstructs a full trial using fixed buffers and a masked result.
    ///
    /// Authentication, plaintext version, recipient and commitment failures all
    /// clear the result mask. They do not shorten reconstruction or return an
    /// error. This primitive does not by itself make a whole scanner constant
    /// time; callers must also select and release its result appropriately.
    ///
    /// # Panics
    /// Panics only if the backend violates its agreement invariant for validated
    /// nonidentity public keys. Authentication failures clear the validity mask.
    #[allow(clippy::indexing_slicing)] // Ciphertext and tag have fixed public sizes.
    pub fn trial_decrypt_note(
        &self,
        receiver_key: &EncryptionSecretKey,
        encrypted: &EncryptedNote,
        rho: Rho,
        cmx: &NoteCommitment,
    ) -> MaskedNote {
        // Public keys are validated before construction, so agreement cannot
        // fail even when this receiver is not the intended recipient.
        let shared_secret = receiver_key
            .decapsulate(&encrypted.encryption_ciphertext)
            .expect("agreement with a validated public key is infallible");
        let key =
            shared_secret.note_commitment_key(&encrypted.encryption_ciphertext, &cmx.to_bytes());
        let (ciphertext, tag) = encrypted.enc_ciphertext.split_at(NOTE_PLAINTEXT_LEN);
        let ciphertext = std::array::from_fn(|i| ciphertext[i]);
        let tag = std::array::from_fn(|i| tag[i]);
        let (plaintext, authenticated) = key.decrypt_trial::<NOTE_PLAINTEXT_LEN>(&ciphertext, &tag);
        self.finish_masked_trial(&plaintext, authenticated, rho, cmx)
    }

    /// Reconstructs a compact trial using fixed buffers and a masked result.
    ///
    /// A compact lead has no authentication tag. Recipient, plaintext version
    /// and reconstructed commitment must all match before its mask is set.
    ///
    /// # Panics
    /// Panics only if the backend violates its agreement invariant for validated
    /// nonidentity public keys. Commitment failures clear the validity mask.
    pub fn trial_detect_note(
        &self,
        receiver_key: &EncryptionSecretKey,
        encryption_ciphertext: &EncryptionCiphertext,
        enc_lead: &[u8; COMPACT_NOTE_LEAD],
        rho: Rho,
        cmx: &NoteCommitment,
    ) -> MaskedNote {
        let shared_secret = receiver_key
            .decapsulate(encryption_ciphertext)
            .expect("agreement with a validated public key is infallible");
        let key = shared_secret.note_commitment_key(encryption_ciphertext, &cmx.to_bytes());
        let plaintext = key.decrypt_lead_fixed(enc_lead);
        self.finish_masked_trial(&plaintext, Choice::from(1), rho, cmx)
    }

    #[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn finish_masked_trial(
        &self,
        plaintext: &[u8; NOTE_PLAINTEXT_LEN],
        authenticated: Choice,
        rho: Rho,
        cmx: &NoteCommitment,
    ) -> MaskedNote {
        const VALUE_OFFSET: usize = 1 + DIVERSIFIER_LEN;
        const RSEED_OFFSET: usize = VALUE_OFFSET + 8;
        let diversifier: [u8; DIVERSIFIER_LEN] = std::array::from_fn(|i| plaintext[1 + i]);
        let raw_value = u64::from_le_bytes(std::array::from_fn(|i| plaintext[VALUE_OFFSET + i]));
        let rseed = Zeroizing::new(std::array::from_fn(|i| plaintext[RSEED_OFFSET + i]));
        // All u64 values and all 32-byte seeds are representable. Use the
        // prepared recipient so invalid plaintext never triggers hash-to-curve.
        let candidate = Note::from_validated_parts(
            self.diversifier,
            self.g_d,
            self.pk_d,
            RawCoin::from_raw(raw_value).unwrap_or(RawCoin::ZERO),
            rho,
            RandomSeed::from_bytes(*rseed),
        );
        let commitment = candidate.commitment();
        let valid = authenticated
            & plaintext[0].ct_eq(&PLAINTEXT_VERSION)
            & diversifier.ct_eq(self.diversifier.as_bytes())
            & commitment.to_bytes().ct_eq(&cmx.to_bytes());
        MaskedNote {
            candidate,
            commitment: *commitment.inner(),
            valid,
        }
    }

    /// Trials a full ciphertext and checks its commitment and recipient.
    ///
    /// # Errors
    /// Fails if the ciphertext or recipient does not match the prepared address.
    pub fn decrypt_note(
        &self,
        receiver_key: &EncryptionSecretKey,
        encrypted: &EncryptedNote,
        rho: Rho,
        cmx: &NoteCommitment,
    ) -> Result<Note> {
        self.finish_trial(decrypt_plaintext(receiver_key, encrypted, cmx), rho, cmx)
    }

    /// Trials a compact ciphertext and checks its commitment and recipient.
    ///
    /// # Errors
    /// Fails if the compact lead or recipient does not match the prepared address.
    pub fn detect_note(
        &self,
        receiver_key: &EncryptionSecretKey,
        encryption_ciphertext: &EncryptionCiphertext,
        enc_lead: &[u8; COMPACT_NOTE_LEAD],
        rho: Rho,
        cmx: &NoteCommitment,
    ) -> Result<Note> {
        self.finish_trial(
            detect_plaintext(receiver_key, encryption_ciphertext, enc_lead, cmx),
            rho,
            cmx,
        )
    }

    fn finish_trial(
        &self,
        plaintext: Result<NotePlaintext>,
        rho: Rho,
        cmx: &NoteCommitment,
    ) -> Result<Note> {
        let note = finish_trial_decryption(plaintext, |_| Ok(self.pk_d), rho, cmx)?;
        if note.diversifier() != &self.diversifier {
            return Err(Error::NoteDecryption("diversifier mismatch"));
        }
        Ok(note)
    }
}

/// Trial-decrypts as the receiver.
///
/// `rho` and `cmx` come from the action carrying the ciphertext.
///
/// # Errors
/// Returns [`crypto::Error::DecryptionFailed`] when the note is not
/// for this key, or [`Error::NoteDecryption`] if it decrypts but does not
/// match the action.
pub fn decrypt_note_with_ivk(
    ivk: &IncomingViewingKey,
    receiver_key: &EncryptionSecretKey,
    encrypted: &EncryptedNote,
    rho: Rho,
    cmx: &NoteCommitment,
) -> Result<Note> {
    finish_trial_decryption(
        decrypt_plaintext(receiver_key, encrypted, cmx),
        |diversifier| ivk.transmission_key(diversifier),
        rho,
        cmx,
    )
}

fn decrypt_plaintext(
    receiver_key: &EncryptionSecretKey,
    encrypted: &EncryptedNote,
    cmx: &NoteCommitment,
) -> Result<NotePlaintext> {
    let shared_secret = receiver_key.decapsulate(&encrypted.encryption_ciphertext)?;
    let key = shared_secret.note_commitment_key(&encrypted.encryption_ciphertext, &cmx.to_bytes());
    let plaintext = Zeroizing::new(
        key.decrypt(&encrypted.enc_ciphertext)
            .map_err(Error::from)?,
    );
    NotePlaintext::decode(&plaintext)
}

/// Detects and rebuilds a note from the leading bytes of its ciphertext,
/// as a light client does over a compact block.
///
/// The lead is decrypted with the receiver's key but not authenticated,
/// so the note is accepted only once it matches the action's commitment.
///
/// # Errors
/// Returns [`crypto::Error::DecryptionFailed`] when the note is not
/// for this key, or [`Error::NoteDecryption`] if the lead decrypts but
/// does not match the commitment.
pub fn detect_note_with_ivk(
    ivk: &IncomingViewingKey,
    receiver_key: &EncryptionSecretKey,
    encryption_ciphertext: &EncryptionCiphertext,
    enc_lead: &[u8; COMPACT_NOTE_LEAD],
    rho: Rho,
    cmx: &NoteCommitment,
) -> Result<Note> {
    finish_trial_decryption(
        detect_plaintext(receiver_key, encryption_ciphertext, enc_lead, cmx),
        |diversifier| ivk.transmission_key(diversifier),
        rho,
        cmx,
    )
}

fn detect_plaintext(
    receiver_key: &EncryptionSecretKey,
    encryption_ciphertext: &EncryptionCiphertext,
    enc_lead: &[u8; COMPACT_NOTE_LEAD],
    cmx: &NoteCommitment,
) -> Result<NotePlaintext> {
    let shared_secret = receiver_key.decapsulate(encryption_ciphertext)?;
    let key = shared_secret.note_commitment_key(encryption_ciphertext, &cmx.to_bytes());
    let plaintext = Zeroizing::new(key.decrypt_lead(enc_lead));
    NotePlaintext::decode(&plaintext)
}

/// Every trial reconstructs one commitment, even when authentication or
/// parsing failed. Unprepared callers also derive the recipient key here.
/// This balances expensive cryptographic work; it is not a constant-time API.
fn finish_trial_decryption(
    plaintext: Result<NotePlaintext>,
    transmission_key: impl FnOnce(&Diversifier) -> crypto::Result<DiversifiedEncryptionPublicKey>,
    rho: Rho,
    cmx: &NoteCommitment,
) -> Result<Note> {
    let (candidate, error) = match plaintext {
        Ok(plaintext) => (plaintext, None),
        Err(error) => (
            NotePlaintext {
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

/// Rebuilds the note and checks it against the action's public data.
fn finish_decryption(
    plaintext: NotePlaintext,
    pk_d: DiversifiedEncryptionPublicKey,
    rho: Rho,
    cmx: &NoteCommitment,
) -> Result<Note> {
    let note = Note::new(
        plaintext.diversifier,
        pk_d,
        plaintext.value,
        rho,
        plaintext.rseed,
    )?;

    if note.commitment() != *cmx {
        return Err(Error::NoteDecryption("commitment mismatch"));
    }
    Ok(note)
}

/// The decrypted contents of a note ciphertext.
struct NotePlaintext {
    diversifier: Diversifier,
    value: RawCoin,
    rseed: RandomSeed,
}

impl core::fmt::Debug for NotePlaintext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NotePlaintext(<redacted>)")
    }
}

impl NotePlaintext {
    fn from_note(note: &Note) -> Self {
        Self {
            diversifier: *note.diversifier(),
            value: note.value(),
            rseed: note.rseed().clone(),
        }
    }

    #[allow(clippy::indexing_slicing)] // Fixed offsets fit the plaintext array.
    fn encode(&self) -> Zeroizing<[u8; NOTE_PLAINTEXT_LEN]> {
        const VALUE_OFFSET: usize = 1 + DIVERSIFIER_LEN;
        const RSEED_OFFSET: usize = VALUE_OFFSET + 8;
        // Guard the complete plaintext before copying any secret into it. A
        // generic Writer would leave erasure to its caller and use a heap Vec.
        let mut encoded = Zeroizing::new([0; NOTE_PLAINTEXT_LEN]);
        encoded[0] = PLAINTEXT_VERSION;
        encoded[1..VALUE_OFFSET].copy_from_slice(self.diversifier.as_bytes());
        encoded[VALUE_OFFSET..RSEED_OFFSET].copy_from_slice(&self.value.raw().to_le_bytes());
        encoded[RSEED_OFFSET..].copy_from_slice(self.rseed.as_bytes());
        encoded
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.take_u8()? != PLAINTEXT_VERSION {
            return Err(Error::NoteDecryption("unknown plaintext version"));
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
    use crypto::encryption::EncryptionSecretKey;
    use crypto::keys::{FullViewingKey, SpendingKey};
    use crypto::pallas;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    struct Party {
        ivk: IncomingViewingKey,
        receiver_key: EncryptionSecretKey,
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
        shared_secret: EncryptionSharedSecret,
        receiver: Party,
        note: Note,
        cmx: NoteCommitment,
        encrypted: EncryptedNote,
    }

    fn scenario(seed: u64) -> Scenario {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let receiver = party(&mut rng);
        let rho = Rho::from_base(pallas::Base::from(seed));
        let note = Note::new(
            *receiver.address.diversifier(),
            *receiver.address.pk_d(),
            RawCoin::from_raw(4_200).unwrap(),
            rho,
            RandomSeed::random(&mut rng),
        )
        .unwrap();
        let cmx = note.commitment();
        let encrypted = encrypt_note(&note, receiver.address.encryption_key(), &mut rng).unwrap();
        let shared_secret = receiver
            .receiver_key
            .decapsulate(encrypted.encryption_ciphertext())
            .unwrap();
        Scenario {
            rng,
            shared_secret,
            receiver,
            note,
            cmx,
            encrypted,
        }
    }

    fn assert_same_note(a: &Note, b: &Note) {
        assert_eq!(a.diversifier(), b.diversifier());
        assert_eq!(a.g_d(), b.g_d());
        assert_eq!(a.g_d(), &a.diversifier().base().unwrap());
        assert_eq!(a.pk_d(), b.pk_d());
        assert_eq!(a.value(), b.value());
        assert_eq!(a.rho(), b.rho());
        assert_eq!(a.rseed().as_bytes(), b.rseed().as_bytes());
    }

    fn masked_trials(
        s: &Scenario,
        encrypted: &EncryptedNote,
        rho: Rho,
        cmx: &NoteCommitment,
    ) -> [MaskedNote; 2] {
        let prepared = PreparedIvk::new(&s.receiver.ivk, *s.note.diversifier()).unwrap();
        let lead = encrypted.enc_ciphertext()[..COMPACT_NOTE_LEAD]
            .try_into()
            .unwrap();
        [
            prepared.trial_decrypt_note(&s.receiver.receiver_key, encrypted, rho, cmx),
            prepared.trial_detect_note(
                &s.receiver.receiver_key,
                encrypted.encryption_ciphertext(),
                &lead,
                rho,
                cmx,
            ),
        ]
    }

    fn assert_invalid_trials(trials: [MaskedNote; 2]) {
        for trial in trials {
            assert!(!bool::from(trial.into_parts().1));
        }
    }

    fn encrypt_test_plaintext(
        s: &Scenario,
        plaintext: &[u8],
        cmx: &NoteCommitment,
    ) -> EncryptedNote {
        let key = s
            .shared_secret
            .note_commitment_key(s.encrypted.encryption_ciphertext(), &cmx.to_bytes());
        EncryptedNote::from_parts(
            s.encrypted.encryption_ciphertext().clone(),
            fixed(key.encrypt(plaintext)).unwrap(),
        )
    }

    #[test]
    fn masked_trials_preserve_valid_full_and_compact_notes_and_nullifiers() {
        let mut s = scenario(40);
        let fvk = FullViewingKey::derive(&SpendingKey::random(&mut s.rng)).unwrap();
        for trial in masked_trials(&s, &s.encrypted, *s.note.rho(), &s.cmx) {
            assert_eq!(trial.nullifier(fvk.nk()), s.note.nullifier(fvk.nk()));
            let (candidate, valid) = trial.into_parts();
            assert!(bool::from(valid));
            assert_same_note(&candidate, &s.note);
        }
    }

    #[test]
    fn masked_trials_reject_authenticated_bad_version_and_recipient_bytes() {
        let s = scenario(41);
        let original = NotePlaintext::from_note(&s.note).encode();
        for index in [0, 1, DIVERSIFIER_LEN] {
            let mut plaintext = original.clone();
            plaintext[index] ^= 0x80;
            // A valid AEAD tag and otherwise matching commitment do not bypass
            // the fixed version and diversifier checks.
            let bad = encrypt_test_plaintext(&s, plaintext.as_ref(), &s.cmx);
            assert_invalid_trials(masked_trials(&s, &bad, *s.note.rho(), &s.cmx));
        }
    }

    #[test]
    fn authenticated_amount_and_seed_changes_cannot_credit_an_unspendable_note() {
        let s = scenario(48);
        let prepared = PreparedIvk::new(&s.receiver.ivk, *s.note.diversifier()).unwrap();
        let original = NotePlaintext::from_note(&s.note).encode();
        // A sender can authenticate arbitrary plaintext with the shared key.
        // Both the amount and seed must still match the on-chain commitment.
        for index in [1 + DIVERSIFIER_LEN, 1 + DIVERSIFIER_LEN + 8] {
            let mut plaintext = original.clone();
            plaintext[index] ^= 0x80;
            let bad = encrypt_test_plaintext(&s, plaintext.as_ref(), &s.cmx);
            let lead = bad.enc_ciphertext()[..COMPACT_NOTE_LEAD]
                .try_into()
                .unwrap();
            for result in [
                decrypt_note_with_ivk(
                    &s.receiver.ivk,
                    &s.receiver.receiver_key,
                    &bad,
                    *s.note.rho(),
                    &s.cmx,
                ),
                detect_note_with_ivk(
                    &s.receiver.ivk,
                    &s.receiver.receiver_key,
                    bad.encryption_ciphertext(),
                    &lead,
                    *s.note.rho(),
                    &s.cmx,
                ),
                prepared.decrypt_note(&s.receiver.receiver_key, &bad, *s.note.rho(), &s.cmx),
                prepared.detect_note(
                    &s.receiver.receiver_key,
                    bad.encryption_ciphertext(),
                    &lead,
                    *s.note.rho(),
                    &s.cmx,
                ),
            ] {
                assert_eq!(
                    result.unwrap_err(),
                    Error::NoteDecryption("commitment mismatch")
                );
            }
            assert_invalid_trials(masked_trials(&s, &bad, *s.note.rho(), &s.cmx));
        }
    }

    #[test]
    fn masked_trials_reject_wrong_receiver_and_prepared_public_key() {
        let mut s = scenario(42);
        let stranger = party(&mut s.rng);
        let prepared = PreparedIvk::new(&s.receiver.ivk, *s.note.diversifier()).unwrap();
        let wrong_prepared = PreparedIvk::new(&stranger.ivk, *s.note.diversifier()).unwrap();
        let lead = s.encrypted.enc_ciphertext()[..COMPACT_NOTE_LEAD]
            .try_into()
            .unwrap();
        for (candidate, receiver) in [
            (&prepared, &stranger.receiver_key),
            (&wrong_prepared, &s.receiver.receiver_key),
        ] {
            assert_invalid_trials([
                candidate.trial_decrypt_note(receiver, &s.encrypted, *s.note.rho(), &s.cmx),
                candidate.trial_detect_note(
                    receiver,
                    s.encrypted.encryption_ciphertext(),
                    &lead,
                    *s.note.rho(),
                    &s.cmx,
                ),
            ]);
        }
    }

    #[test]
    fn masked_trials_preserve_full_tag_and_compact_commitment_boundaries() {
        let mut s = scenario(43);
        let mut bytes = *s.encrypted.enc_ciphertext();
        bytes[NOTE_PLAINTEXT_LEN] ^= 1;
        let bad_tag = EncryptedNote::from_parts(s.encrypted.encryption_ciphertext().clone(), bytes);
        let [full, compact] = masked_trials(&s, &bad_tag, *s.note.rho(), &s.cmx);
        assert!(!bool::from(full.into_parts().1));
        // The compact format does not contain the tag. Its unchanged lead is
        // still valid because the commitment independently matches.
        assert!(bool::from(compact.into_parts().1));

        bytes[0] ^= 1;
        let bad_payload =
            EncryptedNote::from_parts(s.encrypted.encryption_ciphertext().clone(), bytes);
        assert_invalid_trials(masked_trials(&s, &bad_payload, *s.note.rho(), &s.cmx));

        // Another valid ephemeral key changes agreement without relying on a
        // byte mutation that may instead be rejected as an invalid curve point.
        let (ephemeral, _) = s
            .receiver
            .address
            .encryption_key()
            .encapsulate(&mut s.rng)
            .unwrap();
        assert_ne!(&ephemeral, s.encrypted.encryption_ciphertext());
        let bad_encryption = EncryptedNote::from_parts(ephemeral, *s.encrypted.enc_ciphertext());
        assert_invalid_trials(masked_trials(&s, &bad_encryption, *s.note.rho(), &s.cmx));
    }

    #[test]
    fn masked_trials_reject_commitment_and_rho_mismatches_after_valid_authentication() {
        let s = scenario(44);
        let wrong_cmx = NoteCommitment::from_bytes(&[1; 32]).unwrap();
        let plaintext = NotePlaintext::from_note(&s.note).encode();
        let encrypted = encrypt_test_plaintext(&s, plaintext.as_ref(), &wrong_cmx);
        assert_invalid_trials(masked_trials(&s, &encrypted, *s.note.rho(), &wrong_cmx));
        assert_invalid_trials(masked_trials(
            &s,
            &s.encrypted,
            Rho::from_base(pallas::Base::from(999)),
            &s.cmx,
        ));
    }

    #[test]
    fn masked_trials_accept_zero_and_maximum_u64_amounts() {
        let mut s = scenario(45);
        let prepared = PreparedIvk::new(&s.receiver.ivk, *s.note.diversifier()).unwrap();
        for value in [0, u64::MAX] {
            let note = Note::new(
                *s.note.diversifier(),
                *s.note.pk_d(),
                RawCoin::from_raw(value).unwrap(),
                *s.note.rho(),
                s.note.rseed().clone(),
            )
            .unwrap();
            let encrypted =
                encrypt_note(&note, s.receiver.address.encryption_key(), &mut s.rng).unwrap();
            let lead = encrypted.enc_ciphertext()[..COMPACT_NOTE_LEAD]
                .try_into()
                .unwrap();
            let cmx = note.commitment();
            for trial in [
                prepared.trial_decrypt_note(
                    &s.receiver.receiver_key,
                    &encrypted,
                    *note.rho(),
                    &cmx,
                ),
                prepared.trial_detect_note(
                    &s.receiver.receiver_key,
                    encrypted.encryption_ciphertext(),
                    &lead,
                    *note.rho(),
                    &cmx,
                ),
            ] {
                let (candidate, valid) = trial.into_parts();
                assert!(bool::from(valid));
                assert_same_note(&candidate, &note);
            }
        }
    }

    #[test]
    fn masked_selection_preserves_inactive_and_invalid_slots_and_selects_all_fields() {
        let mut first = scenario(46);
        let second = scenario(47);
        let fvk = FullViewingKey::derive(&SpendingKey::random(&mut first.rng)).unwrap();
        let valid_first = masked_trials(&first, &first.encrypted, *first.note.rho(), &first.cmx)
            .into_iter()
            .next()
            .unwrap();
        let valid_second =
            masked_trials(&second, &second.encrypted, *second.note.rho(), &second.cmx)
                .into_iter()
                .next()
                .unwrap();
        let mut selected = MaskedNote::new_fallback(first.note.clone());
        selected.conditional_assign(&valid_second, Choice::from(0));
        assert!(!bool::from(selected.clone().into_parts().1));
        assert_same_note(&selected.clone().into_parts().0, &first.note);
        assert_eq!(selected.nullifier(fvk.nk()), first.note.nullifier(fvk.nk()));

        selected.conditional_assign(&valid_second, Choice::from(1));
        assert!(bool::from(selected.clone().into_parts().1));
        assert_same_note(&selected.clone().into_parts().0, &second.note);
        assert_eq!(
            selected.nullifier(fvk.nk()),
            second.note.nullifier(fvk.nk())
        );

        let invalid = MaskedNote::new_fallback(first.note.clone());
        selected.conditional_assign(&invalid, Choice::from(1));
        assert!(bool::from(selected.clone().into_parts().1));
        assert_same_note(&selected.clone().into_parts().0, &second.note);

        selected.conditional_assign(&valid_first, Choice::from(1));
        assert_same_note(&selected.clone().into_parts().0, &first.note);
        assert_eq!(selected.nullifier(fvk.nk()), first.note.nullifier(fvk.nk()));
    }

    #[test]
    fn authenticated_malformed_plaintext_is_rejected_after_trial_reconstruction() {
        let s = scenario(31);
        let key = s
            .shared_secret
            .note_commitment_key(s.encrypted.encryption_ciphertext(), &s.cmx.to_bytes());
        let mut plaintext = NotePlaintext::from_note(&s.note).encode();
        plaintext[0] = 0xff;
        let bad = EncryptedNote::from_parts(
            s.encrypted.encryption_ciphertext().clone(),
            fixed(key.encrypt(plaintext.as_ref())).unwrap(),
        );
        assert_eq!(
            decrypt_note_with_ivk(
                &s.receiver.ivk,
                &s.receiver.receiver_key,
                &bad,
                *s.note.rho(),
                &s.cmx
            )
            .unwrap_err(),
            Error::NoteDecryption("unknown plaintext version")
        );
        let lead = bad.enc_ciphertext()[..COMPACT_NOTE_LEAD]
            .try_into()
            .unwrap();
        assert_eq!(
            detect_note_with_ivk(
                &s.receiver.ivk,
                &s.receiver.receiver_key,
                bad.encryption_ciphertext(),
                &lead,
                *s.note.rho(),
                &s.cmx
            )
            .unwrap_err(),
            Error::NoteDecryption("unknown plaintext version")
        );
    }

    #[test]
    fn sizes_are_fixed() {
        assert_eq!(
            NOTE_PLAINTEXT_LEN,
            1 + DIVERSIFIER_LEN + 8 + RANDOM_SEED_LEN
        );
        assert_eq!(NOTE_CIPHERTEXT_LEN, NOTE_PLAINTEXT_LEN + TAG_LEN);
        assert_eq!(ENCRYPTED_NOTE_LEN, 101);
    }

    #[test]
    fn receiver_decrypts_with_ivk() {
        let s = scenario(1);
        let note = decrypt_note_with_ivk(
            &s.receiver.ivk,
            &s.receiver.receiver_key,
            &s.encrypted,
            *s.note.rho(),
            &s.cmx,
        )
        .unwrap();
        assert_same_note(&note, &s.note);
    }

    #[test]
    fn encryption_decryption_does_not_change_the_note_owner() {
        let mut s = scenario(23);
        let stranger = party(&mut s.rng);
        let encrypted =
            encrypt_note(&s.note, stranger.address.encryption_key(), &mut s.rng).unwrap();
        let note = decrypt_note_with_ivk(
            &s.receiver.ivk,
            &stranger.receiver_key,
            &encrypted,
            *s.note.rho(),
            &s.cmx,
        )
        .unwrap();
        assert_same_note(&note, &s.note);
        assert_eq!(
            decrypt_note_with_ivk(
                &stranger.ivk,
                &stranger.receiver_key,
                &encrypted,
                *s.note.rho(),
                &s.cmx,
            )
            .unwrap_err(),
            Error::NoteDecryption("commitment mismatch")
        );

        let prepared = PreparedIvk::new(&s.receiver.ivk, *s.note.diversifier()).unwrap();
        assert_same_note(
            &prepared
                .decrypt_note(&stranger.receiver_key, &encrypted, *s.note.rho(), &s.cmx)
                .unwrap(),
            &s.note,
        );
        let wrong = PreparedIvk::new(&stranger.ivk, *s.note.diversifier()).unwrap();
        assert!(wrong
            .decrypt_note(&stranger.receiver_key, &encrypted, *s.note.rho(), &s.cmx,)
            .is_err());
        let lead = encrypted.enc_ciphertext()[..COMPACT_NOTE_LEAD]
            .try_into()
            .unwrap();
        assert!(wrong
            .detect_note(
                &stranger.receiver_key,
                encrypted.encryption_ciphertext(),
                &lead,
                *s.note.rho(),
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
            .receiver_key_for_diversifier(s.note.diversifier());
        let ivk_result = decrypt_note_with_ivk(
            &stranger.ivk,
            &stranger_receiver,
            &s.encrypted,
            *s.note.rho(),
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
        let tampered = EncryptedNote::from_parts(s.encrypted.encryption_ciphertext().clone(), enc);
        assert!(decrypt_note_with_ivk(
            &s.receiver.ivk,
            &s.receiver.receiver_key,
            &tampered,
            *s.note.rho(),
            &s.cmx
        )
        .is_err());
    }

    #[test]
    fn mismatched_commitment_is_rejected() {
        let s = scenario(6);
        let wrong_cmx = NoteCommitment::from_bytes(&[1; 32]).unwrap();
        let result = decrypt_note_with_ivk(
            &s.receiver.ivk,
            &s.receiver.receiver_key,
            &s.encrypted,
            *s.note.rho(),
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
        assert!(decrypt_note_with_ivk(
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
        let encoded = NotePlaintext::from_note(&s.note).encode();
        assert_eq!(encoded.len(), NOTE_PLAINTEXT_LEN);
        let decoded = NotePlaintext::decode(encoded.as_ref()).unwrap();
        assert_eq!(decoded.value, s.note.value());

        let mut bad_version = encoded.clone();
        bad_version[0] = 0x02;
        assert_eq!(
            NotePlaintext::decode(bad_version.as_ref()).unwrap_err(),
            Error::NoteDecryption("unknown plaintext version")
        );
        assert!(matches!(
            NotePlaintext::decode(&encoded[..10]),
            Err(Error::Malformed(_))
        ));
        let mut trailing = Zeroizing::new(encoded.to_vec());
        trailing.push(0);
        assert_eq!(
            NotePlaintext::decode(&trailing).unwrap_err(),
            Error::Malformed("trailing bytes")
        );
    }

    #[test]
    fn plaintext_debug_redacts_private_fields() {
        let s = scenario(49);
        assert_eq!(
            format!("{:?}", NotePlaintext::from_note(&s.note)),
            "NotePlaintext(<redacted>)"
        );
    }

    #[test]
    fn plaintext_accepts_the_full_raw_amount_range() {
        let s = scenario(9);
        let mut encoded = NotePlaintext::from_note(&s.note).encode();
        encoded[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            NotePlaintext::decode(encoded.as_ref()).unwrap().value.raw(),
            u64::MAX
        );
    }

    #[test]
    fn encrypted_note_roundtrips_and_rejects_previous_formats() {
        let s = scenario(11);
        let bytes = s.encrypted.to_vec();
        assert_eq!(bytes.len(), ENCRYPTED_NOTE_LEN);
        assert_eq!(
            bytes.len(),
            1 + ENCRYPTION_CIPHERTEXT_LEN + NOTE_CIPHERTEXT_LEN
        );
        assert_eq!(bytes[0], ENCRYPTED_NOTE_VERSION);
        assert_eq!(EncryptedNote::from_slice(&bytes), Ok(s.encrypted.clone()));
        for old_version in [2, 3] {
            let mut old = bytes.clone();
            old[0] = old_version;
            assert_eq!(
                EncryptedNote::from_slice(&old),
                Err(Error::Malformed("unsupported encrypted-note version"))
            );
        }
        assert!(EncryptedNote::from_slice(&bytes[..bytes.len() - 1]).is_err());
        let mut previous = vec![0; 1 + 1088 + NOTE_CIPHERTEXT_LEN];
        previous[0] = ENCRYPTED_NOTE_VERSION;
        // The historical version-1 value is structurally incompatible: its
        // 1,088-byte public key cannot be parsed as a 32-byte Pallas point.
        assert!(EncryptedNote::from_slice(&previous).is_err());
    }
}
