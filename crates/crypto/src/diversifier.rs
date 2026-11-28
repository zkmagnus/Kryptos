//! Diversifier indices and their format-preserving encryption.
//!
//! A wallet numbers its addresses with an 88-bit index. The index is
//! encrypted under the diversifier key with FF1-AES256 to produce the
//! 11-byte diversifier that appears in the address, so addresses look
//! random and unrelated while the wallet can still recover the index from
//! any of its own diversifiers.

use aes::Aes256;
use fpe::ff1::{NumeralString, Operations, FF1};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::{Diversifier, DIVERSIFIER_LEN};
use crate::{Error, Result};

/// Byte length of a diversifier key.
pub const DIVERSIFIER_KEY_LEN: usize = 32;

/// FF1 radix: the index is treated as a binary numeral string.
const FF1_RADIX: u32 = 2;

/// FF1 splits the fixed 88-bit address index into two 44-bit halves.
const FF1_HALF_BITS: usize = 44;
const FF1_HALF_BYTES: usize = 6;
const FF1_HALF_MASK: u64 = (1 << FF1_HALF_BITS) - 1;
const _: () = assert!(DIVERSIFIER_LEN * 8 == FF1_HALF_BITS * 2);

// The generic `BinaryNumeralString` implementation uses variable-width BigUint
// arithmetic on the secret AES round outputs. Keep the upstream FF1/AES rounds,
// but represent this fixed domain with fixed-width, fixed-work operations.
// These wrappers also erase their owned intermediate buffers on drop. This does
// not establish a whole-program or every-platform constant-time guarantee.
#[derive(Zeroize, ZeroizeOnDrop)]
struct Binary88([u8; DIVERSIFIER_LEN]);

#[derive(Zeroize, ZeroizeOnDrop)]
struct Binary44(u64);

impl NumeralString for Binary88 {
    type Ops = Binary44;

    fn is_valid(&self, radix: u32) -> bool {
        radix == FF1_RADIX
    }

    fn numeral_count(&self) -> usize {
        FF1_HALF_BITS * 2
    }

    #[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn split(&self) -> (Self::Ops, Self::Ops) {
        // Match BinaryNumeralString's little-endian input bit order and FF1's
        // big-endian numeral interpretation, including the shared nibble.
        let mut halves = [Binary44(0), Binary44(0)];
        for (half_index, half) in halves.iter_mut().enumerate() {
            for offset in 0..FF1_HALF_BITS {
                let bit = half_index * FF1_HALF_BITS + offset;
                half.0 = (half.0 << 1) | u64::from((self.0[bit / 8] >> (bit % 8)) & 1);
            }
        }
        // The wrappers implement Drop, so move them out through destructuring.
        let [first, second] = halves;
        (first, second)
    }

    #[allow(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::indexing_slicing
    )]
    fn concat(first: Self::Ops, second: Self::Ops) -> Self {
        let mut out = Self([0; DIVERSIFIER_LEN]);
        for (half_index, half) in [&first, &second].into_iter().enumerate() {
            for offset in 0..FF1_HALF_BITS {
                let bit = half_index * FF1_HALF_BITS + offset;
                // Masking to one bit makes the narrowing cast exact.
                let value = ((half.0 >> (FF1_HALF_BITS - 1 - offset)) & 1) as u8;
                out.0[bit / 8] |= value << (bit % 8);
            }
        }
        out
    }
}

impl Binary44 {
    fn round_value(other: impl Iterator<Item = u8>) -> u64 {
        // FF1 supplies exactly 12 bytes for a 44-bit half. Consume them all;
        // masking at each step gives NUM(other) mod 2^44 without big integers.
        other.fold(0, |value, byte| {
            ((value << 8) | u64::from(byte)) & FF1_HALF_MASK
        })
    }
}

impl Operations for Binary44 {
    type Bytes = Zeroizing<[u8; FF1_HALF_BYTES]>;

    fn numeral_count(&self) -> usize {
        FF1_HALF_BITS
    }

    #[allow(clippy::indexing_slicing)]
    fn to_be_bytes(&self, radix: u32, bytes: usize) -> Self::Bytes {
        // These dimensions depend only on the public fixed FF1 parameters.
        assert_eq!(radix, FF1_RADIX);
        assert_eq!(bytes, FF1_HALF_BYTES);
        let full = Zeroizing::new(self.0.to_be_bytes());
        let mut encoded = Zeroizing::new([0; FF1_HALF_BYTES]);
        encoded.copy_from_slice(&full[2..]);
        encoded
    }

    fn add_mod_exp(self, other: impl Iterator<Item = u8>, radix: u32, bits: usize) -> Self {
        assert_eq!(radix, FF1_RADIX);
        assert_eq!(bits, FF1_HALF_BITS);
        Self(self.0.wrapping_add(Self::round_value(other)) & FF1_HALF_MASK)
    }

    fn sub_mod_exp(self, other: impl Iterator<Item = u8>, radix: u32, bits: usize) -> Self {
        assert_eq!(radix, FF1_RADIX);
        assert_eq!(bits, FF1_HALF_BITS);
        Self(self.0.wrapping_sub(Self::round_value(other)) & FF1_HALF_MASK)
    }
}

/// An 88-bit little-endian address index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DiversifierIndex([u8; DIVERSIFIER_LEN]);

impl DiversifierIndex {
    /// Index zero, the wallet's default address.
    pub const ZERO: Self = Self([0u8; DIVERSIFIER_LEN]);

    /// Wraps raw little-endian bytes.
    pub fn from_bytes(bytes: [u8; DIVERSIFIER_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw little-endian bytes.
    pub fn as_bytes(&self) -> &[u8; DIVERSIFIER_LEN] {
        &self.0
    }

    /// The next index.
    ///
    /// # Errors
    /// Returns [`Error::DiversifierIndexOverflow`] at the end of the space.
    pub fn next(&self) -> Result<Self> {
        let mut bytes = self.0;
        for byte in &mut bytes {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                return Ok(Self(bytes));
            }
        }
        Err(Error::DiversifierIndexOverflow)
    }
}

impl From<u64> for DiversifierIndex {
    fn from(value: u64) -> Self {
        let mut bytes = [0u8; DIVERSIFIER_LEN];
        let (head, _) = bytes.split_at_mut(8);
        head.copy_from_slice(&value.to_le_bytes());
        Self(bytes)
    }
}

/// `dk`: the key that encrypts indices into diversifiers.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DiversifierKey([u8; DIVERSIFIER_KEY_LEN]);

impl DiversifierKey {
    /// Wraps raw bytes.
    pub fn from_bytes(bytes: [u8; DIVERSIFIER_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; DIVERSIFIER_KEY_LEN] {
        &self.0
    }

    fn cipher(&self) -> Result<FF1<Aes256>> {
        FF1::new(&self.0, FF1_RADIX).map_err(|_| Error::Internal("FF1 radix 2 rejected"))
    }

    /// The diversifier for `index`.
    ///
    /// # Errors
    /// Only on an internal failure of the cipher, which cannot happen for
    /// fixed-size input.
    pub fn diversifier(&self, index: DiversifierIndex) -> Result<Diversifier> {
        let plain = Binary88(*index.as_bytes());
        let cipher = self
            .cipher()?
            .encrypt(&[], &plain)
            .map_err(|_| Error::Internal("FF1 encrypt"))?;
        Ok(Diversifier::from_bytes(cipher.0))
    }

    /// Recovers the index of one of this key's diversifiers.
    ///
    /// Every 11-byte string decrypts to some index, so this does not prove
    /// ownership; the caller checks the resulting address.
    ///
    /// # Errors
    /// Only on an internal failure of the cipher.
    pub fn index(&self, diversifier: &Diversifier) -> Result<DiversifierIndex> {
        let cipher = Binary88(*diversifier.as_bytes());
        let plain = self
            .cipher()?
            .decrypt(&[], &cipher)
            .map_err(|_| Error::Internal("FF1 decrypt"))?;
        Ok(DiversifierIndex::from_bytes(plain.0))
    }
}

impl ConstantTimeEq for DiversifierKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl core::fmt::Debug for DiversifierKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DiversifierKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use fpe::ff1::BinaryNumeralString;
    use rand::{RngCore, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    use super::*;

    fn dk(byte: u8) -> DiversifierKey {
        DiversifierKey::from_bytes([byte; DIVERSIFIER_KEY_LEN])
    }

    fn assert_legacy_ff1_parity(key: &DiversifierKey, bytes: [u8; DIVERSIFIER_LEN]) {
        let cipher = key.cipher().unwrap();
        let legacy = BinaryNumeralString::from_bytes_le(&bytes);
        let legacy_encrypted = cipher.encrypt(&[], &legacy).unwrap().to_bytes_le();
        let index = DiversifierIndex::from_bytes(bytes);
        let diversified = key.diversifier(index).unwrap();
        assert_eq!(diversified.as_bytes().as_slice(), legacy_encrypted);
        assert_eq!(key.index(&diversified).unwrap(), index);

        // Also decrypt arbitrary full-width ciphertexts rather than only
        // ciphertexts produced by the new implementation.
        let legacy_decrypted = cipher.decrypt(&[], &legacy).unwrap().to_bytes_le();
        let diversifier = Diversifier::from_bytes(bytes);
        let recovered = key.index(&diversifier).unwrap();
        assert_eq!(recovered.as_bytes().as_slice(), legacy_decrypted);
        assert_eq!(key.diversifier(recovered).unwrap(), diversifier);
    }

    #[test]
    fn fixed_binary_split_and_concat_match_legacy_bit_order() {
        for bit in 0..DIVERSIFIER_LEN * 8 {
            let mut bytes = [0; DIVERSIFIER_LEN];
            bytes[bit / 8] = 1 << (bit % 8);
            let fixed = Binary88(bytes);
            let legacy = BinaryNumeralString::from_bytes_le(&bytes);
            let (first, second) = fixed.split();
            let (legacy_first, legacy_second) = legacy.split();
            assert_eq!(first.numeral_count(), legacy_first.numeral_count());
            assert_eq!(second.numeral_count(), legacy_second.numeral_count());
            assert_eq!(
                first.to_be_bytes(FF1_RADIX, FF1_HALF_BYTES).as_slice(),
                legacy_first.to_be_bytes(FF1_RADIX, FF1_HALF_BYTES)
            );
            assert_eq!(
                second.to_be_bytes(FF1_RADIX, FF1_HALF_BYTES).as_slice(),
                legacy_second.to_be_bytes(FF1_RADIX, FF1_HALF_BYTES)
            );
            assert_eq!(Binary88::concat(first, second).0, bytes);
        }
    }

    #[test]
    fn fixed_ff1_matches_legacy_for_edge_patterns_and_full_width_indices() {
        for key_byte in [0, 0xff, 0x55, 0xa5] {
            let key = dk(key_byte);
            for byte in [0, 1, 0xff, 0x55, 0xaa] {
                assert_legacy_ff1_parity(&key, [byte; DIVERSIFIER_LEN]);
            }
            for bit in 0..DIVERSIFIER_LEN * 8 {
                let mut bytes = [0; DIVERSIFIER_LEN];
                bytes[bit / 8] = 1 << (bit % 8);
                assert_legacy_ff1_parity(&key, bytes);
                for byte in &mut bytes {
                    *byte = !*byte;
                }
                assert_legacy_ff1_parity(&key, bytes);
            }
        }
    }

    #[test]
    fn fixed_ff1_matches_legacy_across_wallet_address_range() {
        let key = dk(0x42);
        for index in 0..4096u64 {
            assert_legacy_ff1_parity(&key, *DiversifierIndex::from(index).as_bytes());
        }
    }

    #[test]
    fn fixed_ff1_matches_legacy_with_random_keys_and_full_width_inputs() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x4646_315f_3838);
        for _ in 0..256 {
            let mut key_bytes = [0; DIVERSIFIER_KEY_LEN];
            let mut input = [0; DIVERSIFIER_LEN];
            rng.fill_bytes(&mut key_bytes);
            rng.fill_bytes(&mut input);
            assert_legacy_ff1_parity(&DiversifierKey::from_bytes(key_bytes), input);
        }
    }

    #[test]
    fn index_from_u64_is_little_endian() {
        let index = DiversifierIndex::from(0x0102u64);
        assert_eq!(index.as_bytes()[..2], [2, 1]);
        assert_eq!(index.as_bytes()[2..], [0; 9]);
    }

    #[test]
    fn next_increments_with_carry() {
        assert_eq!(
            DiversifierIndex::ZERO.next().unwrap(),
            DiversifierIndex::from(1)
        );
        assert_eq!(
            DiversifierIndex::from(0xFF).next().unwrap(),
            DiversifierIndex::from(0x100)
        );
        let last = DiversifierIndex::from_bytes([0xFF; DIVERSIFIER_LEN]);
        assert_eq!(last.next(), Err(Error::DiversifierIndexOverflow));
    }

    #[test]
    fn diversifier_roundtrips_through_index() {
        let key = dk(1);
        for i in [0u64, 1, 2, 1000, u64::MAX] {
            let index = DiversifierIndex::from(i);
            let d = key.diversifier(index).unwrap();
            assert_eq!(key.index(&d).unwrap(), index);
        }
    }

    #[test]
    fn diversifiers_are_deterministic_and_distinct() {
        let key = dk(2);
        let a = key.diversifier(DiversifierIndex::from(5)).unwrap();
        assert_eq!(a, key.diversifier(DiversifierIndex::from(5)).unwrap());
        assert_ne!(a, key.diversifier(DiversifierIndex::from(6)).unwrap());
        assert_ne!(a, dk(3).diversifier(DiversifierIndex::from(5)).unwrap());
    }

    #[test]
    fn diversifier_is_not_the_plain_index() {
        let index = DiversifierIndex::from(7);
        assert_ne!(
            dk(4).diversifier(index).unwrap().as_bytes(),
            index.as_bytes()
        );
    }

    #[test]
    fn key_is_redacted_and_compares_in_constant_time() {
        assert_eq!(format!("{:?}", dk(5)), "DiversifierKey(<redacted>)");
        assert!(bool::from(dk(5).ct_eq(&dk(5))));
        assert!(!bool::from(dk(5).ct_eq(&dk(6))));
    }
}
