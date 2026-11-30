//! Diversified payment addresses.
//!
//! An address contains a diversifier, a diversified Pallas transmission key,
//! and an independent Pallas encryption key. Addresses derive a separate
//! encryption key per diversifier. Version-1 raw encoding is
//! `version || d || pk_d || ek`.
//! Text encoding is a network prefix followed by lowercase hexadecimal of the
//! raw address and a network-bound checksum.
use crypto::diversifier::DiversifierIndex;
use crypto::encoding::ENCODED_LEN;
use crypto::encryption::{EncryptionPublicKey, ENCRYPTION_KEY_LEN};
use crypto::hash::{blake2b_short, ADDRESS_CHECKSUM};
use crypto::keys::{DiversifiedEncryptionPublicKey, Diversifier, FullViewingKey, DIVERSIFIER_LEN};
use crypto::pallas;

use crate::bytes::{Encodable, Reader, Writer};
use crate::{Error, Result};

/// A chain network identifier used to bind payment address checksums.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// The main network.
    Mainnet,
    /// A test network.
    Testnet,
}

impl Network {
    /// The text prefix for this network's payment addresses.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Mainnet => "kr",
            Self::Testnet => "tkr",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Mainnet => b'd',
            Self::Testnet => b't',
        }
    }
}

/// Current raw address wire version, using independent Pallas encryption keys.
pub const ADDRESS_WIRE_VERSION: u8 = 1;
/// Length of the versioned raw address encoding.
pub const ADDRESS_LEN: usize = 1 + DIVERSIFIER_LEN + ENCODED_LEN + ENCRYPTION_KEY_LEN;
const CHECKSUM_LEN: usize = 4;

/// A shielded payment address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KryptosAddress {
    diversifier: Diversifier,
    pk_d: DiversifiedEncryptionPublicKey,
    ek: EncryptionPublicKey,
}

impl KryptosAddress {
    /// Derives an address with a separate encryption key for `diversifier`.
    ///
    /// # Errors
    /// Fails if the diversifier is invalid.
    pub fn derive(fvk: &FullViewingKey, diversifier: Diversifier) -> Result<Self> {
        let ek = fvk.receiver_key_for_diversifier(&diversifier).1;
        let ivk = fvk.incoming_viewing_key()?;
        let pk_d = ivk.transmission_key(&diversifier)?;
        Ok(Self {
            diversifier,
            pk_d,
            ek,
        })
    }

    /// The address at `index` of the wallet owning `fvk`.
    ///
    /// # Errors
    /// Fails if key derivation or the diversifier is invalid.
    pub fn from_index(fvk: &FullViewingKey, index: DiversifierIndex) -> Result<Self> {
        Self::derive(fvk, fvk.diversifier_key().diversifier(index)?)
    }

    /// Builds an address from already validated parts.
    pub(crate) fn from_parts(
        diversifier: Diversifier,
        pk_d: DiversifiedEncryptionPublicKey,
        ek: EncryptionPublicKey,
    ) -> Self {
        Self {
            diversifier,
            pk_d,
            ek,
        }
    }

    /// The diversifier.
    pub fn diversifier(&self) -> &Diversifier {
        &self.diversifier
    }

    /// The transmission key.
    pub fn pk_d(&self) -> &DiversifiedEncryptionPublicKey {
        &self.pk_d
    }

    /// The independent Pallas encryption key carried by this address.
    pub fn encryption_key(&self) -> &EncryptionPublicKey {
        &self.ek
    }

    /// The diversified base `g_d`.
    ///
    /// # Errors
    /// Fails if the diversifier is invalid.
    pub fn g_d(&self) -> Result<pallas::Point> {
        Ok(self.diversifier.base()?)
    }

    /// Version-1 raw encoding `version || d || pk_d || ek`.
    pub fn to_bytes(&self) -> [u8; ADDRESS_LEN] {
        let mut out = [0u8; ADDRESS_LEN];
        out[0] = ADDRESS_WIRE_VERSION;
        let (d, rest) = out[1..].split_at_mut(DIVERSIFIER_LEN);
        let (pk, ek) = rest.split_at_mut(ENCODED_LEN);
        d.copy_from_slice(self.diversifier.as_bytes());
        pk.copy_from_slice(&self.pk_d.to_bytes());
        ek.copy_from_slice(&self.ek.to_bytes());
        out
    }

    /// Parses the raw encoding, validating both parts.
    ///
    /// # Errors
    /// Fails on wrong length, unsupported version, invalid diversifier, or
    /// invalid key encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() == ADDRESS_LEN - 1 {
            return Err(Error::InvalidAddress(
                "unversioned address format is unsupported".into(),
            ));
        }
        let raw: &[u8; ADDRESS_LEN] = bytes
            .try_into()
            .map_err(|_| Error::InvalidAddress("wrong length".into()))?;
        if raw[0] != ADDRESS_WIRE_VERSION {
            return Err(Error::InvalidAddress("unsupported address version".into()));
        }
        let (d, rest) = raw[1..].split_at(DIVERSIFIER_LEN);
        let (pk, ek) = rest.split_at(ENCODED_LEN);
        let diversifier = Diversifier::from_bytes(array_from(d)?);
        diversifier.base()?;
        let pk_d = DiversifiedEncryptionPublicKey::from_bytes(&array_from::<ENCODED_LEN>(pk)?)?;
        let ek = EncryptionPublicKey::from_bytes(ek)?;
        Ok(Self::from_parts(diversifier, pk_d, ek))
    }

    /// Network prefix followed by lowercase hexadecimal of the address and checksum.
    pub fn encode(&self, network: Network) -> String {
        let raw = self.to_bytes();
        let checksum = blake2b_short(ADDRESS_CHECKSUM, &[&[network.tag()], &raw]);
        let mut payload = Vec::with_capacity(ADDRESS_LEN + CHECKSUM_LEN);
        payload.extend_from_slice(&raw);
        payload.extend_from_slice(&checksum[..CHECKSUM_LEN]);
        format!("{}{}", network.prefix(), hex_encode(&payload))
    }

    /// Parses the prefixed, lowercase, network-bound hexadecimal address form.
    ///
    /// # Errors
    /// Fails on wrong length, unsupported version, invalid hex, wrong network,
    /// checksum, diversifier, or key.
    pub fn decode(text: &str, network: Network) -> Result<Self> {
        let text = text
            .strip_prefix(network.prefix())
            .ok_or_else(|| Error::InvalidAddress("wrong network prefix".into()))?;
        if text.len() == (ADDRESS_LEN - 1 + CHECKSUM_LEN) * 2 {
            return Err(Error::InvalidAddress(
                "unversioned address format is unsupported".into(),
            ));
        }
        if text.len() != (ADDRESS_LEN + CHECKSUM_LEN) * 2 {
            return Err(Error::InvalidAddress("wrong length".into()));
        }

        let payload = hex_decode(text)?;
        let (raw, checksum) = payload.split_at(ADDRESS_LEN);
        let expected = blake2b_short(ADDRESS_CHECKSUM, &[&[network.tag()], raw]);
        if checksum != &expected[..CHECKSUM_LEN] {
            return Err(Error::InvalidAddress("checksum mismatch".into()));
        }
        Self::from_bytes(raw)
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hex_decode(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0 {
        return Err(Error::InvalidAddress("invalid hexadecimal length".into()));
    }

    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks_exact(2) {
        let high = hex_value(pair[0])
            .ok_or_else(|| Error::InvalidAddress("invalid hexadecimal character".into()))?;
        let low = hex_value(pair[1])
            .ok_or_else(|| Error::InvalidAddress("invalid hexadecimal character".into()))?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

// Each match arm restricts subtraction to its digit range; results are 0..=15.
#[allow(clippy::arithmetic_side_effects)]
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl Encodable for KryptosAddress {
    fn write(&self, w: &mut Writer) {
        w.put(&self.to_bytes());
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Self::from_bytes(r.take(ADDRESS_LEN)?)
    }
}

/// Copies a slice into a fixed array, or reports a length mismatch.
fn array_from<const N: usize>(slice: &[u8]) -> Result<[u8; N]> {
    slice
        .try_into()
        .map_err(|_| Error::InvalidAddress("wrong length".into()))
}

#[cfg(test)]
mod tests {
    use crypto::keys::{FullViewingKey, SpendingKey};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    pub(crate) fn address(seed: u64) -> KryptosAddress {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let fvk = FullViewingKey::derive(&SpendingKey::random(&mut rng)).unwrap();
        KryptosAddress::derive(&fvk, Diversifier::random(&mut rng)).unwrap()
    }

    #[test]
    fn raw_encoding_roundtrips() {
        let addr = address(1);
        assert_eq!(KryptosAddress::from_bytes(&addr.to_bytes()), Ok(addr));
    }

    #[test]
    fn raw_encoding_contains_both_ownership_parts_and_the_encryption_key() {
        let addr = address(27);
        let raw = addr.to_bytes();
        // Lock the active wire size: version byte, 11-byte diversifier,
        // 32-byte Pallas ownership key, and 32-byte Pallas encryption key.
        assert_eq!(ADDRESS_LEN, 76);
        assert_eq!(raw[0], ADDRESS_WIRE_VERSION);
        let (diversifier, rest) = raw[1..].split_at(DIVERSIFIER_LEN);
        let (pk_d, encryption_key) = rest.split_at(ENCODED_LEN);
        assert_eq!(diversifier, addr.diversifier().as_bytes());
        assert_eq!(pk_d, addr.pk_d().to_bytes());
        assert_eq!(encryption_key, addr.encryption_key().to_bytes());
        assert!(KryptosAddress::from_bytes(&addr.encryption_key().to_bytes()).is_err());
    }

    #[test]
    fn encodable_matches_raw_encoding() {
        let addr = address(9);
        assert_eq!(addr.to_vec(), addr.to_bytes().to_vec());
        assert_eq!(KryptosAddress::from_slice(&addr.to_vec()), Ok(addr));
    }

    #[test]
    fn raw_encoding_rejects_wrong_length_and_garbage() {
        assert!(KryptosAddress::from_bytes(&[0u8; ADDRESS_LEN - 1]).is_err());
        let mut garbage = [0xFF; ADDRESS_LEN];
        garbage[0] = ADDRESS_WIRE_VERSION;
        assert!(KryptosAddress::from_bytes(&garbage).is_err());
    }

    #[test]
    fn raw_encoding_rejects_unversioned_and_unknown_versions() {
        let address = address(34);
        let raw = address.to_bytes();
        assert!(KryptosAddress::from_bytes(&raw[1..]).is_err());

        let mut unknown = raw;
        unknown[0] = ADDRESS_WIRE_VERSION + 1;
        assert_eq!(
            KryptosAddress::from_bytes(&unknown),
            Err(Error::InvalidAddress("unsupported address version".into()))
        );
    }

    #[test]
    fn raw_encoding_rejects_identity_and_invalid_encryption_keys() {
        let address = address(33);
        let mut raw = address.to_bytes();
        let encryption_key_start = 1 + DIVERSIFIER_LEN + ENCODED_LEN;

        // All-zero encoding is the identity, which cannot establish a secret.
        raw[encryption_key_start..].fill(0);
        assert!(KryptosAddress::from_bytes(&raw).is_err());
        raw[encryption_key_start..].fill(0xff);
        assert!(KryptosAddress::from_bytes(&raw).is_err());
    }

    #[test]
    fn raw_encoding_rejects_previous_encryption_format() {
        // The previous ML-encryption public-key layout is rejected by its wire size,
        // even though it carried the historical version byte 1.
        let mut previous = vec![0; 1 + DIVERSIFIER_LEN + ENCODED_LEN + 1184];
        previous[0] = ADDRESS_WIRE_VERSION;
        assert!(KryptosAddress::from_bytes(&previous).is_err());
    }

    #[test]
    fn text_encoding_roundtrips_as_network_bound_hex() {
        let addr = address(2);
        let mainnet = addr.encode(Network::Mainnet);
        let test = addr.encode(Network::Testnet);
        assert_eq!(mainnet.len(), 2 + (ADDRESS_LEN + 4) * 2);
        assert_eq!(test.len(), 3 + (ADDRESS_LEN + 4) * 2);
        assert!(mainnet.starts_with("kr"));
        assert!(test.starts_with("tkr"));
        assert!(mainnet
            .strip_prefix("kr")
            .unwrap()
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(mainnet, test);
        assert_eq!(
            KryptosAddress::decode(&mainnet, Network::Mainnet),
            Ok(addr.clone())
        );
        assert_eq!(KryptosAddress::decode(&test, Network::Testnet), Ok(addr));
    }

    #[test]
    fn text_checksum_covers_the_wire_version_byte() {
        let address = address(36);
        let mut encoded = address.encode(Network::Mainnet);
        let version_start = Network::Mainnet.prefix().len();
        encoded.replace_range(version_start..version_start + 2, "02");

        assert_eq!(
            KryptosAddress::decode(&encoded, Network::Mainnet),
            Err(Error::InvalidAddress("checksum mismatch".into()))
        );
    }

    #[test]
    fn text_decoder_rejects_unversioned_addresses() {
        let address = address(35);
        let raw = address.to_bytes();
        let unversioned = &raw[1..];
        let checksum = blake2b_short(ADDRESS_CHECKSUM, &[&[Network::Mainnet.tag()], unversioned]);
        let mut payload = unversioned.to_vec();
        payload.extend_from_slice(&checksum[..CHECKSUM_LEN]);
        let text = format!("{}{}", Network::Mainnet.prefix(), hex_encode(&payload));

        assert_eq!(
            KryptosAddress::decode(&text, Network::Mainnet),
            Err(Error::InvalidAddress(
                "unversioned address format is unsupported".into()
            ))
        );
    }

    #[test]
    fn hex_addresses_reject_the_other_network() {
        let addr = address(2);
        let mainnet = addr.encode(Network::Mainnet);
        assert!(KryptosAddress::decode(&mainnet, Network::Testnet).is_err());
    }

    #[test]
    fn decoder_rejects_missing_or_replaced_prefix() {
        let mainnet = address(2).encode(Network::Mainnet);
        let payload = mainnet.strip_prefix("kr").unwrap();
        assert!(KryptosAddress::decode(payload, Network::Mainnet).is_err());
        assert!(KryptosAddress::decode(&format!("tkr{payload}"), Network::Testnet).is_err());
    }

    #[test]
    fn text_encoding_rejects_invalid_hex() {
        let mut text = address(3).encode(Network::Mainnet);
        let last = text.len().saturating_sub(1);
        text.replace_range(last.., "!");
        assert!(KryptosAddress::decode(&text, Network::Mainnet).is_err());
    }

    #[test]
    fn decoder_rejects_uppercase_hex_addresses() {
        let address = address(32);
        for network in [Network::Mainnet, Network::Testnet] {
            let lowercase = address.encode(network);
            let (prefix, payload) = lowercase.split_at(network.prefix().len());
            let letter = payload
                .chars()
                .find(char::is_ascii_lowercase)
                .expect("test address contains hexadecimal letters");
            let mixed_payload =
                payload.replacen(letter, &letter.to_ascii_uppercase().to_string(), 1);

            for invalid in [
                lowercase.to_ascii_uppercase(),
                format!("{prefix}{}", payload.to_ascii_uppercase()),
                format!("{prefix}{mixed_payload}"),
            ] {
                assert!(KryptosAddress::decode(&invalid, network).is_err());
            }
        }
    }

    #[test]
    fn hex_roundtrips_leading_zero_bytes() {
        for bytes in [&[][..], &[0][..], &[0, 0, 1][..], &[0, 0, 0, 255][..]] {
            let encoded = hex_encode(bytes);
            assert_eq!(hex_decode(&encoded).unwrap(), bytes);
        }
    }

    #[test]
    fn indexed_addresses_are_deterministic_distinct_and_recoverable() {
        let fvk = FullViewingKey::derive(&SpendingKey::random(&mut ChaCha20Rng::seed_from_u64(8)))
            .unwrap();
        let a0 = KryptosAddress::from_index(&fvk, DiversifierIndex::ZERO).unwrap();
        assert_eq!(
            a0,
            KryptosAddress::from_index(&fvk, DiversifierIndex::ZERO).unwrap()
        );
        let a1 = KryptosAddress::from_index(&fvk, DiversifierIndex::from(1)).unwrap();
        assert_ne!(a0, a1);
        assert_ne!(a0.encryption_key(), a1.encryption_key());
        let restored = FullViewingKey::from_bytes(&fvk.to_bytes()).unwrap();
        assert_eq!(
            a1,
            KryptosAddress::from_index(&restored, DiversifierIndex::from(1)).unwrap()
        );
        let recovered = fvk.diversifier_key().index(a1.diversifier()).unwrap();
        assert_eq!(recovered, DiversifierIndex::from(1));
    }

    #[test]
    fn different_diversifiers_give_different_addresses() {
        assert_ne!(address(6), address(7));
    }
}
