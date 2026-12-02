//! Proof bytes and canonical transaction envelope encoding.

use crate::Error;

/// `KRYP` marker for version 1 of the serialized action proof envelope.
pub const ACTION_PROOF_MAGIC: &[u8; 4] = b"KRYP";

/// Transaction proof envelope containing the action proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionProofEnvelope(Vec<u8>);

impl ActionProofEnvelope {
    /// Wraps a transfer proof with the version 1 marker.
    pub fn new(action: &Proof) -> Result<Self, Error> {
        if action.as_bytes().is_empty() {
            return Err(Error::CountMismatch);
        }
        let capacity = ACTION_PROOF_MAGIC
            .len()
            .checked_add(action.as_bytes().len())
            .ok_or(Error::InvalidProof)?;
        let mut bytes = Vec::with_capacity(capacity);
        bytes.extend_from_slice(ACTION_PROOF_MAGIC);
        bytes.extend_from_slice(action.as_bytes());
        Ok(Self(bytes))
    }

    /// Parses the canonical transaction proof envelope.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() <= ACTION_PROOF_MAGIC.len()
            || &bytes[..ACTION_PROOF_MAGIC.len()] != ACTION_PROOF_MAGIC
        {
            return Err(Error::InvalidProof);
        }
        Ok(Self(bytes))
    }

    /// The canonical serialized proof envelope.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the action proof carried by the envelope.
    pub fn proof(&self) -> Result<Proof, Error> {
        if self.0.len() <= ACTION_PROOF_MAGIC.len()
            || &self.0[..ACTION_PROOF_MAGIC.len()] != ACTION_PROOF_MAGIC
        {
            return Err(Error::InvalidProof);
        }
        Ok(Proof::from_bytes(
            self.0[ACTION_PROOF_MAGIC.len()..].to_vec(),
        ))
    }
}

/// The exact proof length for a bundle of `actions` actions, or `None` if
/// the count is not an allowed action class. Proof length is a
/// deterministic function of the circuit and the instance count; the
/// values are checked against real proofs by the circuit crate.
pub fn proof_len(actions: usize) -> Option<usize> {
    match actions {
        2 => Some(8_736),
        4 => Some(14_496),
        8 => Some(26_016),
        16 => Some(49_056),
        _ => None,
    }
}

/// Unverified proof bytes for one or more actions.
///
/// Constructing this value does not verify a proof or enforce an action class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof(Vec<u8>);

impl Proof {
    /// Wraps proof bytes received from the network.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The proof bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
