//! Engine-independent proof encodings, action witnesses, and public inputs.
//!
//! This crate does not generate or verify proofs. Those operations belong to
//! the ZK engine; decoding an envelope only establishes its byte framing.
#![deny(clippy::arithmetic_side_effects)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

pub mod action;
mod error;
pub mod proof;

pub use crypto::pallas::Base as Fp;
pub use error::Error;
pub use proof::{proof_len, ActionProofEnvelope, Proof, ACTION_PROOF_MAGIC};
