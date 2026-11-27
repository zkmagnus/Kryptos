//! Scanning, capsule management and transaction building.
//!
//! - [`seed`]: BIP 39 seed phrases, the human backup of a spending key.
//! - [`keys`]: a wallet's key material from a spending key.
//! - [`scan`]: trial decryption of one block's actions.
//! - [`tree`]: the sharded witness tree, pruned to what owned capsules need.
//! - [`wallet`]: the persistent wallet: witness tree, owned capsules, spent
//!   status, scanned heights, reorg rollback and witnesses.
//! - [`spend`]: selects capsules and builds a payment.
//!
//! Wallet files encrypt the complete redb database with a user password.
//! Portable JSON backups remain a separate plaintext format and need the same
//! protection as the live wallet.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

mod encrypted_file;
mod error;
pub mod keys;
pub mod operations;
pub mod scan;
pub mod seed;
pub mod spend;
pub mod tree;
pub mod wallet;

pub use error::Error;

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;
