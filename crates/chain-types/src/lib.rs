//! Shared difficulty targets and cumulative proof of work.
//!
//! These types depend on neither the proof-of-work engine nor chain storage.
#![deny(clippy::arithmetic_side_effects)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

mod error;
pub mod target;

pub use error::Error;
pub use target::{ChainWork, Target, U256};
