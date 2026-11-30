//! The node: wires the chain, mempool, networking and miner together.
//!
//! - [`cli`]: the node daemon and wallet command-line interface.
//! - [`wallet_api`]: the authenticated wallet service over local standard I/O.
//! - [`config`]: what a node needs to start.
//! - [`dandelion`]: transaction stem/fluff routing and embargo state.
//! - [`node`]: the event loop that owns all state.
//! - [`net`]: listener, dialer and per-connection tasks.
//! - [`miner`]: the block template and mining task.
//! - [`rpc`]: the local line-oriented control socket.
//! - [`paths`]: per-user storage locations on Linux, macOS and Windows.
//! - [`shutdown`]: stop requests from Ctrl-C, service managers and Windows.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod api;
pub mod cli;
pub mod config;
pub mod dandelion;
mod discovery;
mod error;
mod headers;
pub mod logging;
pub mod metrics;
pub mod miner;
pub mod net;
pub mod node;
pub mod paths;
mod peers_file;
pub mod rpc;
pub mod shutdown;
mod sync_bodies;
pub mod tor;
pub mod wallet_api;

pub use error::Error;

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
