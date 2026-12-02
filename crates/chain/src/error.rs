use thiserror::Error;

/// Errors produced by the chain layer.
#[derive(Debug, Error)]
pub enum Error {
    /// The block store failed.
    #[error(transparent)]
    Storage(#[from] storage::Error),
    /// A transaction or block violated a protocol rule.
    #[error(transparent)]
    Protocol(#[from] protocol::Error),
    /// A proof failed to verify.
    #[error(transparent)]
    Circuit(#[from] circuit::Error),
    /// A signature failed to verify.
    #[error(transparent)]
    Crypto(#[from] crypto::Error),
    /// RandomX could not initialize or calculate a proof-of-work hash.
    #[error(transparent)]
    RandomX(#[from] randomx_bindings::RandomxError),
    /// A header field is wrong.
    #[error("invalid header: {0}")]
    InvalidHeader(&'static str),
    /// A block body is wrong.
    #[error("invalid block: {0}")]
    InvalidBlock(&'static str),
    /// The block's parent is unknown.
    #[error("orphan block: parent unknown")]
    Orphan,
    /// The store was built under other consensus rules or another
    /// circuit, or under rules it did not record.
    #[error(
        "store was built under different or unrecorded consensus rules or circuit; delete it and resync"
    )]
    RulesMismatch,
    /// A compact target encoding is malformed.
    #[error("invalid compact target")]
    InvalidTarget,
    /// Validated work cannot fit in the cumulative 256-bit counter.
    #[error("chain work overflow")]
    ChainWorkOverflow,
    /// The mempool refused a transaction.
    #[error("mempool rejected the transaction: {0}")]
    Rejected(crate::mempool::Rejection),
}

impl From<chain_types::Error> for Error {
    fn from(error: chain_types::Error) -> Self {
        match error {
            chain_types::Error::InvalidTarget => Self::InvalidTarget,
            chain_types::Error::ChainWorkOverflow => Self::ChainWorkOverflow,
        }
    }
}
