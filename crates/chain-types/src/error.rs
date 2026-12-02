use thiserror::Error;

/// Errors produced by difficulty-target and cumulative-work arithmetic.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// A compact target encoding is malformed, or a zero target has no valid work.
    #[error("invalid compact target")]
    InvalidTarget,
    /// Validated work cannot fit in the cumulative 256-bit counter.
    #[error("chain work overflow")]
    ChainWorkOverflow,
}
