use thiserror::Error;

/// Errors produced by proof envelope encoding.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// An empty proof cannot form an action envelope.
    #[error("witness and public input counts must match a supported non-zero action class")]
    CountMismatch,
    /// A proof envelope has an invalid marker, payload, or length.
    #[error("proof verification failed")]
    InvalidProof,
}
