use thiserror::Error;

/// Errors produced by the networking layer.
#[derive(Debug, Error)]
pub enum Error {
    /// A message did not decode.
    #[error(transparent)]
    Protocol(#[from] protocol::Error),
    /// A frame or message exceeds its size limit.
    #[error("message too large: {0} bytes")]
    TooLarge(usize),
    /// Concurrent raw frame reads exhausted the process-wide receive budget.
    #[error("inbound frame memory capacity exhausted")]
    InboundCapacity,
    /// A message has an unknown type tag.
    #[error("unknown message tag {0}")]
    UnknownTag(u8),
    /// A list in a message exceeds its limit.
    #[error("list too long: {0}")]
    ListTooLong(&'static str),
    /// An address is not a supported, valid Tor v3 service.
    #[error("invalid peer address: {0}")]
    BadAddress(&'static str),
    /// The embedded Tor client or service failed.
    #[error("embedded Tor failed: {0}")]
    Tor(String),
    /// The required hybrid TLS session could not be established or authenticated.
    #[error("secure P2P session failed: {0}")]
    SecureSession(String),
    /// The socket failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The peer closed the connection.
    #[error("connection closed")]
    Closed,
    /// The peer did not complete the handshake in time.
    #[error("handshake timed out")]
    HandshakeTimeout,
    /// The peer violated the protocol.
    #[error("peer misbehaved: {0}")]
    Misbehavior(&'static str),
    /// A header sequence does not chain.
    #[error("headers do not chain: {0}")]
    BadHeaders(&'static str),
    /// A saved address book does not decode.
    #[error("bad address book snapshot: {0}")]
    BadSnapshot(&'static str),
}
