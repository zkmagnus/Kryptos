//! Versioned, typed queries carried by the authenticated control connection.
//!
//! API amounts and unbounded `u64` counters are decimal strings. Heights,
//! bounded sizes, pagination values, and confirmations are JSON integers.

use protocol::block::BlockHash;
use protocol::bytes::Encodable;
use protocol::nullifier::Nullifier;
use protocol::transaction::{Transaction, TxId};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};

/// Current application API version, independent of consensus versions.
pub const API_VERSION: u16 = 1;
/// Largest exact integer accepted as a request id by JavaScript clients.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
/// Largest request id supported without loss by JavaScript clients.
pub const MAX_REQUEST_ID: u64 = MAX_SAFE_INTEGER;
/// Largest mempool page.
pub const MAX_MEMPOOL_PAGE: usize = 100;
/// Page size when a caller does not specify one.
pub const DEFAULT_MEMPOOL_PAGE: usize = 50;
/// Largest accepted mempool offset, matching the bounded pool capacity.
pub const MAX_MEMPOOL_OFFSET: usize = crate::config::MEMPOOL_CAPACITY;
/// Largest number of compact blocks in one range response.
pub const MAX_COMPACT_RANGE_COUNT: u32 = 32;
/// Largest serialized compact-range result, including JSON framing.
pub const MAX_COMPACT_RANGE_BYTES: usize = 8 * 1024 * 1024;
/// Largest decoded transaction accepted for submission.
pub const MAX_SUBMIT_BYTES: usize = protocol::consensus::MAX_BLOCK_SIZE;
/// Public node methods supported by this API version.
pub const CAPABILITIES: &[&str] = &[
    "info",
    "status",
    "metrics",
    "readiness",
    "block",
    "block_by_hash",
    "header",
    "scan_checkpoint",
    "transaction",
    "transaction_status",
    "spent",
    "mempool",
    "compact_range",
    "submit",
];

/// A machine-readable application error, without private storage details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiError {
    /// Stable lowercase snake-case identifier.
    pub code: String,
    /// Human-readable explanation; callers should branch on `code`.
    pub message: String,
    /// Whether retrying the same request later may succeed.
    pub retryable: bool,
}

impl ApiError {
    /// Constructs a stable application error.
    pub fn new(code: impl Into<String>, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable,
        }
    }

    /// An invalid request or parameter; no request was executed.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_params", message, false)
    }

    /// The requested object is absent from the current node state.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("not_found", message, false)
    }

    /// The node cannot currently admit more work.
    pub fn busy(message: impl Into<String>) -> Self {
        Self::new("busy", message, true)
    }

    /// A local failure; the message must not include private paths or data.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", message, false)
    }

    /// The requested API version is not supported.
    pub fn unsupported_version(version: u16) -> Self {
        Self::new(
            "unsupported_version",
            format!("API version {version} is not supported"),
            false,
        )
    }

    /// The method is absent or deliberately unavailable on this surface.
    pub fn method_not_found() -> Self {
        Self::new(
            "method_not_found",
            "unknown or unavailable API method",
            false,
        )
    }

    /// A caller's pinned canonical chain snapshot no longer matches.
    pub fn chain_changed() -> Self {
        Self::new(
            "chain_changed",
            "canonical chain changed; restart from a fresh tip",
            true,
        )
    }

    /// A known block has no complete locally retained payload.
    pub fn data_unavailable(message: impl Into<String>) -> Self {
        Self::new("data_unavailable", message, false)
    }

    /// A request or response would exceed its explicit byte bound.
    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new("too_large", message, false)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

fn empty_params() -> Value {
    json!({})
}

/// One JSON call inside the existing `api <JSON>` line framing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiRequest {
    /// Requested API version.
    pub version: u16,
    /// Exact, caller-chosen request identifier.
    pub id: u64,
    /// Case-sensitive method name.
    pub method: String,
    /// An object with method-specific parameters; defaults to an empty object.
    #[serde(default = "empty_params")]
    pub params: Value,
}

impl ApiRequest {
    /// Validates the shared envelope before method-specific decoding.
    ///
    /// # Errors
    /// Rejects unsupported versions, inexact JavaScript ids, invalid method
    /// lengths, and non-object parameter values.
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.version != API_VERSION {
            return Err(ApiError::unsupported_version(self.version));
        }
        if self.id > MAX_SAFE_INTEGER {
            return Err(ApiError::new(
                "invalid_request",
                "request id exceeds the exact integer range",
                false,
            ));
        }
        if self.method.is_empty() || self.method.len() > 64 {
            return Err(ApiError::new(
                "invalid_request",
                "method must contain 1 to 64 bytes",
                false,
            ));
        }
        if !self.params.is_object() {
            return Err(ApiError::invalid("params must be an object"));
        }
        Ok(())
    }
}

/// One correlated JSON reply. Constructors set exactly one of result or error.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiReply {
    /// API version used by the node.
    pub version: u16,
    /// Identifier copied from the request.
    pub id: u64,
    /// Method-specific result, absent on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Stable application error, absent on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl ApiReply {
    /// Constructs a successful reply.
    pub fn success(id: u64, result: Value) -> Self {
        Self {
            version: API_VERSION,
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Constructs a failed reply.
    pub fn failure(id: u64, error: ApiError) -> Self {
        Self {
            version: API_VERSION,
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Validated node queries; administrative and wallet-secret methods are absent.
#[derive(Debug)]
pub enum Query {
    /// Version, network, capabilities, and resource limits.
    Info,
    /// Current node state.
    Status,
    /// Aggregate metrics, without individual peer identities.
    Metrics,
    /// Mining readiness and its stable reason code.
    Readiness,
    /// A canonical block at a height.
    Block {
        /// Block height.
        height: u32,
    },
    /// A locally retained block, including non-canonical blocks.
    BlockByHash {
        /// Canonical hexadecimal block identifier.
        hash: BlockHash,
    },
    /// A canonical header, without loading a complete block body.
    Header {
        /// Block height.
        height: u32,
    },
    /// A canonical header and its retained commitment-tree frontier.
    ScanCheckpoint {
        /// Block height.
        height: u32,
    },
    /// A transaction from the mempool or current canonical chain.
    Transaction {
        /// Transaction identifier.
        txid: TxId,
    },
    /// Transaction location without requiring retained transaction proof bytes.
    TransactionStatus {
        /// Transaction identifier.
        txid: TxId,
    },
    /// Whether a nullifier has been spent on the current canonical chain.
    Spent {
        /// Canonically encoded Pallas nullifier.
        nullifier: Nullifier,
    },
    /// Arrival-ordered, bounded public mempool summaries.
    Mempool {
        /// Number of entries to skip.
        offset: usize,
        /// Maximum number of entries.
        limit: usize,
    },
    /// A bounded range pinned to the current canonical tip.
    CompactRange {
        /// First height.
        start: u32,
        /// Maximum number of blocks.
        count: u32,
        /// Expected current best tip hash.
        tip_hash: BlockHash,
    },
    /// Submit already signed public transaction bytes.
    Submit {
        /// Decoded transaction; no signing key is accepted.
        transaction: Box<Transaction>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Height {
    height: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hash {
    hash: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransactionId {
    txid: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NullifierParam {
    nullifier: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_page")]
    limit: usize,
}
fn default_page() -> usize {
    DEFAULT_MEMPOOL_PAGE
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Range {
    start: u32,
    count: u32,
    tip_hash: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    hex: String,
}

fn parameters<T: DeserializeOwned>(params: Value) -> Result<T, ApiError> {
    // Serde also accepts positional arrays for structs; API parameters must be objects.
    if !params.is_object() {
        return Err(ApiError::invalid("params must be an object"));
    }
    // Parameter decoding errors must never echo a signed payload or secret.
    serde_json::from_value(params)
        .map_err(|_| ApiError::invalid("invalid or unexpected parameters"))
}

fn hash_bytes(text: &str) -> Result<[u8; 32], ApiError> {
    if text.len() != 64 {
        return Err(ApiError::invalid(
            "hash must contain exactly 64 hexadecimal digits",
        ));
    }
    crypto::encoding::from_hex(text)
        .map_err(|_| ApiError::invalid("hash must contain exactly 64 hexadecimal digits"))?
        .try_into()
        .map_err(|_| ApiError::invalid("hash must contain exactly 64 hexadecimal digits"))
}

/// Whether a known method can be replayed automatically after a transport loss.
pub fn is_read_only(method: &str) -> bool {
    CAPABILITIES.contains(&method) && method != "submit"
}

/// Parses a strict method-specific parameter object before actor admission.
///
/// # Errors
/// Returns stable errors for unknown methods, unexpected parameters, invalid
/// encodings, or requests exceeding their count/size bounds.
pub fn parse_query(method: &str, params: Value) -> Result<Query, ApiError> {
    Ok(match method {
        "info" | "status" | "metrics" | "readiness" => {
            let _: Empty = parameters(params)?;
            match method {
                "info" => Query::Info,
                "status" => Query::Status,
                "metrics" => Query::Metrics,
                _ => Query::Readiness,
            }
        }
        "block" | "header" | "scan_checkpoint" => {
            let Height { height } = parameters(params)?;
            match method {
                "block" => Query::Block { height },
                "header" => Query::Header { height },
                _ => Query::ScanCheckpoint { height },
            }
        }
        "block_by_hash" => {
            let Hash { hash } = parameters(params)?;
            Query::BlockByHash {
                hash: BlockHash::from_bytes(hash_bytes(&hash)?),
            }
        }
        "transaction" | "transaction_status" => {
            let TransactionId { txid } = parameters(params)?;
            let txid = TxId::from_bytes(hash_bytes(&txid)?);
            if method == "transaction" {
                Query::Transaction { txid }
            } else {
                Query::TransactionStatus { txid }
            }
        }
        "spent" => {
            let NullifierParam { nullifier } = parameters(params)?;
            let nullifier = Nullifier::from_bytes(&hash_bytes(&nullifier)?).map_err(|_| {
                ApiError::invalid("nullifier must be a canonical Pallas field element")
            })?;
            Query::Spent { nullifier }
        }
        "mempool" => {
            let Page { offset, limit } = parameters(params)?;
            if limit == 0 || limit > MAX_MEMPOOL_PAGE || offset > MAX_MEMPOOL_OFFSET {
                return Err(ApiError::invalid(
                    "mempool offset or limit exceeds its bounds",
                ));
            }
            Query::Mempool { offset, limit }
        }
        "compact_range" => {
            let Range {
                start,
                count,
                tip_hash,
            } = parameters(params)?;
            if count == 0
                || count > MAX_COMPACT_RANGE_COUNT
                || start.checked_add(count.saturating_sub(1)).is_none()
            {
                return Err(ApiError::invalid(
                    "compact range count or ending height is out of bounds",
                ));
            }
            Query::CompactRange {
                start,
                count,
                tip_hash: BlockHash::from_bytes(hash_bytes(&tip_hash)?),
            }
        }
        "submit" => {
            let Signed { hex } = parameters(params)?;
            if hex.len() > MAX_SUBMIT_BYTES.saturating_mul(2) {
                return Err(ApiError::too_large(
                    "signed transaction exceeds the submission byte limit",
                ));
            }
            let bytes = crypto::encoding::from_hex(&hex)
                .map_err(|_| ApiError::invalid("signed transaction must be hexadecimal"))?;
            let transaction = Transaction::from_slice(&bytes)
                .map_err(|_| ApiError::invalid("malformed signed transaction"))?;
            Query::Submit {
                transaction: Box::new(transaction),
            }
        }
        _ => return Err(ApiError::method_not_found()),
    })
}

pub(crate) fn header_json(header: &protocol::block::BlockHeader) -> Value {
    use crypto::encoding::to_hex;
    use protocol::bytes::Encodable;
    json!({
        "hash":header.hash().to_string(), "height":header.height,
        "hex":to_hex(&header.to_vec()), "version":header.version,
        "previous_hash":header.prev_hash.to_string(), "timestamp":header.timestamp.to_string(),
        "target":header.target, "commitment_root":to_hex(&header.commitment_root.to_bytes()),
        "nullifier_root":to_hex(&header.nullifier_root.to_bytes()),
        "state_root":to_hex(&header.state_root.to_bytes()), "tx_root":to_hex(&header.tx_root),
        "body_root":to_hex(&header.body_root), "history_root":to_hex(&header.history_root),
    })
}

pub(crate) fn readiness_json(reason: Option<crate::node::NotReady>) -> Value {
    let reason = reason.map(|reason| match reason {
        crate::node::NotReady::TorUnavailable => "tor_unavailable",
        crate::node::NotReady::Stabilizing => "stabilizing",
        crate::node::NotReady::NoPeers => "no_peers",
        crate::node::NotReady::Syncing => "syncing",
    });
    json!({"ready":reason.is_none(),"reason":reason})
}

pub(crate) fn metrics_json(metrics: &crate::metrics::Metrics) -> Value {
    fn histogram(histogram: &crate::metrics::TimingHistogram) -> Value {
        json!({
            "buckets":histogram.buckets.iter().map(u64::to_string).collect::<Vec<_>>(),
            "count":histogram.count.to_string(),"sum_nanos":histogram.sum_nanos.to_string(),
        })
    }
    json!({
        "height":metrics.height, "peers_inbound":metrics.peers_inbound,
        "peers_outbound":metrics.peers_outbound,"mempool":metrics.mempool,
        "blocks_mined":metrics.blocks_mined,"blocks_mined_in_chain":metrics.blocks_mined_in_chain,
        "blocks_mined_stale":metrics.blocks_mined_stale,
        "blocks_mined_rejected":metrics.blocks_mined_rejected.to_string(),
        "blocks_mined_blocked":metrics.blocks_mined_blocked.to_string(),
        "pending_compact_blocks":metrics.pending_compact_blocks,
        "uptime_seconds":metrics.uptime_seconds.to_string(),
        "mining_readiness":readiness_json(metrics.mining_waits),
        "block_timing":{
            "bucket_boundaries_millis":crate::metrics::BLOCK_TIMING_BUCKETS_MS,
            "first_seen_to_import":histogram(&metrics.block_timing.first_seen_to_import),
            "validation":histogram(&metrics.block_timing.validation),
            "observation_evictions":metrics.block_timing.observation_evictions.to_string(),
        }
    })
}

pub(crate) fn admission_error(error: chain::Error) -> ApiError {
    use chain::mempool::Rejection;
    match error {
        chain::Error::Rejected(reason) => {
            let (code, retryable) = match reason {
                Rejection::AlreadyKnown => ("already_known", false),
                Rejection::Full => ("mempool_full", true),
                Rejection::StaleAnchor => ("stale_anchor", false),
                Rejection::SpentNullifier => ("spent_nullifier", false),
                Rejection::Conflict => ("mempool_conflict", false),
            };
            ApiError::new(code, reason.to_string(), retryable)
        }
        chain::Error::Protocol(error) => match error {
            protocol::Error::InvalidTransaction("transfer authorization branch changed") => {
                ApiError::chain_changed()
            }
            protocol::Error::InvalidTransaction("transfer authorization verifier changed") => {
                ApiError::internal("transaction authorization verifier changed")
            }
            protocol::Error::Circuit(_) | protocol::Error::Proof(_) => ApiError::new(
                "invalid_proof",
                "transaction proof verification failed",
                false,
            ),
            protocol::Error::Crypto(crypto::Error::InvalidSignature) => ApiError::new(
                "invalid_signature",
                "transaction signature verification failed",
                false,
            ),
            error => ApiError::new("invalid_transaction", error.to_string(), false),
        },
        chain::Error::Circuit(_) => ApiError::new(
            "invalid_proof",
            "transaction proof verification failed",
            false,
        ),
        chain::Error::Crypto(crypto::Error::InvalidSignature) => ApiError::new(
            "invalid_signature",
            "transaction signature verification failed",
            false,
        ),
        chain::Error::Crypto(_) => ApiError::new(
            "invalid_transaction",
            "invalid transaction cryptography",
            false,
        ),
        _ => ApiError::internal("transaction admission failed"),
    }
}

/// Keeps range-pagination decisions and their exact serialized byte bound
/// together. A full first item must fail rather than returning an empty page
/// with a non-advancing cursor.
pub(crate) struct CompactPage {
    start: u32,
    tip_height: u32,
    tip_hash: BlockHash,
    blocks: Vec<Value>,
    bytes: usize,
    result: Option<Value>,
}

impl CompactPage {
    pub(crate) fn new(start: u32, tip_height: u32, tip_hash: BlockHash) -> Self {
        Self {
            start,
            tip_height,
            tip_hash,
            blocks: Vec::new(),
            bytes: 0,
            result: None,
        }
    }

    pub(crate) fn push(
        &mut self,
        height: u32,
        hash: BlockHash,
        bytes: &[u8],
    ) -> Result<bool, ApiError> {
        self.blocks.push(
            json!({"height":height,"hash":hash.to_string(),"hex":crypto::encoding::to_hex(bytes)}),
        );
        let total_bytes = self
            .bytes
            .checked_add(bytes.len())
            .ok_or_else(|| ApiError::too_large("compact range byte count overflow"))?;
        let next_start = if height < self.tip_height {
            height.checked_add(1)
        } else {
            None
        };
        let result = json!({
            "start":self.start,"count":self.blocks.len(),"tip_hash":self.tip_hash.to_string(),
            "tip_height":self.tip_height,"bytes":total_bytes,"blocks":self.blocks,"next_start":next_start,
        });
        let encoded = serde_json::to_vec(&result)
            .map_err(|_| ApiError::internal("could not encode compact range"))?;
        if encoded.len() > MAX_COMPACT_RANGE_BYTES {
            self.blocks.pop();
            if self.result.is_none() {
                return Err(ApiError::too_large(
                    "one compact block exceeds the range response byte limit",
                ));
            }
            return Ok(false);
        }
        self.bytes = total_bytes;
        self.result = Some(result);
        Ok(true)
    }

    pub(crate) fn finish(self) -> Result<Value, ApiError> {
        self.result
            .ok_or_else(|| ApiError::not_found("compact range is empty"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_envelopes_are_strict_and_default_to_empty_params() {
        let request: ApiRequest =
            serde_json::from_str(r#"{"version":1,"id":7,"method":"info"}"#).unwrap();
        assert_eq!(request.params, json!({}));
        for text in [
            r#"{"version":1,"id":7,"method":"info","extra":1}"#,
            r#"{"version":1,"id":-1,"method":"info"}"#,
            r#"{"version":1,"id":1.5,"method":"info"}"#,
            r#"{"version":1,"method":"info"}"#,
        ] {
            assert!(serde_json::from_str::<ApiRequest>(text).is_err());
        }
        assert!(request.validate().is_ok());
        let mut request = request;
        request.id = MAX_SAFE_INTEGER;
        assert!(request.validate().is_ok());
        request.id = MAX_SAFE_INTEGER + 1;
        assert_eq!(request.validate().unwrap_err().code, "invalid_request");
        request.id = 1;
        request.version = API_VERSION + 1;
        assert_eq!(request.validate().unwrap_err().code, "unsupported_version");
        request.version = API_VERSION;
        request.params = Value::Null;
        assert_eq!(request.validate().unwrap_err().code, "invalid_params");
        request.params = json!({});
        request.method = "x".repeat(65);
        assert_eq!(request.validate().unwrap_err().code, "invalid_request");
    }

    #[test]
    fn replies_have_only_one_outcome_and_errors_round_trip() {
        let success = serde_json::to_value(ApiReply::success(9, json!({"height": 0}))).unwrap();
        assert_eq!(success["version"], API_VERSION);
        assert!(success.get("error").is_none());
        let error = ApiError::busy("admission queue is busy");
        let failure = serde_json::to_value(ApiReply::failure(9, error.clone())).unwrap();
        assert!(failure.get("result").is_none());
        assert_eq!(
            serde_json::from_value::<ApiReply>(failure).unwrap().error,
            Some(error)
        );
    }

    #[test]
    fn query_parameters_reject_unknown_fields_types_and_admin_methods() {
        for method in ["info", "status", "metrics", "readiness"] {
            assert!(parse_query(method, json!({})).is_ok());
            for params in [Value::Null, json!([]), json!({"junk": 1})] {
                assert_eq!(
                    parse_query(method, params).unwrap_err().code,
                    "invalid_params"
                );
            }
        }
        for method in ["block", "header", "scan_checkpoint"] {
            assert!(parse_query(method, json!({"height": u32::MAX})).is_ok());
            for params in [
                json!({}),
                json!({"height": -1}),
                json!({"height": "1"}),
                json!({"height": 1.0}),
                json!({"height": 1,"extra": 2}),
            ] {
                assert!(parse_query(method, params).is_err());
            }
        }
        for method in ["stop", "peers", "submitblock", "wallet", "INFO", ""] {
            assert_eq!(
                parse_query(method, json!({})).unwrap_err().code,
                "method_not_found"
            );
            assert!(!is_read_only(method));
        }
        assert!(!is_read_only("submit"));
        assert!(CAPABILITIES
            .iter()
            .filter(|&&method| method != "submit")
            .all(|method| is_read_only(method)));
    }

    #[test]
    fn query_parameters_require_objects_for_every_method() {
        for &method in CAPABILITIES {
            let params = match method {
                "block" | "header" | "scan_checkpoint" => json!([1]),
                "block_by_hash" | "transaction" | "transaction_status" | "spent" => {
                    json!(["ab".repeat(32)])
                }
                "mempool" => json!([0, DEFAULT_MEMPOOL_PAGE]),
                "compact_range" => json!([0, 1, "ab".repeat(32)]),
                "submit" => json!(["private-payload"]),
                _ => json!([]),
            };
            let error = parse_query(method, params).unwrap_err();
            assert_eq!(error.code, "invalid_params", "{method}");
            assert_eq!(error.message, "params must be an object", "{method}");
        }
    }

    #[test]
    fn hashes_and_pagination_are_bounded_before_dispatch() {
        let hash = "ab".repeat(32);
        assert!(parse_query("block_by_hash", json!({"hash":hash})).is_ok());
        assert!(parse_query("transaction", json!({"txid":"AB".repeat(32)})).is_ok());
        assert!(matches!(
            parse_query("transaction_status", json!({"txid":"AB".repeat(32)})).unwrap(),
            Query::TransactionStatus { txid } if txid == TxId::from_bytes([0xab; 32])
        ));
        for hash in [
            String::new(),
            "aa".repeat(31),
            "gg".repeat(32),
            "aa".repeat(33),
        ] {
            assert!(parse_query("block_by_hash", json!({"hash":hash})).is_err());
            assert!(parse_query("transaction_status", json!({"txid":hash})).is_err());
        }
        assert!(matches!(
            parse_query("mempool", json!({})).unwrap(),
            Query::Mempool {
                offset: 0,
                limit: DEFAULT_MEMPOOL_PAGE
            }
        ));
        for params in [
            json!({"limit":0}),
            json!({"limit":101}),
            json!({"offset":MAX_MEMPOOL_OFFSET+1}),
            json!({"offset":-1}),
        ] {
            assert!(parse_query("mempool", params).is_err());
        }
        assert!(parse_query(
            "compact_range",
            json!({"start":0,"count":32,"tip_hash":hash})
        )
        .is_ok());
        for (start, count) in [(0, 0), (0, 33), (u32::MAX, 2)] {
            assert!(parse_query(
                "compact_range",
                json!({"start":start,"count":count,"tip_hash":hash})
            )
            .is_err());
        }
        assert!(parse_query("compact_range", json!({"start":0,"count":1})).is_err());
    }

    #[test]
    fn migration_queries_require_exact_parameters_and_canonical_nullifiers() {
        let nullifier = Nullifier::from_base(&crypto::pallas::Base::from(255));
        assert!(matches!(
            parse_query("spent", json!({"nullifier":crypto::encoding::to_hex(&nullifier.to_bytes()).to_uppercase()})).unwrap(),
            Query::Spent { nullifier: parsed } if parsed == nullifier
        ));
        for params in [
            json!({}),
            json!({"nullifier":0}),
            json!({"nullifier":"00".repeat(31)}),
            json!({"nullifier":"ff".repeat(32)}),
            json!({"nullifier":"gg".repeat(32)}),
            json!({"nullifier":"00".repeat(32),"extra":true}),
        ] {
            assert_eq!(
                parse_query("spent", params).unwrap_err().code,
                "invalid_params"
            );
        }
        for params in [
            json!({}),
            json!({"txid":0}),
            json!({"txid":"00".repeat(32),"extra":true}),
        ] {
            assert_eq!(
                parse_query("transaction_status", params).unwrap_err().code,
                "invalid_params"
            );
        }
        assert!(matches!(
            parse_query("scan_checkpoint", json!({"height":0})).unwrap(),
            Query::ScanCheckpoint { height: 0 }
        ));
    }

    #[test]
    fn malformed_submissions_never_echo_payloads() {
        for payload in ["private-payload", "00", "", "not hex"] {
            let error = parse_query("submit", json!({"hex":payload})).unwrap_err();
            assert_eq!(error.code, "invalid_params");
            if !payload.is_empty() {
                assert!(!error.message.contains(payload));
            }
        }
        let oversized = "00".repeat(MAX_SUBMIT_BYTES + 1);
        assert_eq!(
            parse_query("submit", json!({"hex":oversized}))
                .unwrap_err()
                .code,
            "too_large"
        );
    }

    #[test]
    fn admission_errors_preserve_stable_reasons_without_private_storage_details() {
        use chain::mempool::Rejection;
        for (reason, code, retryable) in [
            (Rejection::AlreadyKnown, "already_known", false),
            (Rejection::Full, "mempool_full", true),
            (Rejection::StaleAnchor, "stale_anchor", false),
            (Rejection::SpentNullifier, "spent_nullifier", false),
            (Rejection::Conflict, "mempool_conflict", false),
        ] {
            let error = admission_error(chain::Error::Rejected(reason));
            assert_eq!(error.code, code);
            assert_eq!(error.retryable, retryable);
        }
        let error = admission_error(chain::Error::Protocol(protocol::Error::Circuit(
            circuit::Error::InvalidProof,
        )));
        assert_eq!(error.code, "invalid_proof");
        let encoding_error = protocol::proof::ActionProofEnvelope::from_bytes(vec![]).unwrap_err();
        let error = admission_error(chain::Error::Protocol(encoding_error.into()));
        assert_eq!(error.code, "invalid_proof");
        let error = admission_error(chain::Error::Protocol(protocol::Error::Crypto(
            crypto::Error::InvalidSignature,
        )));
        assert_eq!(error.code, "invalid_signature");
        let error = admission_error(chain::Error::Storage(storage::Error::Corrupt(
            "private-storage-path",
        )));
        assert_eq!(error.code, "internal");
        assert!(!error.message.contains("private-storage-path"));
    }

    #[test]
    fn header_and_metric_u64_values_remain_exact_decimal_strings() {
        let mut header = protocol::block::empty_header(
            0,
            BlockHash::ZERO,
            protocol::transaction::Anchor::from_base(crypto::pallas::Base::zero()),
        );
        header.timestamp = u64::MAX;
        assert_eq!(header_json(&header)["timestamp"], u64::MAX.to_string());
        let mut metrics = crate::metrics::Metrics::default();
        metrics.blocks_mined_rejected = u64::MAX;
        metrics.uptime_seconds = u64::MAX;
        metrics.block_timing.validation.sum_nanos = u64::MAX;
        metrics.block_timing.validation.buckets[0] = u64::MAX;
        let result = metrics_json(&metrics);
        assert_eq!(result["blocks_mined_rejected"], u64::MAX.to_string());
        assert_eq!(result["uptime_seconds"], u64::MAX.to_string());
        assert_eq!(
            result["block_timing"]["validation"]["sum_nanos"],
            u64::MAX.to_string()
        );
        assert_eq!(
            result["block_timing"]["validation"]["buckets"][0],
            u64::MAX.to_string()
        );
        for (reason, code) in [
            (crate::node::NotReady::TorUnavailable, "tor_unavailable"),
            (crate::node::NotReady::NoPeers, "no_peers"),
            (crate::node::NotReady::Stabilizing, "stabilizing"),
            (crate::node::NotReady::Syncing, "syncing"),
        ] {
            assert_eq!(
                readiness_json(Some(reason)),
                json!({"ready":false,"reason":code})
            );
        }
        assert_eq!(readiness_json(None), json!({"ready":true,"reason":null}));
    }

    #[test]
    fn compact_pages_apply_the_json_byte_bound_and_always_advance() {
        let payload = vec![0; MAX_COMPACT_RANGE_BYTES / 4];
        let mut page = CompactPage::new(0, 2, BlockHash::ZERO);
        assert!(page.push(0, BlockHash::ZERO, &payload).unwrap());
        assert!(!page.push(1, BlockHash::ZERO, &payload).unwrap());
        let result = page.finish().unwrap();
        assert_eq!(result["count"], 1);
        assert_eq!(result["next_start"], 1);
        assert_eq!(result["bytes"], payload.len());
        assert!(serde_json::to_vec(&result).unwrap().len() <= MAX_COMPACT_RANGE_BYTES);
        let mut oversized = CompactPage::new(0, 1, BlockHash::ZERO);
        let error = oversized
            .push(0, BlockHash::ZERO, &vec![0; MAX_COMPACT_RANGE_BYTES / 2])
            .unwrap_err();
        assert_eq!(error.code, "too_large");
        let mut last = CompactPage::new(u32::MAX, u32::MAX, BlockHash::ZERO);
        assert!(last.push(u32::MAX, BlockHash::ZERO, &[]).unwrap());
        assert!(last.finish().unwrap()["next_start"].is_null());
    }
}
