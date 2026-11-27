//! Versioned JSON requests over the authenticated control connection.
//!
//! The outer `ok` frame acknowledges delivery of an envelope, whose `error`
//! field describes application failures. This keeps legacy clients compatible.

use std::collections::BTreeMap;

use protocol::block::{Block, BlockHash, BlockHeader};
use protocol::bytes::Encodable;
use protocol::compact::CompactBlock;
use protocol::transaction::{Transaction, TxId};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::api::{ApiError, ApiReply, ApiRequest, API_VERSION, MAX_SAFE_INTEGER};
use crate::node::{Event, Request, Response};
use crate::{Error, Result};

use super::Control;

pub(super) fn request_json(line: &str) -> Option<&str> {
    line.trim_start().strip_prefix("api ").map(str::trim)
}

pub(super) fn read_only(json: &str) -> bool {
    serde_json::from_str::<ApiRequest>(json).is_ok_and(|request| {
        request.validate().is_ok() && crate::api::is_read_only(&request.method)
    })
}

pub(super) fn format_result(id: u64, result: core::result::Result<Value, ApiError>) -> String {
    let reply = match result {
        Ok(result) => ApiReply::success(id, result),
        Err(error) => ApiReply::failure(id, error),
    };
    match serde_json::to_string(&reply) {
        Ok(json) => format!("ok {json}"),
        Err(_) => "ok {\"version\":1,\"id\":0,\"error\":{\"code\":\"internal\",\"message\":\"response encoding failed\",\"retryable\":false}}".into(),
    }
}

pub(super) async fn answer(events: &mpsc::Sender<Event>, json: &str) -> String {
    let request: ApiRequest = match serde_json::from_str(json) {
        Ok(request) => request,
        Err(_) => {
            return format_result(
                0,
                Err(ApiError::new(
                    "invalid_request",
                    "invalid API envelope",
                    false,
                )),
            )
        }
    };
    let id = if request.id <= MAX_SAFE_INTEGER {
        request.id
    } else {
        0
    };
    if let Err(error) = request.validate() {
        return format_result(id, Err(error));
    }
    let query = match crate::api::parse_query(&request.method, request.params) {
        Ok(query) => query,
        Err(error) => return format_result(id, Err(error)),
    };
    let result = match super::dispatch(events, Request::Api(query)).await {
        Ok(Response::Api(result)) => result,
        Ok(_) => Err(ApiError::internal("unexpected node response")),
        Err(Error::Api(error)) => Err(error),
        Err(Error::Stopped) => Err(ApiError::new("unavailable", "node is unavailable", true)),
        Err(_) => Err(ApiError::internal("node request failed")),
    };
    format_result(id, result)
}

/// Identity, compatibility, and limits returned by `info`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeInfo {
    /// Application API version, separate from consensus versions.
    pub api_version: u16,
    /// Node package version.
    pub node_version: String,
    /// Selected network name.
    pub network: String,
    /// Genesis block identifier.
    pub genesis_hash: String,
    /// Available method names.
    pub capabilities: Vec<String>,
    /// Named numeric request and response bounds.
    pub limits: BTreeMap<String, u64>,
}

/// Current node state, with bounded counters represented as JSON integers.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NodeStatus {
    /// Canonical height.
    pub height: u32,
    /// Canonical tip hash.
    pub hash: String,
    /// Ready peer count.
    pub peers: usize,
    /// Mempool size.
    pub mempool: usize,
    /// Retained locally mined block count.
    pub mined: usize,
    /// Retained mining records in the canonical chain.
    pub in_chain: usize,
    /// Whether synchronization is in progress.
    pub syncing: bool,
}

/// Mining readiness without peer identities.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Readiness {
    /// Whether mining may proceed.
    pub ready: bool,
    /// Stable waiting reason, absent when ready.
    pub reason: Option<String>,
}

/// A complete retained block and its canonical-chain context.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BlockData {
    /// Block identifier.
    pub hash: String,
    /// Block height.
    pub height: u32,
    /// Canonical encoded bytes as hexadecimal.
    pub hex: String,
    /// Whether this block is on the current canonical chain.
    pub canonical: bool,
}

impl BlockData {
    /// Decodes and cross-checks the returned block's identifier and height.
    ///
    /// # Errors
    /// Fails on invalid bytes or inconsistent metadata; it does not validate consensus.
    pub fn decode(&self) -> Result<Block> {
        let block = Block::from_slice(&crypto::encoding::from_hex(&self.hex)?)?;
        if block.hash().to_string() != self.hash || block.header().height != self.height {
            return Err(malformed());
        }
        Ok(block)
    }
}

/// A header read without downloading the block body.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HeaderData {
    /// Block identifier.
    pub hash: String,
    /// Height.
    pub height: u32,
    /// Encoded canonical header bytes.
    pub hex: String,
    /// Header version.
    pub version: u8,
    /// Previous block identifier.
    pub previous_hash: String,
    /// Unix timestamp, encoded as a decimal string.
    pub timestamp: String,
    /// Compact proof-of-work target.
    pub target: u32,
    /// Capsule commitment root.
    pub commitment_root: String,
    /// Nullifier root.
    pub nullifier_root: String,
    /// Composite state root.
    pub state_root: String,
    /// Transaction root.
    pub tx_root: String,
    /// Full block-body root.
    pub body_root: String,
    /// Header-history root.
    pub history_root: String,
}

impl HeaderData {
    /// Decodes the header and checks identity and height.
    ///
    /// # Errors
    /// Fails if the header encoding or identity metadata is invalid.
    pub fn decode(&self) -> Result<BlockHeader> {
        let header = BlockHeader::from_slice(&crypto::encoding::from_hex(&self.hex)?)?;
        if header.hash().to_string() != self.hash || header.height != self.height {
            return Err(malformed());
        }
        Ok(header)
    }
}

/// Public transaction bytes and their current chain location.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TransactionData {
    /// Transaction identifier.
    pub txid: String,
    /// `pooled` or `confirmed`.
    pub status: String,
    /// Complete transaction encoding.
    pub hex: String,
    /// Fee in raw units, encoded as a decimal string.
    pub fee_raw: String,
    /// Canonical block hash, when confirmed.
    pub block_hash: Option<String>,
    /// Canonical block height, when confirmed.
    pub height: Option<u32>,
    /// Transaction index in that block.
    pub index: Option<u32>,
    /// Confirmations at the response tip.
    pub confirmations: u32,
}

impl TransactionData {
    /// Decodes and checks the identifier and public fee.
    ///
    /// # Errors
    /// Fails on malformed bytes or metadata; authorization is not verified here.
    pub fn decode(&self) -> Result<Transaction> {
        let transaction = Transaction::from_slice(&crypto::encoding::from_hex(&self.hex)?)?;
        if transaction.txid().to_string() != self.txid
            || transaction.fee().raw().to_string() != self.fee_raw
        {
            return Err(malformed());
        }
        Ok(transaction)
    }
}

/// One public mempool entry; no wallet opening is included.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MempoolEntry {
    /// Transaction identifier.
    pub txid: String,
    /// Public fee in raw units.
    pub fee_raw: String,
    /// Encoded byte length.
    pub bytes: usize,
    /// Action count.
    pub actions: usize,
}

/// A bounded arrival-ordered mempool page.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MempoolPage {
    /// Skipped entry count.
    pub offset: usize,
    /// Maximum entries requested.
    pub limit: usize,
    /// Current mempool size.
    pub total: usize,
    /// Offset for another page, when present.
    pub next_offset: Option<usize>,
    /// Public entry summaries.
    pub transactions: Vec<MempoolEntry>,
}

/// One compact block in a snapshot-pinned range.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CompactItem {
    /// Block height.
    pub height: u32,
    /// Block identifier.
    pub hash: String,
    /// Encoded compact block bytes.
    pub hex: String,
}

/// Bounded compact blocks pinned to the supplied canonical tip.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CompactRange {
    /// First height requested.
    pub start: u32,
    /// Number of blocks actually returned.
    pub count: u32,
    /// Pinned tip identifier.
    pub tip_hash: String,
    /// Pinned tip height.
    pub tip_height: u32,
    /// Byte budget consumed, as documented by the node.
    pub bytes: usize,
    /// Consecutive compact blocks.
    pub blocks: Vec<CompactItem>,
    /// First height not returned, if the pinned chain has more blocks.
    pub next_start: Option<u32>,
}

/// Acceptance of an already signed transaction.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Submitted {
    /// Accepted transaction identifier.
    pub txid: String,
    /// Current pooled or confirmed state.
    pub status: String,
}

/// Typed convenience methods over either an embedded or onion control client.
/// Calls are correlated and application errors retain their machine-readable code.
pub struct ApiClient<C> {
    control: C,
    next_id: u64,
}

impl<C: Control> ApiClient<C> {
    /// Wraps an already authenticated transport or trusted embedded connection.
    pub const fn new(control: C) -> Self {
        Self {
            control,
            next_id: 1,
        }
    }

    /// Returns ownership of the underlying control client.
    pub fn into_inner(self) -> C {
        self.control
    }

    /// Ends the underlying session before private wallet work.
    ///
    /// # Errors
    /// Returns transport shutdown errors.
    pub async fn close(&mut self) -> Result<()> {
        self.control.close().await
    }

    /// Sends one validated node method and decodes its correlated result.
    ///
    /// # Errors
    /// Returns stable [`Error::Api`] failures or transport/response errors.
    pub async fn call<T: DeserializeOwned>(&mut self, method: &str, params: Value) -> Result<T> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .filter(|id| *id <= MAX_SAFE_INTEGER)
            .unwrap_or(1);
        let request = ApiRequest {
            version: API_VERSION,
            id,
            method: method.into(),
            params,
        };
        request.validate()?;
        let _validated = crate::api::parse_query(method, request.params.clone())?;
        let json = serde_json::to_string(&request).map_err(|_| malformed())?;
        let response = self.control.call(&format!("api {json}")).await?;
        let reply: ApiReply = serde_json::from_str(&response).map_err(|_| malformed())?;
        if reply.version != API_VERSION || reply.id != id {
            return Err(malformed());
        }
        match (reply.result, reply.error) {
            (Some(result), None) => serde_json::from_value(result).map_err(|_| malformed()),
            (None, Some(error)) => Err(error.into()),
            _ => Err(malformed()),
        }
    }

    /// Reads API identity and compatibility information.
    pub async fn info(&mut self) -> Result<NodeInfo> {
        let info: NodeInfo = self.call("info", json!({})).await?;
        if info.api_version != API_VERSION || !valid_hash(&info.genesis_hash) {
            return Err(malformed());
        }
        Ok(info)
    }
    /// Reads current chain and pool status.
    pub async fn status(&mut self) -> Result<NodeStatus> {
        self.call("status", json!({})).await
    }
    /// Reads aggregate metrics without peer identities.
    pub async fn metrics(&mut self) -> Result<Value> {
        self.call("metrics", json!({})).await
    }
    /// Reads mining readiness.
    pub async fn readiness(&mut self) -> Result<Readiness> {
        self.call("readiness", json!({})).await
    }
    /// Reads a canonical block by height.
    pub async fn block(&mut self, height: u32) -> Result<BlockData> {
        let block: BlockData = self.call("block", json!({"height":height})).await?;
        if block.height != height || !block.canonical {
            return Err(malformed());
        }
        block.decode()?;
        Ok(block)
    }
    /// Reads a retained block by hash, including side branches.
    pub async fn block_by_hash(&mut self, hash: BlockHash) -> Result<BlockData> {
        let block: BlockData = self
            .call("block_by_hash", json!({"hash":hash.to_string()}))
            .await?;
        if block.hash != hash.to_string() {
            return Err(malformed());
        }
        block.decode()?;
        Ok(block)
    }
    /// Reads a canonical header.
    pub async fn header(&mut self, height: u32) -> Result<HeaderData> {
        let header: HeaderData = self.call("header", json!({"height":height})).await?;
        if header.height != height {
            return Err(malformed());
        }
        header.decode()?;
        Ok(header)
    }
    /// Reads a pooled or confirmed transaction.
    pub async fn transaction(&mut self, txid: TxId) -> Result<TransactionData> {
        let transaction: TransactionData = self
            .call("transaction", json!({"txid":txid.to_string()}))
            .await?;
        if transaction.txid != txid.to_string() {
            return Err(malformed());
        }
        match transaction.status.as_str() {
            "pooled"
                if transaction.block_hash.is_none()
                    && transaction.height.is_none()
                    && transaction.index.is_none()
                    && transaction.confirmations == 0 => {}
            "confirmed"
                if transaction.block_hash.as_deref().is_some_and(valid_hash)
                    && transaction.height.is_some()
                    && transaction.index.is_some()
                    && transaction.confirmations > 0 => {}
            _ => return Err(malformed()),
        }
        transaction.decode()?;
        Ok(transaction)
    }
    /// Reads a bounded public mempool page.
    pub async fn mempool(&mut self, offset: usize, limit: usize) -> Result<MempoolPage> {
        let page: MempoolPage = self
            .call("mempool", json!({"offset":offset,"limit":limit}))
            .await?;
        let next = offset
            .checked_add(page.transactions.len())
            .ok_or_else(malformed)?;
        if page.offset != offset
            || page.limit != limit
            || page.transactions.len() > limit
            || page.next_offset != (next < page.total).then_some(next)
        {
            return Err(malformed());
        }
        for entry in &page.transactions {
            if !valid_hash(&entry.txid) || entry.fee_raw.parse::<u64>().is_err() {
                return Err(malformed());
            }
        }
        Ok(page)
    }
    /// Reads a bounded compact-block range pinned to a canonical tip.
    pub async fn compact_range(
        &mut self,
        start: u32,
        count: u32,
        tip_hash: BlockHash,
    ) -> Result<CompactRange> {
        let range: CompactRange = self
            .call(
                "compact_range",
                json!({"start":start,"count":count,"tip_hash":tip_hash.to_string()}),
            )
            .await?;
        if range.start != start
            || range.tip_hash != tip_hash.to_string()
            || range.count == 0
            || range.count > count
            || usize::try_from(range.count).ok() != Some(range.blocks.len())
            || range.bytes > crate::api::MAX_COMPACT_RANGE_BYTES
        {
            return Err(malformed());
        }
        for (index, item) in range.blocks.iter().enumerate() {
            let expected = u32::try_from(index)
                .ok()
                .and_then(|index| start.checked_add(index));
            if expected != Some(item.height) || item.height > range.tip_height {
                return Err(malformed());
            }
            let compact = CompactBlock::from_slice(&crypto::encoding::from_hex(&item.hex)?)?;
            if compact.height != item.height || compact.hash.to_string() != item.hash {
                return Err(malformed());
            }
        }
        let next = start.checked_add(range.count);
        let expected_next = next.filter(|height| *height <= range.tip_height);
        if range.next_start != expected_next {
            return Err(malformed());
        }
        Ok(range)
    }
    /// Submits exact signed bytes. Transport failures are never blindly replayed.
    pub async fn submit(&mut self, transaction: &Transaction) -> Result<Submitted> {
        let result: Submitted = self
            .call(
                "submit",
                json!({"hex":crypto::encoding::to_hex(&transaction.to_vec())}),
            )
            .await?;
        if result.txid != transaction.txid().to_string()
            || !matches!(result.status.as_str(), "pooled" | "confirmed")
        {
            return Err(malformed());
        }
        Ok(result)
    }
}

fn malformed() -> Error {
    ApiError::new(
        "invalid_response",
        "invalid or mismatched API response",
        false,
    )
    .into()
}

fn valid_hash(text: &str) -> bool {
    text.len() == 64 && crypto::encoding::from_hex(text).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Reply(Value);
    impl Control for Reply {
        async fn call(&mut self, line: &str) -> Result<String> {
            let request: ApiRequest = serde_json::from_str(request_json(line).unwrap()).unwrap();
            let mut result = self.0.clone();
            if result.get("id").is_none() {
                result["id"] = json!(request.id);
            }
            Ok(result.to_string())
        }
    }

    #[tokio::test]
    async fn client_correlates_envelopes_and_preserves_error_codes() {
        let mut client = ApiClient::new(Reply(
            json!({"version":1,"error":{"code":"busy","message":"wait","retryable":true}}),
        ));
        assert!(
            matches!(client.status().await,Err(Error::Api(error)) if error.code=="busy" && error.retryable)
        );
        for malformed in [
            json!({"version":2,"result":{}}),
            json!({"version":1,"id":999,"result":{}}),
            json!({"version":1,"result":{},"error":{"code":"x","message":"x","retryable":false}}),
        ] {
            let mut client = ApiClient::new(Reply(malformed));
            assert!(
                matches!(client.call::<Value>("info",json!({})).await,Err(Error::Api(error)) if error.code=="invalid_response")
            );
        }
    }

    #[tokio::test]
    async fn invalid_envelopes_never_enter_the_node_queue() {
        let (events, mut receiver) = mpsc::channel(2);
        for json in [
            "not json",
            r#"{"version":2,"id":3,"method":"info"}"#,
            r#"{"version":1,"id":3,"method":"info","params":{"extra":true}}"#,
            r#"{"version":1,"id":3,"method":"stop"}"#,
        ] {
            let response = answer(&events, json).await;
            let reply: ApiReply =
                serde_json::from_str(response.strip_prefix("ok ").unwrap()).unwrap();
            assert!(reply.error.is_some());
            assert!(receiver.try_recv().is_err());
        }
    }

    #[test]
    fn only_known_reads_are_replayable() {
        assert!(read_only(
            r#"{"version":1,"id":1,"method":"info","params":{}}"#
        ));
        for method in ["submit", "stop", "unknown"] {
            assert!(!read_only(
                &json!({"version":1,"id":1,"method":method,"params":{}}).to_string()
            ));
        }
        assert!(!read_only(r#"{"version":2,"id":1,"method":"info"}"#));
    }
}
