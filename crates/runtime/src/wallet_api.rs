//! Authenticated, wallet-scoped JSON API over local standard input/output.
//!
//! This service opens no listener. Public chain data comes from the existing
//! Tor RPC client; wallet keys and private scanning remain in this process.

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use protocol::address::KryptosAddress;
use protocol::amount::RawCoin;
use protocol::consensus::next_height;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use wallet::operations::{Operation, OperationStatus};
use wallet::spend::Payment;
use wallet::wallet::Wallet;
use zeroize::Zeroizing;

use crate::api::{ApiError, ApiReply, ApiRequest, MAX_REQUEST_ID};
use crate::cli::{self, RpcArgs};
use crate::config::Network;
use crate::rpc::{Client, Endpoint, Token};
use crate::{Error, Result};

const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_AUTH_BYTES: usize = 256;
const MAX_UNLOCK_BYTES: usize = 4096;
const MAX_PAGE: u32 = 100;

/// Startup configuration. Node and wallet authentication are separate.
#[derive(clap::Args, Debug)]
pub struct WalletApiOptions {
    /// Existing wallet file; the service never creates or restores a wallet.
    #[arg(long)]
    pub wallet: PathBuf,
    /// Network that must match both the wallet and remote node.
    #[arg(long, default_value = "main")]
    pub network: Network,
    /// Existing file holding the local wallet-service token.
    #[arg(long)]
    pub token_file: PathBuf,
    /// Node's Tor v3 onion control endpoint.
    #[arg(long)]
    pub rpc: String,
    /// Existing file holding the node's distinct control token.
    #[arg(long)]
    pub rpc_token_file: PathBuf,
    /// Optional persistent Tor client state directory.
    #[arg(long)]
    pub datadir: Option<PathBuf>,
}

/// Runs the wallet service on the process's private standard input/output pipes.
///
/// # Errors
/// Returns startup, wallet, or stream errors from [`serve`].
pub fn serve_stdio(options: WalletApiOptions) -> Result<()> {
    let input = std::io::stdin();
    let output = std::io::stdout();
    serve(input.lock(), output.lock(), options)
}

/// Serves one authenticated, sequential session on caller-provided local I/O.
///
/// Send `auth <wallet-token>`, then `unlock <JSON string password>`, then
/// `api <JSON ApiRequest>` lines. Passwords travel only over the private pipe.
/// Wallet results use `ok <JSON ApiReply>` framing. No key export method exists.
/// The caller must not open the same wallet concurrently in another process.
///
/// # Errors
/// Fails on unusable configuration, wallet initialization, or local I/O failure.
pub fn serve(
    mut input: impl BufRead,
    mut output: impl Write,
    options: WalletApiOptions,
) -> Result<()> {
    let token = Token::from_file(&options.token_file)
        .map_err(|_| Error::Argument("cannot read the wallet API token file".into()))?;
    let node_token = Token::from_file(&options.rpc_token_file)
        .map_err(|_| Error::Argument("cannot read the node RPC token file".into()))?;
    if token.matches(node_token.expose()) {
        return Err(Error::Argument(
            "wallet API and node RPC must use different tokens".into(),
        ));
    }
    p2p::address::NetAddr::parse_endpoint(&options.rpc)
        .map_err(|_| Error::Argument("node RPC requires a valid Tor v3 onion endpoint".into()))?;
    let rpc = RpcArgs {
        rpc: options.rpc,
        datadir: options.datadir,
        rpc_token: Some(node_token.expose().to_owned()),
        rpc_token_file: None,
    };
    let executor = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    // Drop the service and its Tor handles before shutting down the runtime.
    let mut service: Option<WalletService> = None;
    let mut unlock_refusals = 0u8;
    let mut session = Session::new(token);
    loop {
        let limit = if !session.authorized {
            MAX_AUTH_BYTES
        } else if service.is_none() {
            MAX_UNLOCK_BYTES
        } else {
            MAX_REQUEST_BYTES
        };
        let line = match bounded_line(&mut input, limit) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => {
                writeln!(output, "err invalid request framing")?;
                output.flush()?;
                break;
            }
        };
        let (reply, close) = match session.gate(&line) {
            Gate::Reply(reply, close) => (reply.to_owned(), close),
            Gate::Unlock(payload) => {
                if service.is_some() {
                    ("err wallet already unlocked".to_owned(), false)
                } else {
                    let unlocked =
                        WalletService::unlock(&options.wallet, options.network, &rpc, payload).ok();
                    if let Some(unlocked) = unlocked {
                        service = Some(unlocked);
                        ("ok".to_owned(), false)
                    } else {
                        unlock_refusals = unlock_refusals.saturating_add(1);
                        ("err cannot unlock wallet".to_owned(), unlock_refusals >= 3)
                    }
                }
            }
            Gate::Request(payload) => {
                if let Some(service) = service.as_mut() {
                    let response = executor.block_on(service.answer(payload));
                    let encoded = serde_json::to_string(&response)
                        .map_err(|_| Error::Argument("cannot encode wallet API reply".into()))?;
                    (format!("ok {encoded}"), false)
                } else {
                    ("err wallet is locked".to_owned(), false)
                }
            }
        };
        writeln!(output, "{reply}")?;
        output.flush()?;
        if close {
            break;
        }
    }
    Ok(())
}

// Take bounds allocation even when the peer never sends a newline. A framing
// failure ends this process-local session rather than attempting to resync it.
fn bounded_line(
    reader: &mut impl BufRead,
    limit: usize,
) -> std::io::Result<Option<Zeroizing<String>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    let read = (&mut *reader)
        .take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_until(b'\n', &mut bytes)?;
    if read == 0 {
        return Ok(None);
    }
    if read > limit || bytes.last() != Some(&b'\n') {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    bytes.pop();
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    Ok(Some(Zeroizing::new(text.to_owned())))
}

struct Session {
    token: Token,
    authorized: bool,
    refusals: u8,
}

enum Gate<'a> {
    Reply(&'static str, bool),
    Unlock(&'a str),
    Request(&'a str),
}

impl Session {
    fn new(token: Token) -> Self {
        Self {
            token,
            authorized: false,
            refusals: 0,
        }
    }

    fn gate<'a>(&mut self, line: &'a str) -> Gate<'a> {
        if !self.authorized {
            let mut words = line.split_whitespace();
            if words.next() == Some("auth")
                && words.next().is_some_and(|text| self.token.matches(text))
                && words.next().is_none()
            {
                self.authorized = true;
                return Gate::Reply("ok", false);
            }
            self.refusals = self.refusals.saturating_add(1);
            return Gate::Reply("err unauthorized", self.refusals >= 3);
        }
        if let Some(password) = line.strip_prefix("unlock ") {
            return Gate::Unlock(password);
        }
        match line.strip_prefix("api ") {
            Some(payload) => Gate::Request(payload),
            None => Gate::Reply("err expected unlock or api request", false),
        }
    }
}

struct WalletService {
    wallet: Wallet,
    network: Network,
    rpc: RpcArgs,
    endpoint: Option<Endpoint>,
}

impl WalletService {
    fn unlock(path: &Path, network: Network, rpc: &RpcArgs, payload: &str) -> Result<Self> {
        // Borrow ordinary passwords from the zeroizing input frame. JSON escape
        // sequences need a decoded allocation, which is zeroized after opening.
        let decoded;
        let password = match serde_json::from_str::<&str>(payload) {
            Ok(password) => password,
            Err(_) => {
                decoded = Zeroizing::new(
                    serde_json::from_str::<String>(payload)
                        .map_err(|_| Error::Argument("invalid wallet unlock request".into()))?,
                );
                decoded.as_str()
            }
        };
        if password.is_empty() {
            return Err(Error::Argument("wallet password must not be empty".into()));
        }
        let genesis = chain::genesis::genesis(&network.params()).hash();
        let wallet = Wallet::open(path, genesis, password.as_bytes()).map_err(|_| {
            Error::Argument("cannot open the configured wallet for this network".into())
        })?;
        Ok(Self {
            wallet,
            network,
            rpc: RpcArgs {
                rpc: rpc.rpc.clone(),
                datadir: rpc.datadir.clone(),
                rpc_token: rpc.rpc_token.clone(),
                rpc_token_file: rpc.rpc_token_file.clone(),
            },
            endpoint: None,
        })
    }

    async fn answer(&mut self, payload: &str) -> ApiReply {
        let request = match serde_json::from_str::<ApiRequest>(payload) {
            Ok(request) => request,
            Err(_) => {
                return ApiReply::failure(
                    recover_id(payload),
                    ApiError::new(
                        "invalid_request",
                        "invalid wallet API request envelope",
                        false,
                    ),
                );
            }
        };
        let id = request.id;
        if id > MAX_REQUEST_ID {
            return ApiReply::failure(
                0,
                ApiError::new(
                    "invalid_request",
                    "request id exceeds the safe integer range",
                    false,
                ),
            );
        }
        if let Err(error) = request.validate() {
            return ApiReply::failure(id, error);
        }
        match self.execute(&request.method, request.params).await {
            Ok(value) => ApiReply::success(id, value),
            Err(error) => ApiReply::failure(id, error),
        }
    }

    async fn execute(
        &mut self,
        method: &str,
        params: Value,
    ) -> std::result::Result<Value, ApiError> {
        match method {
            "address" => {
                let _: EmptyParams = decode(params)?;
                let (index, address) = self
                    .wallet
                    .current_receive_address()
                    .map_err(|_| wallet_error())?
                    .ok_or_else(|| {
                        ApiError::new(
                            "address_exhausted",
                            "no unused receiving address remains",
                            false,
                        )
                    })?;
                Ok(json!({
                    "address": address.encode(self.network.address_network()),
                    "address_index": index.to_string(),
                    "auto_rotate_receive": self.wallet.auto_rotate_receive().map_err(|_| wallet_error())?,
                }))
            }
            "balance" | "sync" => {
                let params: SyncParams = decode(params)?;
                let mut client = self.connect().await?;
                let scanned = cli::sync_wallet(&mut client, &self.wallet, params.light)
                    .await
                    .map_err(|_| {
                        ApiError::new(
                            "sync_failed",
                            "wallet synchronization failed; no balance result is available",
                            true,
                        )
                    })?;
                Ok(json!({
                    "network": self.network.to_string(),
                    "scanned_height": scanned,
                    "scanned_hash": self.wallet.scanned_hash(scanned).map_err(|_| wallet_error())?.map(|hash| hash.to_string()),
                    "balance_raw": self.wallet.balance().map_err(|_| wallet_error())?.to_string(),
                    "unspent_notes": self.wallet.unspent().map_err(|_| wallet_error())?.len(),
                    "locked_notes": self.wallet.locked_positions().map_err(|_| wallet_error())?.len(),
                    "balance_scope": "chain_unspent_including_pending_reservations",
                }))
            }
            "operations" => {
                let params: ListParams = decode(params)?;
                if params.limit == 0 || params.limit > MAX_PAGE {
                    return Err(invalid("limit must be between 1 and 100"));
                }
                let cursor = params.cursor.as_deref().map(decimal).transpose()?;
                let operations = self.wallet.operations().map_err(|_| wallet_error())?;
                let mut page = operations
                    .iter()
                    .filter(|operation| cursor.is_none_or(|cursor| operation.id > cursor));
                let selected: Vec<_> = page.by_ref().take(params.limit as usize).collect();
                let next = if page.next().is_some() {
                    selected.last().map(|operation| operation.id.to_string())
                } else {
                    None
                };
                let values = selected
                    .iter()
                    .map(|operation| operation_json(operation, self.network))
                    .collect::<Vec<_>>();
                Ok(json!({"operations": values, "next_cursor": next}))
            }
            "operation" => {
                let params: OperationParams = decode(params)?;
                let operation = self.operation(decimal(&params.operation_id)?)?;
                Ok(operation_json(&operation, self.network))
            }
            "send" => {
                let params: SendParams = decode(params)?;
                self.send(params).await
            }
            "retry_send" => {
                let params: OperationParams = decode(params)?;
                let operation = self.operation(decimal(&params.operation_id)?)?;
                // Validate a durable signed transaction before connecting. This
                // path never invokes a prover or constructs another payment.
                cli::saved_payment_transaction(&operation).map_err(|_| {
                    ApiError::new(
                        "payment_not_ready",
                        "operation has no recoverable recorded payment; inspect its status",
                        false,
                    )
                })?;
                let id = operation.id;
                let mut client = self.connect().await.map_err(|_| pending(id))?;
                let txid = cli::submit_saved_payment(&mut client, &self.wallet, operation)
                    .await
                    .map_err(|_| pending(id))?;
                self.payment_result(id, txid)
            }
            _ => Err(ApiError::new(
                "method_not_found",
                "unknown wallet API method",
                false,
            )),
        }
    }

    fn operation(&self, id: u64) -> std::result::Result<Operation, ApiError> {
        self.wallet.operation(id).map_err(|error| match error {
            wallet::Error::NoOperation(_) => {
                ApiError::new("not_found", "wallet operation not found", false)
            }
            _ => wallet_error(),
        })
    }

    async fn connect(&mut self) -> std::result::Result<Client, ApiError> {
        if self.endpoint.is_none() {
            self.endpoint = Some(self.rpc.endpoint().await.map_err(|_| node_error())?);
        }
        let endpoint = self.endpoint.as_ref().ok_or_else(node_error)?;
        let mut client = endpoint.connect().await.map_err(|_| node_error())?;
        let genesis = cli::fetch_genesis(&mut client)
            .await
            .map_err(|_| node_error())?;
        if genesis != chain::genesis::genesis(&self.network.params()).hash() {
            return Err(ApiError::new(
                "network_mismatch",
                "node and configured wallet networks differ",
                false,
            ));
        }
        Ok(client)
    }

    async fn send(&mut self, params: SendParams) -> std::result::Result<Value, ApiError> {
        let amount = decimal(&params.amount_raw)?;
        if amount == 0 {
            return Err(invalid("amount_raw must be positive"));
        }
        let amount = RawCoin::from_raw(amount)
            .map_err(|_| invalid("amount_raw exceeds the supported amount range"))?;
        let recipient = KryptosAddress::decode(&params.to, self.network.address_network())
            .map_err(|_| invalid("recipient address is invalid for this network"))?;
        let mut client = self.connect().await?;
        let scanned = cli::sync_wallet(&mut client, &self.wallet, params.light)
            .await
            .map_err(|_| {
                ApiError::new(
                    "sync_failed",
                    "wallet synchronization failed before preparing payment",
                    true,
                )
            })?;
        drop(client);
        let height = next_height(scanned).map_err(|_| wallet_error())?;
        let branch = self.network.params().branch_at(height);
        let operation = cli::prepare_wallet_payment(
            &self.wallet,
            Payment { recipient, amount },
            branch,
            params.new_payment,
        )
        .map_err(|_| {
            ApiError::new(
                "payment_not_prepared",
                "payment preparation failed; inspect operations before trying again",
                false,
            )
        })?;
        let id = operation.id;
        cli::saved_payment_transaction(&operation).map_err(|_| pending(id))?;
        // A fresh session follows private scanning/proving. The shared CLI
        // reconciliation checks every retained txid before resubmitting bytes.
        let mut client = self.connect().await.map_err(|_| pending(id))?;
        let txid = cli::submit_saved_payment(&mut client, &self.wallet, operation)
            .await
            .map_err(|_| pending(id))?;
        self.payment_result(id, txid)
    }

    fn payment_result(&self, id: u64, txid: String) -> std::result::Result<Value, ApiError> {
        let operation = self.operation(id)?;
        // Reconciliation can select a previously confirmed attempt. Report
        // that persisted attempt's fee, not a superseded transaction's fee.
        let transaction = cli::saved_payment_transaction(&operation).map_err(|_| pending(id))?;
        if transaction.txid().to_string() != txid {
            return Err(pending(id));
        }
        Ok(json!({
            "operation_id": id.to_string(),
            "txid": txid,
            "fee_raw": transaction.fee().raw().to_string(),
            "status": operation_status(&operation.status),
        }))
    }
}

fn recover_id(payload: &str) -> u64 {
    serde_json::from_str::<Value>(payload)
        .ok()
        .and_then(|value| value.get("id").and_then(Value::as_u64))
        .filter(|id| *id <= MAX_REQUEST_ID)
        .unwrap_or(0)
}

fn decode<T: DeserializeOwned>(params: Value) -> std::result::Result<T, ApiError> {
    serde_json::from_value(params)
        .map_err(|_| invalid("invalid or unknown wallet method parameters"))
}

fn decimal(text: &str) -> std::result::Result<u64, ApiError> {
    if text.is_empty()
        || text.len() > 20
        || !text.bytes().all(|byte| byte.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(invalid("expected a canonical unsigned decimal string"));
    }
    text.parse()
        .map_err(|_| invalid("decimal value exceeds u64"))
}

fn invalid(message: &str) -> ApiError {
    ApiError::new("invalid_params", message, false)
}

fn wallet_error() -> ApiError {
    ApiError::new(
        "wallet_error",
        "configured wallet could not complete the operation",
        false,
    )
}

fn node_error() -> ApiError {
    ApiError::new(
        "node_unavailable",
        "node connection or authentication failed",
        true,
    )
}

fn pending(id: u64) -> ApiError {
    ApiError::new(
        "payment_pending",
        format!("operation {id} is retained; inspect operation and use retry_send with its operation_id; do not create a new payment"),
        false,
    )
}

// Explicit allowlist: never serialize Operation/WalletKeys directly. In
// particular transaction bytes, failure text and spending/viewing keys stay out.
fn operation_json(operation: &Operation, network: Network) -> Value {
    let (built_at, confirmed_height) = match operation.status {
        OperationStatus::Submitted { built_at, .. } => (Some(built_at), None),
        OperationStatus::Confirmed { height, .. } => (None, Some(height)),
        _ => (None, None),
    };
    let recipients: Vec<_> = operation
        .recipients
        .iter()
        .map(|payment| {
            json!({
                "address": payment.recipient.encode(network.address_network()),
                "amount_raw": payment.amount.raw().to_string(),
            })
        })
        .collect();
    json!({
        "operation_id": operation.id.to_string(),
        "created_at": operation.created_at.to_string(),
        "status": operation_status(&operation.status),
        "txid": operation.status.txid().map(|id| id.to_string()),
        "built_at": built_at,
        "confirmed_height": confirmed_height,
        "attempts": operation.attempts,
        "recipients": recipients,
        "locked_notes": operation.locked.len(),
        "previous_attempts": operation.previous_transactions.len(),
    })
}

fn operation_status(status: &OperationStatus) -> &'static str {
    match status {
        OperationStatus::Queued => "queued",
        OperationStatus::Proving => "legacy_proving",
        OperationStatus::Building => "building",
        OperationStatus::Submitted { .. } => "submitted",
        OperationStatus::Confirmed { .. } => "confirmed",
        OperationStatus::Failed(_) => "failed",
        OperationStatus::Cancelled => "cancelled",
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncParams {
    #[serde(default)]
    light: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationParams {
    operation_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default = "page_size")]
    limit: u32,
}

fn page_size() -> u32 {
    50
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendParams {
    to: String,
    amount_raw: String,
    #[serde(default)]
    new_payment: bool,
    #[serde(default)]
    light: bool,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

    use super::*;
    use crate::rpc::Token;
    use crypto::keys::SpendingKey;

    #[test]
    fn authentication_requires_its_own_exact_token_and_closes_after_three_refusals() {
        let mut session = Session::new(Token::new("wallet-only-test-token").unwrap());
        assert!(matches!(
            session.gate("api {}"),
            Gate::Reply("err unauthorized", false)
        ));
        assert!(matches!(
            session.gate("auth wrong"),
            Gate::Reply("err unauthorized", false)
        ));
        assert!(matches!(
            session.gate("auth wallet-only-test-token extra"),
            Gate::Reply("err unauthorized", true)
        ));
        let mut session = Session::new(Token::new("wallet-only-test-token").unwrap());
        assert!(matches!(
            session.gate("auth wallet-only-test-token"),
            Gate::Reply("ok", false)
        ));
        assert!(matches!(session.gate("api {}"), Gate::Request("{}")));
    }

    #[test]
    fn line_limits_apply_before_allocation_can_grow_unbounded() {
        assert!(bounded_line(&mut &b"auth token\n"[..], 256)
            .unwrap()
            .is_some());
        assert!(bounded_line(&mut &b"no-newline"[..], 256).is_err());
        assert!(bounded_line(&mut &b"abcdef\n"[..], 4).is_err());
        assert!(bounded_line(&mut &b"\xff\n"[..], 256).is_err());
    }

    fn fixture() -> (tempfile::TempDir, WalletService) {
        let directory = tempfile::tempdir().unwrap();
        let network = Network::Testnet;
        let genesis = chain::genesis::genesis(&network.params()).hash();
        let wallet = Wallet::create(
            directory.path().join("wallet.redb"),
            &SpendingKey::from_bytes([43; 32]),
            genesis,
            b"wallet test password",
            &mut rand::rngs::OsRng,
        )
        .unwrap();
        let service = WalletService {
            wallet,
            network,
            rpc: RpcArgs {
                rpc: "not-a-node".into(),
                datadir: None,
                rpc_token: Some("node-only-test-token".into()),
                rpc_token_file: None,
            },
            endpoint: None,
        };
        (directory, service)
    }

    #[tokio::test]
    async fn invalid_envelopes_and_parameters_fail_without_node_access() {
        let (_directory, mut service) = fixture();
        for payload in [
            r#"{"version":1,"id":1,"method":"address","params":{"spending_key":"secret"}}"#,
            r#"{"version":1,"id":1,"method":"balance","params":{"light":"false"}}"#,
            r#"{"version":1,"id":1,"method":"operations","params":{"limit":101}}"#,
            r#"{"version":1,"id":1,"method":"retry_send","params":{"operation_id":1}}"#,
            r#"{"version":1,"id":1,"method":"send","params":{"to":"x","amount_raw":"01"}}"#,
            r#"{"version":1,"id":9007199254740992,"method":"address","params":{}}"#,
            r#"{"version":1,"id":1,"method":"address","params":{},"secret":"x"}"#,
        ] {
            let reply = service.answer(payload).await;
            assert!(reply.error.is_some(), "accepted {payload}");
            assert!(service.endpoint.is_none());
        }
        assert!(service
            .answer(r#"{"version":2,"id":2,"method":"address","params":{}}"#)
            .await
            .error
            .is_some());
    }

    #[tokio::test]
    async fn incomplete_saved_operations_cannot_be_rebuilt_by_retry() {
        let (_directory, mut service) = fixture();
        let operation = service.wallet.add_operation(None, 0, 1).unwrap();
        let payload = json!({"version":1,"id":1,"method":"retry_send","params":{"operation_id":operation.id.to_string()}}).to_string();
        let reply = service.answer(&payload).await;
        assert_eq!(reply.error.unwrap().code, "payment_not_ready");
        let retained = service.wallet.operation(operation.id).unwrap();
        assert_eq!(retained.status, OperationStatus::Queued);
        assert!(retained.transaction.is_none());
        assert_eq!(retained.attempts, 0);
        assert!(service.endpoint.is_none());
    }

    #[tokio::test]
    async fn responses_only_contain_allowlisted_wallet_data() {
        let (_directory, mut service) = fixture();
        let mut operation = service.wallet.add_operation(None, 0, 1).unwrap();
        operation.status = OperationStatus::Failed("never-serialize-this-secret".into());
        operation.transaction = Some(b"never-serialize-this-transaction".to_vec());
        service.wallet.put_operation(&operation).unwrap();
        let response = service
            .answer(r#"{"version":1,"id":1,"method":"operations","params":{}}"#)
            .await;
        let text = serde_json::to_string(&response).unwrap();
        assert!(!text.contains("never-serialize"));
        assert!(!text.contains("spending_key"));
        assert!(!text.contains("viewing_key"));
        assert!(!text.contains("node-only-test-token"));
        assert!(!text.contains(&crypto::encoding::to_hex(&[43; 32])));
        assert_eq!(
            response.result.unwrap()["operations"][0]["status"],
            "failed"
        );
    }

    #[test]
    fn numeric_strings_are_canonical_and_lossless() {
        assert_eq!(decimal("18446744073709551615").unwrap(), u64::MAX);
        for invalid in ["", "01", "+1", " 1", "1.0", "-1", "18446744073709551616"] {
            assert!(decimal(invalid).is_err());
        }
    }

    #[test]
    fn node_and_wallet_tokens_must_be_distinct_before_opening_any_wallet() {
        let directory = tempfile::tempdir().unwrap();
        let token_file = directory.path().join("wallet.token");
        let rpc_token_file = directory.path().join("node.token");
        Token::new("same-test-token")
            .unwrap()
            .write_to(&token_file)
            .unwrap();
        Token::new("same-test-token")
            .unwrap()
            .write_to(&rpc_token_file)
            .unwrap();
        let options = WalletApiOptions {
            wallet: directory.path().join("not-created.redb"),
            network: Network::Testnet,
            token_file,
            rpc: "not-a-node".into(),
            rpc_token_file,
            datadir: None,
        };
        let mut output = Vec::new();
        let error = serve(&b""[..], &mut output, options).unwrap_err();
        assert!(error.to_string().contains("different tokens"));
        assert!(!error.to_string().contains("same-test-token"));
        assert!(output.is_empty());
    }

    fn stdio_fixture() -> (tempfile::TempDir, WalletApiOptions) {
        let (directory, service) = fixture();
        drop(service);
        let token_file = directory.path().join("wallet.token");
        let rpc_token_file = directory.path().join("node.token");
        Token::new("wallet-stdio-test-token")
            .unwrap()
            .write_to(&token_file)
            .unwrap();
        Token::new("node-stdio-test-token")
            .unwrap()
            .write_to(&rpc_token_file)
            .unwrap();
        let options = WalletApiOptions {
            wallet: directory.path().join("wallet.redb"),
            network: Network::Testnet,
            token_file,
            rpc: p2p::address::NetAddr::TorV3([44; 32]).endpoint(1),
            rpc_token_file,
            datadir: None,
        };
        (directory, options)
    }

    #[test]
    fn stdio_service_requires_auth_and_unlock_without_echoing_secrets() {
        let (_directory, options) = stdio_fixture();
        let input = concat!(
            "unlock \"wallet test password\"\n",
            "auth wallet-stdio-test-token\n",
            "api {\"version\":1,\"id\":1,\"method\":\"address\"}\n",
            "unlock \"incorrect wallet password\"\n",
            "unlock \"wallet test password\"\n",
            "unlock \"wallet test password\"\n",
            "api {\"version\":1,\"id\":2,\"method\":\"address\"}\n",
        );
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output, options).unwrap();
        let output = String::from_utf8(output).unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(lines.len(), 7);
        assert_eq!(lines[0], "err unauthorized");
        assert_eq!(lines[1], "ok");
        assert_eq!(lines[2], "err wallet is locked");
        assert_eq!(lines[3], "err cannot unlock wallet");
        assert_eq!(lines[4], "ok");
        assert_eq!(lines[5], "err wallet already unlocked");
        let response: ApiReply =
            serde_json::from_str(lines[6].strip_prefix("ok ").unwrap()).unwrap();
        assert_eq!(response.id, 2);
        assert!(response.result.unwrap()["address"].is_string());
        assert!(!output.contains("wallet-stdio-test-token"));
        assert!(!output.contains("node-stdio-test-token"));
        assert!(!output.contains("wallet test password"));
        assert!(!output.contains("incorrect wallet password"));
        assert!(!output.contains("spending_key"));
    }

    #[test]
    fn stdio_service_closes_after_three_invalid_unlock_attempts() {
        let (_directory, options) = stdio_fixture();
        let input = concat!(
            "auth wallet-stdio-test-token\n",
            "unlock not-json\n",
            "unlock \"\"\n",
            "unlock \"incorrect wallet password\"\n",
            "unlock \"wallet test password\"\n",
            "api {\"version\":1,\"id\":1,\"method\":\"address\"}\n",
        );
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output, options).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "ok\nerr cannot unlock wallet\nerr cannot unlock wallet\nerr cannot unlock wallet\n"
        );
    }

    #[test]
    fn stdio_service_accepts_json_escaped_passwords() {
        let (_directory, options) = stdio_fixture();
        let input = concat!(
            "auth wallet-stdio-test-token\n",
            "unlock \"wallet\\u0020test password\"\n",
        );
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output, options).unwrap();
        assert_eq!(String::from_utf8(output).unwrap(), "ok\nok\n");
    }

    #[test]
    fn stdio_service_bounds_unlock_frames_before_opening_the_wallet() {
        let (_directory, options) = stdio_fixture();
        let input = format!(
            "auth wallet-stdio-test-token\nunlock \"{}\"\n",
            "x".repeat(MAX_UNLOCK_BYTES)
        );
        let mut output = Vec::new();
        serve(input.as_bytes(), &mut output, options).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "ok\nerr invalid request framing\n"
        );
    }
}
