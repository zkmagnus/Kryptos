//! The local control socket: one request per line, one reply per line.
//! A session must start by presenting the node's token; anything else
//! before that is refused, and three refusals close the connection.
//!
//! ```text
//! auth <token> -> ok | err unauthorized
//! api {"version":1,"id":1,"method":"status","params":{}}
//! ```
//! After authentication, only versioned `api` requests are admitted. Replies
//! carry an `ok ` prefix followed by a correlated JSON result/error envelope.
//!
//! The token is a random 32-byte hex string the node generates on first
//! startup and persists in `rpc.token` in its data directory. Later starts
//! reuse the file unless a token is explicitly given with `--rpc-token`.
//! It is a shared secret, compared in constant
//! time. Optional local RPC listeners bind only to IPv4 localhost; remote
//! requests arrive directly on streams accepted by the embedded onion service.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::tor::TorNetwork;
use crypto::encoding::to_hex;
use p2p::transport::Stream;
use protocol::transaction::TxId;
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Semaphore};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::node::{Event, Request, Response, TxStatus};
use crate::{Error, Result};

pub mod api;

/// File name of the token in a node's data directory.
pub const TOKEN_FILE: &str = "rpc.token";
/// How long a client waits for one reply before giving up.
const CALL_TIMEOUT: Duration = Duration::from_secs(120);
/// One retry permits a fresh circuit after a transient disconnect, without
/// keeping a command alive indefinitely during an outage.
const CONNECT_ATTEMPTS: usize = 2;
const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(250);
const SESSION_TIMEOUT: Duration = Duration::from_secs(240);
/// Maximum wait for space in the node's bounded event queue.
pub const QUEUE_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum wait for an admitted request's answer. Started writes may finish later.
pub const DISPATCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest reply a client will buffer. A full block's hex is tens of
/// megabytes; past this the node is misbehaving and the client bails
/// rather than allocating without bound.
const MAX_REPLY_BYTES: usize = 128 * 1024 * 1024;
/// Longest token accepted, in bytes.
pub const MAX_TOKEN_LEN: usize = 128;
/// Refusals before a session is closed.
const MAX_REFUSALS: u32 = 3;
/// Bytes of randomness in a generated token.
const TOKEN_RANDOM_BYTES: usize = 32;
/// The reply to a request without a valid token.
const UNAUTHORIZED: &str = "err unauthorized";

/// The shared secret a client must present first.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Token(Vec<u8>);

impl core::fmt::Debug for Token {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Token(<secret>)")
    }
}

impl Token {
    /// A fresh random token: 32 bytes as hex.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut bytes = [0u8; TOKEN_RANDOM_BYTES];
        rng.fill_bytes(&mut bytes);
        Self(to_hex(&bytes).into_bytes())
    }

    /// A token from its text: non-empty, at most [`MAX_TOKEN_LEN`] bytes,
    /// no whitespace, since a line carries it.
    ///
    /// # Errors
    /// Returns [`Error::Argument`] for an unusable token.
    pub fn new(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_TOKEN_LEN || text.contains(char::is_whitespace) {
            return Err(Error::Argument(
                "token must be 1 to 128 bytes without whitespace".into(),
            ));
        }
        Ok(Self(text.as_bytes().to_vec()))
    }

    /// Reads a token file, ignoring surrounding whitespace.
    ///
    /// # Errors
    /// Fails if the file cannot be read or holds an unusable token.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::new(&std::fs::read_to_string(path)?)
    }

    /// Writes the token to `path`, readable only by the owner on Unix.
    ///
    /// # Errors
    /// Fails if the file cannot be written.
    pub fn write_to(&self, path: impl AsRef<Path>) -> Result<()> {
        crate::paths::write_private(path.as_ref(), self.expose().as_bytes())
    }

    /// The token text, for writing it out or presenting it.
    pub fn expose(&self) -> &str {
        // Only constructed from `str`, so this cannot fail.
        core::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// Whether `presented` is this token, in time independent of where
    /// they differ.
    #[must_use]
    pub fn matches(&self, presented: &str) -> bool {
        self.0.ct_eq(presented.as_bytes()).into()
    }
}

/// Binds a local RPC endpoint after enforcing the loopback-only boundary.
///
/// # Errors
/// Rejects any address other than IPv4 localhost or a failed bind.
pub async fn bind_local(addr: SocketAddr) -> Result<TcpListener> {
    if addr.ip() != std::net::IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(Error::Argument("local RPC must bind to 127.0.0.1".into()));
    }
    Ok(TcpListener::bind(addr).await?)
}

/// Serves requests forever, each session behind the token.
pub async fn serve(listener: TcpListener, events: mpsc::Sender<Event>, token: Token) {
    let slots = Arc::new(Semaphore::new(32));
    while let Ok((stream, _)) = listener.accept().await {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let events = events.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let _permit = permit;
            serve_stream(stream, events, token).await;
        });
    }
}

/// What a session does with one line before it reaches the node.
enum Gate {
    /// The line is a request to dispatch.
    Pass,
    /// Reply with this and continue.
    Reply(&'static str),
    /// Reply with this and close.
    Close(&'static str),
}

/// Per-session token state.
struct Auth {
    token: Token,
    authorized: bool,
    refusals: u32,
}

impl Auth {
    fn new(token: Token) -> Self {
        Self {
            token,
            authorized: false,
            refusals: 0,
        }
    }

    /// Handles `auth` lines and refuses everything else until one
    /// succeeded.
    fn gate(&mut self, line: &str) -> Gate {
        if let Some(presented) = line.strip_prefix("auth ") {
            if self.token.matches(presented.trim()) {
                self.authorized = true;
                return Gate::Reply("ok");
            }
            return self.refuse();
        }
        if self.authorized {
            Gate::Pass
        } else {
            self.refuse()
        }
    }

    fn refuse(&mut self) -> Gate {
        self.refusals = self.refusals.saturating_add(1);
        if self.refusals >= MAX_REFUSALS {
            Gate::Close(UNAUTHORIZED)
        } else {
            Gate::Reply(UNAUTHORIZED)
        }
    }
}

/// Serves one authenticated control connection over an already accepted stream.
pub async fn serve_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    events: mpsc::Sender<Event>,
    token: Token,
) {
    let (read, mut write) = tokio::io::split(stream);
    let mut reader = BufReader::new(read);
    let mut auth = Auth::new(token);
    loop {
        let limit = if auth.authorized {
            32 * 1024 * 1024
        } else {
            256
        };
        let Ok(Ok(Some(line))) = tokio::time::timeout(
            Duration::from_secs(30),
            read_bounded_line(&mut reader, limit),
        )
        .await
        else {
            break;
        };
        let (reply, close) = match auth.gate(&line) {
            Gate::Pass => (answer(&events, &line).await, false),
            Gate::Reply(text) => (text.to_string(), false),
            Gate::Close(text) => (text.to_string(), true),
        };
        if !matches!(
            tokio::time::timeout(CALL_TIMEOUT, async {
                write.write_all(format!("{reply}\n").as_bytes()).await?;
                write.flush().await
            })
            .await,
            Ok(Ok(()))
        ) || close
        {
            break;
        }
    }
}

/// Reads at most `limit` bytes, rejecting an unfinished or oversized line.
async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<Option<String>> {
    let mut bytes = Vec::new();
    let max_read = u64::try_from(limit)
        .ok()
        .and_then(|limit| limit.checked_add(1))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "RPC line limit is too large",
            )
        })?;
    reader.take(max_read).read_until(b'\n', &mut bytes).await?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > limit || !bytes.ends_with(b"\n") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "RPC line too large or incomplete",
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Parses, dispatches and formats one authorized request line.
async fn answer(events: &mpsc::Sender<Event>, line: &str) -> String {
    match api::request_json(line) {
        Some(json) => api::answer(events, json).await,
        None => api::format_result(
            0,
            Err(crate::api::ApiError::new(
                "invalid_request",
                "requests must use the api prefix",
                false,
            )),
        ),
    }
}

async fn dispatch(events: &mpsc::Sender<Event>, request: Request) -> Result<Response> {
    dispatch_with_timeouts(events, request, QUEUE_TIMEOUT, DISPATCH_TIMEOUT).await
}

async fn dispatch_with_timeouts(
    events: &mpsc::Sender<Event>,
    request: Request,
    queue_timeout: Duration,
    execution_timeout: Duration,
) -> Result<Response> {
    let mutating = matches!(
        &request,
        Request::Submit(_)
            | Request::SubmitBlock(_)
            | Request::Stop
            | Request::Api(crate::api::Query::Submit { .. })
    );
    let (reply, response) = oneshot::channel();
    let permit = tokio::time::timeout(queue_timeout, events.reserve())
        .await
        .map_err(|_| crate::api::ApiError::new("busy", "node request queue is busy", true))?
        .map_err(|_| Error::Stopped)?;
    permit.send(Event::Rpc { request, reply });
    match tokio::time::timeout(execution_timeout, response).await {
        Ok(Ok(response)) => Ok(response),
        // After admission, a lost response cannot establish whether a write ran.
        Ok(Err(_)) | Err(_) if mutating => Err(crate::api::ApiError::new(
            "outcome_unknown",
            "request outcome unknown; check transaction status before resubmitting",
            false,
        )
        .into()),
        Ok(Err(_)) => Err(Error::Stopped),
        Err(_) => {
            Err(crate::api::ApiError::new("timeout", "node request deadline exceeded", true).into())
        }
    }
}

/// Where a node's onion control service is and how to unlock it.
#[derive(Clone, Debug)]
pub struct Endpoint {
    /// The validated onion-service address, as `<v3 hostname>.onion:port`.
    pub addr: String,
    /// The node's token.
    pub token: Token,
    /// Shared embedded Tor client for this application.
    pub network: Arc<TorNetwork>,
}

/// A node reached over an onion stream or through its in-process event channel.
#[derive(Clone)]
pub enum Source {
    /// An authenticated remote onion control service.
    Remote(Endpoint),
    /// A node owned by the same application.
    Embedded(mpsc::Sender<Event>),
}

impl Source {
    /// Opens a connection without a socket for an embedded node.
    ///
    /// # Errors
    /// Fails if a remote endpoint cannot be reached or authenticated.
    pub async fn connect(&self) -> Result<Connection> {
        match self {
            Self::Remote(endpoint) => Ok(Connection::Remote(endpoint.connect().await?)),
            Self::Embedded(events) => Ok(Connection::Embedded(events.clone())),
        }
    }
}

/// The wallet's control interface, independent of transport.
pub trait Control: Send {
    /// Sends a control command and returns its result without framing.
    fn call(&mut self, line: &str) -> impl std::future::Future<Output = Result<String>> + Send;

    /// Ends a download session before private wallet processing. In-process
    /// sources need no transport shutdown; socket implementations send EOF.
    fn close(&mut self) -> impl std::future::Future<Output = Result<()>> + Send {
        async { Ok(()) }
    }
}

// Let typed API sessions borrow a transport without taking ownership of it.
// In particular, closing the API session must still close the real transport
// before the wallet starts private scanning.
impl<C: Control + ?Sized> Control for &mut C {
    async fn call(&mut self, line: &str) -> Result<String> {
        (**self).call(line).await
    }

    async fn close(&mut self) -> Result<()> {
        (**self).close().await
    }
}

/// Looks up a transaction using version 1's body-independent status method.
///
/// # Errors
/// Fails on a transport error or a malformed status reply.
pub async fn transaction_status(client: &mut impl Control, txid: TxId) -> Result<TxStatus> {
    api::ApiClient::new(client)
        .transaction_status(txid)
        .await?
        .decode()
}

/// A connection to a remote or embedded node.
pub enum Connection {
    /// An authenticated onion stream client.
    Remote(Client),
    /// A direct event channel; no token or socket is required.
    Embedded(mpsc::Sender<Event>),
}

impl Control for Connection {
    async fn close(&mut self) -> Result<()> {
        match self {
            Self::Remote(client) => Control::close(client).await,
            Self::Embedded(_) => Ok(()),
        }
    }

    async fn call(&mut self, line: &str) -> Result<String> {
        match self {
            Self::Remote(client) => client.call(line).await,
            Self::Embedded(events) => decode_reply(&answer(events, line).await),
        }
    }
}

impl Control for Client {
    async fn close(&mut self) -> Result<()> {
        self.closed = true;
        let Some(mut stream) = self.stream.take() else {
            return Ok(());
        };
        match tokio::time::timeout(self.timeout, stream.get_mut().shutdown()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) if disconnected(error.kind()) => Ok(()),
            Ok(Err(error)) => Err(rpc_io("closing session", error)),
            Err(_) => Err(rpc_timeout("closing session")),
        }
    }

    async fn call(&mut self, line: &str) -> Result<String> {
        Self::call(self, line).await
    }
}

fn decode_reply(reply: &str) -> Result<String> {
    let reply = reply.trim_end();
    if reply == "ok" {
        Ok(String::new())
    } else if let Some(rest) = reply.strip_prefix("ok ") {
        Ok(rest.to_string())
    } else if let Some(reason) = reply.strip_prefix("err ") {
        Err(Error::Argument(reason.to_string()))
    } else {
        Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control RPC reading reply: invalid reply framing",
        )))
    }
}

impl Endpoint {
    /// Validates the onion service endpoint.
    ///
    /// # Errors
    /// Rejects direct IP/DNS destinations, malformed onions, and port zero.
    pub fn validate(&self) -> Result<()> {
        p2p::address::NetAddr::parse_endpoint(&self.addr)?;
        Ok(())
    }

    /// Connects and authenticates.
    ///
    /// # Errors
    /// Fails if the socket cannot be reached, or with
    /// [`Error::Unauthorized`] if the token is refused.
    pub async fn connect(&self) -> Result<Client> {
        self.validate()?;
        Client::connect(&self.network, &self.addr, &self.token).await
    }
}

/// A client for the control socket. Read-only requests can recover once from a
/// dropped stream; requests with side effects are never automatically replayed.
pub struct Client {
    // Keep the client lifecycle alive for this connection and its reconnect.
    network: Arc<TorNetwork>,
    endpoint: Option<(String, Token)>,
    stream: Option<BufReader<Stream>>,
    timeout: Duration,
    closed: bool,
}

impl Client {
    /// Opens an isolated connection through the application's embedded Tor client.
    /// A failed dial or authentication transport is retried once; a rejected
    /// credential is returned immediately.
    ///
    /// # Errors
    /// Fails on unavailable Tor, an invalid onion endpoint, or a rejected token.
    pub async fn connect(network: &Arc<TorNetwork>, addr: &str, token: &Token) -> Result<Self> {
        p2p::address::NetAddr::parse_endpoint(addr)?;
        let mut last = None;
        for attempt in 0..CONNECT_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(CONNECT_RETRY_DELAY).await;
            }
            match open_session(network, addr, token, CALL_TIMEOUT).await {
                Ok(stream) => {
                    return Ok(Self {
                        network: Arc::clone(network),
                        endpoint: Some((addr.to_owned(), token.clone())),
                        stream: Some(stream),
                        timeout: CALL_TIMEOUT,
                        closed: false,
                    })
                }
                Err(error) if recoverable(&error) => last = Some(error),
                Err(error) => return Err(error),
            }
        }
        Err(last.unwrap_or_else(|| rpc_timeout("opening session")))
    }

    /// Sends one request line and returns the reply without the `ok ` prefix.
    /// Read-only methods reconnect and authenticate once after transport failure.
    /// A failed submit has an unknown outcome and must be checked by transaction
    /// id; it is never sent a second time here.
    ///
    /// # Errors
    /// Returns a contextual transport error or the node's error response.
    pub async fn call(&mut self, line: &str) -> Result<String> {
        if self.closed {
            return Err(Error::Argument(
                "control session was explicitly closed".into(),
            ));
        }
        if line.contains(['\r', '\n']) {
            return Err(Error::Argument(
                "control request must be a single line".into(),
            ));
        }
        let result = self.call_once(line).await;
        if !matches!(result, Err(Error::Io(_))) {
            return result;
        }
        // Drop partial replies and timed-out writes before any new request;
        // reusing this stream could associate a late reply with the wrong call.
        self.stream = None;
        if result
            .as_ref()
            .err()
            .is_some_and(|error| !recoverable(error))
        {
            return result;
        }
        if !read_only_request(line) {
            return result.map_err(|error| {
                rpc_io(
                    "request outcome unknown; check transaction status before resubmitting",
                    error,
                )
            });
        }
        let Some((addr, token)) = self.endpoint.as_ref() else {
            return result;
        };
        let stream = open_session(&self.network, addr, token, self.timeout).await?;
        self.stream = Some(stream);
        let retried = self.call_once(line).await;
        if matches!(retried, Err(Error::Io(_))) {
            self.stream = None;
        }
        retried
    }

    async fn call_once(&mut self, line: &str) -> Result<String> {
        let stream = self.stream.as_mut().ok_or_else(|| {
            rpc_io(
                "request on disconnected session",
                std::io::Error::from(std::io::ErrorKind::NotConnected),
            )
        })?;
        exchange(stream, line, self.timeout).await
    }
}

fn read_only_request(line: &str) -> bool {
    api::request_json(line).is_some_and(api::read_only)
}

fn disconnected(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
    )
}

fn recoverable(error: &Error) -> bool {
    matches!(error, Error::Io(error) if !matches!(error.kind(),
        std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput
        | std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::OutOfMemory))
}

fn io_context(stage: &str, error: &std::io::Error) -> Error {
    Error::Io(std::io::Error::new(
        error.kind(),
        format!("control RPC {stage}: {error}"),
    ))
}

fn rpc_io(stage: &str, error: impl std::fmt::Display) -> Error {
    Error::Io(std::io::Error::other(format!(
        "control RPC {stage}: {error}"
    )))
}

fn rpc_timeout(stage: &str) -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("control RPC timed out while {stage}"),
    ))
}

async fn open_session(
    network: &Arc<TorNetwork>,
    addr: &str,
    token: &Token,
    timeout: Duration,
) -> Result<BufReader<Stream>> {
    tokio::time::timeout(SESSION_TIMEOUT, async {
        network
            .wait_ready()
            .await
            .map_err(|error| rpc_io("waiting for embedded Tor", error))?;
        let stream = network.connect(addr).await.map_err(|error| {
            rpc_io(
                "connecting to onion control port (check node readiness and RPC port)",
                error,
            )
        })?;
        let mut stream = BufReader::new(stream);
        match exchange(&mut stream, &format!("auth {}", token.expose()), timeout).await {
            Ok(_) => Ok(stream),
            Err(Error::Argument(reason)) if reason == "unauthorized" => Err(Error::Unauthorized),
            Err(Error::Io(error)) => Err(io_context("authenticating", &error)),
            // Do not echo an unexpected authentication reply: a broken or
            // hostile server could include the presented credential in it.
            Err(_) => Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control RPC authenticating: unexpected authentication reply",
            ))),
        }
    })
    .await
    .map_err(|_| rpc_timeout("opening onion session"))?
}

async fn exchange(stream: &mut BufReader<Stream>, line: &str, timeout: Duration) -> Result<String> {
    tokio::time::timeout(timeout, async {
        stream
            .get_mut()
            .write_all(format!("{line}\n").as_bytes())
            .await?;
        stream.get_mut().flush().await
    })
    .await
    .map_err(|_| rpc_timeout("writing request"))?
    .map_err(|error| io_context("writing request", &error))?;
    let reply = tokio::time::timeout(timeout, read_reply(stream))
        .await
        .map_err(|_| rpc_timeout("reading reply"))??;
    decode_reply(&reply)
}

/// A complete reply is buffered before returning, so a reconnect never mixes
/// the old stream's partial bytes with the replacement stream's reply.
async fn read_reply(stream: &mut BufReader<Stream>) -> Result<String> {
    let mut buf = Vec::new();
    loop {
        let chunk = stream
            .fill_buf()
            .await
            .map_err(|error| io_context("reading reply", &error))?;
        if chunk.is_empty() {
            return Err(rpc_io("reading reply", "peer closed the stream"));
        }
        let newline = chunk.iter().position(|&b| b == b'\n');
        let take = newline.unwrap_or(chunk.len());
        if buf.len().saturating_add(take) > MAX_REPLY_BYTES {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control RPC reading reply: control reply too long",
            )));
        }
        buf.extend_from_slice(chunk.get(..take).unwrap_or_default());
        stream.consume(take.saturating_add(usize::from(newline.is_some())));
        if newline.is_some() {
            break;
        }
    }
    String::from_utf8(buf).map_err(|_| {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "control RPC reading reply: control reply not UTF-8",
        ))
    })
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn control_endpoints_require_valid_onions() {
        let onion = format!("{}:18444", p2p::address::NetAddr::TorV3([4; 32]));
        let endpoint = Endpoint {
            addr: onion,
            token: Token::new("node").unwrap(),
            network: crate::tor::test_support::network(p2p::address::NetAddr::TorV3([44; 32]), &[])
                .0,
        };
        assert!(endpoint.validate().is_ok());
        for addr in [
            "127.0.0.1:18444",
            "localhost:18444",
            "example.com:18444",
            "bad.onion:18444",
        ] {
            assert!(Endpoint {
                addr: addr.into(),
                ..endpoint.clone()
            }
            .validate()
            .is_err());
        }
    }

    #[tokio::test]
    async fn closing_a_download_session_sends_eof_before_private_processing() {
        let (client_stream, stream) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut reader = BufReader::new(stream);
            let mut auth = String::new();
            reader.read_line(&mut auth).await.unwrap();
            assert_eq!(auth, "auth test-token\n");
            reader.get_mut().write_all(b"ok\n").await.unwrap();
            let mut remaining = Vec::new();
            reader.read_to_end(&mut remaining).await.unwrap()
        });
        let mut client = Client {
            network: crate::tor::test_support::network(p2p::address::NetAddr::TorV3([45; 32]), &[])
                .0,
            stream: Some(BufReader::new(Stream::from(client_stream))),
            endpoint: None,
            closed: false,
            timeout: CALL_TIMEOUT,
        };
        client.call("auth test-token").await.unwrap();
        Control::close(&mut client).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), server)
                .await
                .unwrap()
                .unwrap(),
            0
        );
        // The client object remains alive; EOF does not wait for scope exit.
        drop(client);
    }

    #[tokio::test]
    async fn bounded_lines_reject_oversized_data_without_waiting_for_newline() {
        let (mut writer, reader) = tokio::io::duplex(1024);
        writer.write_all(&[b'x'; 257]).await.unwrap();
        let mut reader = BufReader::new(reader);
        let result =
            tokio::time::timeout(Duration::from_secs(1), read_bounded_line(&mut reader, 256))
                .await
                .unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        // Writer is still open: rejection did not depend on EOF.
        drop(writer);
    }

    #[tokio::test]
    async fn bounded_lines_preserve_pipelined_requests() {
        let pipelined = format!("auth secret\n{STATUS_REQUEST}\n");
        let mut reader = BufReader::new(pipelined.as_bytes());
        assert_eq!(
            read_bounded_line(&mut reader, 256).await.unwrap().unwrap(),
            "auth secret\n"
        );
        assert_eq!(
            read_bounded_line(&mut reader, 256).await.unwrap().unwrap(),
            format!("{STATUS_REQUEST}\n")
        );
        assert!(read_bounded_line(&mut reader, 256).await.unwrap().is_none());
    }

    use crate::api::{ApiError, ApiReply, Query};
    use crypto::encoding::to_hex;
    use protocol::bytes::Encodable;
    use protocol::transaction::TxId;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    const STATUS_REQUEST: &str = r#"api {"version":1,"id":7,"method":"status","params":{}}"#;
    const HEADER_REQUEST: &str =
        r#"api {"version":1,"id":8,"method":"header","params":{"height":0}}"#;

    fn status_result(height: u32) -> serde_json::Value {
        serde_json::json!({"height":height,"hash":"00".repeat(32),"peers":0,
            "mempool":0,"mined":0,"in_chain":0,"syncing":false})
    }

    fn assert_status_reply(body: &str, id: u64, height: u32) {
        let reply: ApiReply = serde_json::from_str(body).unwrap();
        assert_eq!(reply.version, crate::api::API_VERSION);
        assert_eq!(reply.id, id);
        assert!(reply.error.is_none());
        assert_eq!(reply.result.unwrap(), status_result(height));
    }

    struct StatusReply(serde_json::Value);

    impl Control for StatusReply {
        fn call(&mut self, line: &str) -> impl std::future::Future<Output = Result<String>> + Send {
            let request: crate::api::ApiRequest = serde_json::from_str(
                line.strip_prefix("api ")
                    .expect("status lookup must use API v1"),
            )
            .unwrap();
            assert_eq!(request.method, "transaction_status");
            assert_eq!(
                request.params,
                serde_json::json!({"txid":TxId::from_bytes([7;32]).to_string()})
            );
            std::future::ready(Ok(serde_json::to_string(&crate::api::ApiReply::success(
                request.id,
                self.0.clone(),
            ))
            .unwrap()))
        }
    }

    #[tokio::test]
    async fn transaction_status_round_trips_and_rejects_malformed_replies() {
        let txid = TxId::from_bytes([7; 32]);
        for status in [
            TxStatus::Unknown,
            TxStatus::Pooled,
            TxStatus::Confirmed {
                height: 9,
                index: 2,
            },
        ] {
            let (name, hash, height, index, confirmations) = match status {
                TxStatus::Unknown => ("unknown", None, None, None, 0),
                TxStatus::Pooled => ("pooled", None, None, None, 0),
                TxStatus::Confirmed { height, index } => (
                    "confirmed",
                    Some("ab".repeat(32)),
                    Some(height),
                    Some(index),
                    1,
                ),
            };
            let reply = serde_json::json!({"txid":txid.to_string(),"status":name,
                "block_hash":hash,"height":height,"index":index,"confirmations":confirmations});
            assert_eq!(
                transaction_status(&mut StatusReply(reply), txid)
                    .await
                    .unwrap(),
                status
            );
        }
        for reply in [
            serde_json::json!("unknown"),
            serde_json::json!({}),
            serde_json::json!({"txid":txid.to_string(),"status":"confirmed","block_hash":null,"height":9,"index":2,"confirmations":1}),
            serde_json::json!({"txid":txid.to_string(),"status":"pooled","block_hash":null,"height":null,"index":null,"confirmations":1}),
            serde_json::json!({"txid":"00".repeat(32),"status":"unknown","block_hash":null,"height":null,"index":null,"confirmations":0}),
        ] {
            assert!(transaction_status(&mut StatusReply(reply), txid)
                .await
                .is_err());
        }
    }

    #[test]
    fn tokens_are_validated_and_compared() {
        let token = Token::random(&mut ChaCha20Rng::seed_from_u64(1));
        assert_eq!(token.expose().len(), 2 * TOKEN_RANDOM_BYTES);
        assert!(token.matches(token.expose()));
        assert!(!token.matches(&token.expose()[1..]));
        assert!(!token.matches(""));
        assert!(Token::new("  spaced out ").is_err());
        assert!(Token::new("").is_err());
        assert!(Token::new(&"x".repeat(MAX_TOKEN_LEN + 1)).is_err());
        assert_eq!(Token::new(" abc\n").unwrap().expose(), "abc");
        assert_eq!(format!("{token:?}"), "Token(<secret>)");
    }

    #[test]
    fn token_files_round_trip_with_owner_only_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(TOKEN_FILE);
        let token = Token::random(&mut ChaCha20Rng::seed_from_u64(2));
        token.write_to(&path).unwrap();
        assert!(Token::from_file(&path).unwrap().matches(token.expose()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(Token::from_file(dir.path().join("missing")).is_err());
    }

    #[test]
    fn the_gate_refuses_until_the_token_is_presented_and_closes_after_three() {
        let token = Token::new("secret").unwrap();
        let mut auth = Auth::new(token.clone());
        assert!(matches!(auth.gate("status"), Gate::Reply(UNAUTHORIZED)));
        assert!(matches!(auth.gate("auth wrong"), Gate::Reply(UNAUTHORIZED)));
        assert!(matches!(auth.gate("auth secret"), Gate::Reply("ok")));
        assert!(matches!(auth.gate(STATUS_REQUEST), Gate::Pass));

        let mut auth = Auth::new(token);
        assert!(matches!(auth.gate("auth a"), Gate::Reply(UNAUTHORIZED)));
        assert!(matches!(auth.gate("auth b"), Gate::Reply(UNAUTHORIZED)));
        assert!(matches!(auth.gate("auth c"), Gate::Close(UNAUTHORIZED)));
    }

    /// Answers every status request with a fixed height.
    fn fake_node() -> mpsc::Sender<Event> {
        let (events, mut receiver) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(event) = receiver.recv().await {
                if let Event::Rpc { request, reply } = event {
                    let response = match request {
                        Request::Api(Query::Status) => Response::Api(Ok(status_result(42))),
                        Request::Api(_) => {
                            Response::Api(Err(ApiError::not_found("object not found")))
                        }
                        _ => panic!("control requests must dispatch through API v1"),
                    };
                    let _ = reply.send(response);
                }
            }
        });
        events
    }

    #[tokio::test]
    async fn embedded_control_uses_the_event_channel_and_preserves_errors() {
        let mut client = Source::Embedded(fake_node()).connect().await.unwrap();
        let mut api_client = api::ApiClient::new(&mut client);
        assert_eq!(api_client.status().await.unwrap().height, 42);
        assert!(matches!(api_client.header(0).await,
            Err(Error::Api(error)) if error.code == "not_found"));
        let (events, receiver) = mpsc::channel(1);
        drop(receiver);
        let mut stopped = Source::Embedded(events).connect().await.unwrap();
        assert!(matches!(api::ApiClient::new(&mut stopped).status().await,
            Err(Error::Api(error)) if error.code == "unavailable" && error.retryable));
    }

    #[tokio::test]
    async fn a_silent_node_times_out_instead_of_hanging() {
        let (stream, _held) = tokio::io::duplex(4096);
        let mut client = Client {
            network: crate::tor::test_support::network(p2p::address::NetAddr::TorV3([45; 32]), &[])
                .0,
            stream: Some(BufReader::new(Stream::from(stream))),
            endpoint: None,
            closed: false,
            timeout: Duration::from_millis(100),
        };
        assert!(matches!(
            client.call(STATUS_REQUEST).await,
            Err(Error::Io(_))
        ));
    }

    #[tokio::test]
    async fn a_closed_node_is_an_error_not_a_hang() {
        let (stream, server) = tokio::io::duplex(4096);
        drop(server);
        let mut client = Client {
            network: crate::tor::test_support::network(p2p::address::NetAddr::TorV3([45; 32]), &[])
                .0,
            stream: Some(BufReader::new(Stream::from(stream))),
            endpoint: None,
            closed: false,
            timeout: Duration::from_secs(2),
        };
        assert!(client.call(STATUS_REQUEST).await.is_err());
    }

    #[tokio::test]
    async fn sessions_need_the_token_and_clients_present_it() {
        let identity = p2p::address::NetAddr::TorV3([43; 32]);
        let (server_network, mut incoming) = crate::tor::test_support::network(identity, &[18444]);
        let network =
            crate::tor::test_support::network(p2p::address::NetAddr::TorV3([46; 32]), &[]).0;
        let addr = identity.endpoint(18444);
        let token = Token::new("hunter2").unwrap();
        let server_token = token.clone();
        tokio::spawn(async move {
            let _service = server_network;
            while let Some(incoming) = incoming.recv().await {
                tokio::spawn(serve_stream(
                    incoming.stream,
                    fake_node(),
                    server_token.clone(),
                ));
            }
        });

        assert!(matches!(
            Client::connect(&network, &addr, &Token::new("wrong").unwrap()).await,
            Err(Error::Unauthorized)
        ));
        let mut client = Client::connect(&network, &addr, &token).await.unwrap();
        assert_eq!(
            api::ApiClient::new(&mut client)
                .status()
                .await
                .unwrap()
                .height,
            42
        );

        // A raw session: commands before auth are refused, the third
        // refusal closes the connection.
        let mut raw = BufReader::new(network.connect(&addr).await.unwrap());
        let mut line = String::new();
        for _ in 0..3 {
            raw.get_mut()
                .write_all(format!("{STATUS_REQUEST}\n").as_bytes())
                .await
                .unwrap();
            line.clear();
            raw.read_line(&mut line).await.unwrap();
            assert_eq!(line.trim_end(), UNAUTHORIZED);
        }
        line.clear();
        assert_eq!(raw.read_line(&mut line).await.unwrap(), 0, "closed");
    }

    /// Accepts only authentication, leaving the next request to a scripted peer.
    async fn authenticate_test_stream(stream: Stream) -> BufReader<Stream> {
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "auth test-token\n");
        stream.get_mut().write_all(b"ok\n").await.unwrap();
        stream.get_mut().flush().await.unwrap();
        stream
    }

    #[tokio::test]
    async fn read_requests_recover_after_partial_reply_on_a_fresh_authenticated_stream() {
        let tree = storage::tree::CommitmentTree::empty();
        let header =
            protocol::block::empty_header(7, protocol::block::BlockHash::ZERO, tree.root());
        let structured_checkpoint = api::format_result(
            7,
            Ok(serde_json::json!({
                "header":crate::api::header_json(&header),
                "frontier_hex":to_hex(&tree.to_vec()),"tree_size":tree.size().to_string(),
            })),
        );
        for (server_id, client_id, request, reply) in [
            (
                151,
                152,
                STATUS_REQUEST,
                api::format_result(7, Ok(status_result(42))),
            ),
            (
                181,
                182,
                r#"api {"version":1,"id":7,"method":"scan_checkpoint","params":{"height":7}}"#,
                structured_checkpoint,
            ),
        ] {
            let identity = p2p::address::NetAddr::TorV3([server_id; 32]);
            let (server, mut incoming) = crate::tor::test_support::network(identity, &[18444]);
            let (network, _) = crate::tor::test_support::network(
                p2p::address::NetAddr::TorV3([client_id; 32]),
                &[],
            );
            let complete_reply = format!("{reply}\n");
            let task = tokio::spawn(async move {
                let _server = server;
                for bytes in [b"ok incomplete".as_slice(), complete_reply.as_bytes()] {
                    let mut stream =
                        authenticate_test_stream(incoming.recv().await.unwrap().stream).await;
                    let mut line = String::new();
                    stream.read_line(&mut line).await.unwrap();
                    assert_eq!(line, format!("{request}\n"));
                    stream.get_mut().write_all(bytes).await.unwrap();
                    stream.get_mut().flush().await.unwrap();
                    // The first stream closes in the middle of its reply.
                }
            });
            let mut client = Client::connect(
                &network,
                &identity.endpoint(18444),
                &Token::new("test-token").unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(
                client.call(request).await.unwrap(),
                decode_reply(&reply).unwrap()
            );
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn dropped_read_replies_have_a_bounded_retry_budget() {
        let identity = p2p::address::NetAddr::TorV3([153; 32]);
        let (server, mut incoming) = crate::tor::test_support::network(identity, &[18444]);
        let (network, _) =
            crate::tor::test_support::network(p2p::address::NetAddr::TorV3([154; 32]), &[]);
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                let mut stream =
                    authenticate_test_stream(incoming.recv().await.unwrap().stream).await;
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line, format!("{HEADER_REQUEST}\n"));
            }
            (server, incoming)
        });
        let mut client = Client::connect(
            &network,
            &identity.endpoint(18444),
            &Token::new("test-token").unwrap(),
        )
        .await
        .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), client.call(HEADER_REQUEST))
            .await
            .unwrap()
            .unwrap_err();
        assert!(result.to_string().contains("reading reply"));
        let (_server, mut incoming) = task.await.unwrap();
        assert!(
            incoming.try_recv().is_err(),
            "only one reconnect is allowed per read"
        );
    }

    #[tokio::test]
    async fn uncertain_submission_is_never_replayed_and_error_does_not_echo_payload() {
        let request =
            r#"api {"version":1,"id":1,"method":"submit","params":{"hex":"private-payload"}}"#;
        let identity = p2p::address::NetAddr::TorV3([155; 32]);
        let (server, mut incoming) = crate::tor::test_support::network(identity, &[18444]);
        let (network, _) =
            crate::tor::test_support::network(p2p::address::NetAddr::TorV3([156; 32]), &[]);
        let task = tokio::spawn(async move {
            let mut stream = authenticate_test_stream(incoming.recv().await.unwrap().stream).await;
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("{request}\n"));
            drop(stream); // It may have applied the request, but its reply was lost.
            (server, incoming)
        });
        let mut client = Client::connect(
            &network,
            &identity.endpoint(18444),
            &Token::new("test-token").unwrap(),
        )
        .await
        .unwrap();
        let error = client.call(request).await.unwrap_err().to_string();
        assert!(error.contains("outcome unknown"));
        assert!(!error.contains("private-payload"));
        assert!(!error.contains("test-token"));
        let (_server, mut incoming) = task.await.unwrap();
        assert!(
            incoming.try_recv().is_err(),
            "a mutation must never reconnect/replay"
        );
    }

    #[tokio::test]
    async fn remote_errors_and_explicit_close_do_not_reconnect() {
        let identity = p2p::address::NetAddr::TorV3([157; 32]);
        let (server, mut incoming) = crate::tor::test_support::network(identity, &[18444]);
        let (network, _) =
            crate::tor::test_support::network(p2p::address::NetAddr::TorV3([158; 32]), &[]);
        let task = tokio::spawn(async move {
            let mut stream = authenticate_test_stream(incoming.recv().await.unwrap().stream).await;
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(
                line,
                "api {\"version\":1,\"id\":1,\"method\":\"header\",\"params\":{\"height\":500}}\n"
            );
            stream
                .get_mut()
                .write_all(
                    format!(
                        "{}\n",
                        api::format_result(1, Err(ApiError::not_found("header not found")))
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            stream.get_mut().flush().await.unwrap();
            line.clear();
            assert_eq!(stream.read_line(&mut line).await.unwrap(), 0);
            (server, incoming)
        });
        let mut client = Client::connect(
            &network,
            &identity.endpoint(18444),
            &Token::new("test-token").unwrap(),
        )
        .await
        .unwrap();
        assert!(client
            .call(&format!("{STATUS_REQUEST}\napi injected-private-data"))
            .await
            .is_err());
        assert!(matches!(api::ApiClient::new(&mut client).header(500).await,
            Err(Error::Api(error)) if error.code == "not_found"));
        client.close().await.unwrap();
        client.close().await.unwrap();
        assert!(client
            .call(STATUS_REQUEST)
            .await
            .unwrap_err()
            .to_string()
            .contains("explicitly closed"));
        let (_server, mut incoming) = task.await.unwrap();
        assert!(incoming.try_recv().is_err());
    }

    #[tokio::test]
    async fn dropped_authentication_transport_is_retried_without_leaking_token() {
        let identity = p2p::address::NetAddr::TorV3([159; 32]);
        let (server, mut incoming) = crate::tor::test_support::network(identity, &[18444]);
        let (network, _) =
            crate::tor::test_support::network(p2p::address::NetAddr::TorV3([160; 32]), &[]);
        let task = tokio::spawn(async move {
            let _server = server;
            let mut first = BufReader::new(incoming.recv().await.unwrap().stream);
            let mut line = String::new();
            first.read_line(&mut line).await.unwrap();
            assert_eq!(line, "auth test-token\n");
            drop(first);
            let mut next = authenticate_test_stream(incoming.recv().await.unwrap().stream).await;
            line.clear();
            next.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("{STATUS_REQUEST}\n"));
            next.get_mut()
                .write_all(format!("{}\n", api::format_result(7, Ok(status_result(7)))).as_bytes())
                .await
                .unwrap();
            next.get_mut().flush().await.unwrap();
        });
        let mut client = Client::connect(
            &network,
            &identity.endpoint(18444),
            &Token::new("test-token").unwrap(),
        )
        .await
        .unwrap();
        assert_status_reply(&client.call(STATUS_REQUEST).await.unwrap(), 7, 7);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn unexpected_authentication_reply_is_not_retried_or_echoed() {
        let identity = p2p::address::NetAddr::TorV3([161; 32]);
        let (server, mut incoming) = crate::tor::test_support::network(identity, &[18444]);
        let (network, _) =
            crate::tor::test_support::network(p2p::address::NetAddr::TorV3([162; 32]), &[]);
        let task = tokio::spawn(async move {
            let mut stream = BufReader::new(incoming.recv().await.unwrap().stream);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            stream
                .get_mut()
                .write_all(b"err test-token\n")
                .await
                .unwrap();
            stream.get_mut().flush().await.unwrap();
            (server, incoming)
        });
        let result = Client::connect(
            &network,
            &identity.endpoint(18444),
            &Token::new("test-token").unwrap(),
        )
        .await;
        let error = result.err().expect("unexpected auth response must fail");
        assert!(!error.to_string().contains("test-token"));
        assert!(
            matches!(&error, Error::Io(error) if error.kind() == std::io::ErrorKind::InvalidData)
        );
        let (_server, mut incoming) = task.await.unwrap();
        assert!(incoming.try_recv().is_err());
    }

    #[test]
    fn reply_framing_is_unambiguous_and_does_not_echo_invalid_data() {
        assert_eq!(decode_reply("ok").unwrap(), "");
        let envelope = serde_json::to_string(&ApiReply::success(7, status_result(2))).unwrap();
        assert_eq!(decode_reply(&format!("ok {envelope}")).unwrap(), envelope);
        assert!(
            matches!(decode_reply(UNAUTHORIZED), Err(Error::Argument(reason)) if reason == "unauthorized")
        );
        for line in ["okay", "okprivate-data", "unexpected-private-data"] {
            let error = decode_reply(line).unwrap_err();
            assert!(
                matches!(&error, Error::Io(error) if error.kind() == std::io::ErrorKind::InvalidData)
            );
            assert!(!error.to_string().contains(line));
        }
    }

    fn removed_text_commands() -> Vec<String> {
        vec![
            "status".into(),
            "block 7".into(),
            "compact 7".into(),
            "hash 7".into(),
            "scancheckpoint 7".into(),
            "coinbase 7".into(),
            "submit private-input".into(),
            format!("txstatus {}", "00".repeat(32)),
            format!("spent {}", "00".repeat(32)),
        ]
    }

    fn rejected_requests() -> Vec<String> {
        let mut requests = removed_text_commands();
        requests.extend([
            "status private-input extra".into(),
            "block not-a-height private-input".into(),
            "scancheckpoint 7 private-input".into(),
            "submit private-input extra".into(),
            "api".into(),
            "api private-input".into(),
            "api []".into(),
            r#"api {"version":1,"id":4,"method":"status"} private-input"#.into(),
            r#"{"version":1,"id":4,"method":"status","params":{}}"#.into(),
        ]);
        requests
    }

    fn assert_rejected_request(reply: &str) {
        let reply: ApiReply = serde_json::from_str(reply).unwrap();
        assert_eq!(reply.version, crate::api::API_VERSION);
        assert_eq!(reply.id, 0);
        assert!(reply.result.is_none());
        let error = reply.error.unwrap();
        assert_eq!(error.code, "invalid_request");
        assert!(!error.retryable);
        assert!(matches!(
            error.message.as_str(),
            "requests must use the api prefix" | "invalid API envelope"
        ));
        assert!(!error.message.contains("private-input"));
    }

    #[tokio::test]
    async fn authenticated_stream_rejects_removed_commands_without_queueing_or_echoing() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (events, mut receiver) = mpsc::channel(8);
        let server = tokio::spawn(serve_stream(
            Stream::from(server_stream),
            events,
            Token::new("test-token").unwrap(),
        ));
        let mut client = BufReader::new(Stream::from(client_stream));
        assert_eq!(
            exchange(&mut client, "auth test-token", CALL_TIMEOUT)
                .await
                .unwrap(),
            ""
        );
        for line in rejected_requests() {
            let reply = exchange(&mut client, &line, Duration::from_secs(1))
                .await
                .unwrap();
            assert_rejected_request(&reply);
            assert!(
                receiver.try_recv().is_err(),
                "rejected input entered the node queue"
            );
        }
        let responder = tokio::spawn(async move {
            match receiver.recv().await.unwrap() {
                Event::Rpc {
                    request: Request::Api(Query::Status),
                    reply,
                } => {
                    reply.send(Response::Api(Ok(status_result(42)))).unwrap();
                }
                _ => panic!("expected only the subsequent API status request"),
            }
        });
        assert_status_reply(
            &exchange(&mut client, STATUS_REQUEST, CALL_TIMEOUT)
                .await
                .unwrap(),
            7,
            42,
        );
        responder.await.unwrap();
        drop(client);
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn embedded_control_rejects_removed_commands_without_queueing_or_echoing() {
        let (events, mut receiver) = mpsc::channel(8);
        let mut client = Source::Embedded(events).connect().await.unwrap();
        for line in rejected_requests() {
            let reply = tokio::time::timeout(Duration::from_secs(1), client.call(&line))
                .await
                .unwrap()
                .unwrap();
            assert_rejected_request(&reply);
            assert!(
                receiver.try_recv().is_err(),
                "rejected input entered the node queue"
            );
        }
        let responder = tokio::spawn(async move {
            match receiver.recv().await.unwrap() {
                Event::Rpc {
                    request: Request::Api(Query::Status),
                    reply,
                } => {
                    reply.send(Response::Api(Ok(status_result(42)))).unwrap();
                }
                _ => panic!("expected only the subsequent API status request"),
            }
        });
        assert_status_reply(&client.call(STATUS_REQUEST).await.unwrap(), 7, 42);
        responder.await.unwrap();
    }

    #[test]
    fn only_structured_read_requests_are_replayable() {
        for request in removed_text_commands() {
            assert!(
                !read_only_request(&request),
                "legacy request is replayable: {request}"
            );
        }
        for (method, params) in [
            ("status", serde_json::json!({})),
            ("header", serde_json::json!({"height":0})),
            ("scan_checkpoint", serde_json::json!({"height":7})),
            ("spent", serde_json::json!({"nullifier":"00".repeat(32)})),
            (
                "transaction_status",
                serde_json::json!({"txid":"00".repeat(32)}),
            ),
        ] {
            let request = format!(
                "api {}",
                serde_json::json!({"version":1,"id":3,"method":method,"params":params})
            );
            assert!(
                read_only_request(&request),
                "structured read is not replayable: {method}"
            );
        }
        for request in [
            r#"api {"version":1,"id":1,"method":"submit","params":{"hex":"private-input"}}"#,
            r#"api {"version":2,"id":1,"method":"status","params":{}}"#,
            r#"api {"version":1,"id":1,"method":"unknown","params":{}}"#,
            r#"{"version":1,"id":1,"method":"status","params":{}}"#,
            "api malformed-private-input",
        ] {
            assert!(!read_only_request(request));
        }
    }

    #[tokio::test]
    async fn queue_deadline_does_not_admit_a_cancelled_request() {
        let (events, mut receiver) = mpsc::channel(1);
        let (reply, _response) = oneshot::channel();
        events
            .send(Event::Rpc {
                request: Request::Status,
                reply,
            })
            .await
            .unwrap();
        let result = dispatch_with_timeouts(
            &events,
            Request::Status,
            Duration::from_millis(2),
            Duration::from_millis(2),
        )
        .await;
        assert!(
            matches!(result, Err(Error::Api(error)) if error.code == "busy" && error.retryable)
        );
        assert!(receiver.try_recv().is_ok());
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn dispatch_deadlines_distinguish_reads_from_unknown_writes() {
        for (request, code, retryable) in [
            (Request::Status, "timeout", true),
            (Request::Stop, "outcome_unknown", false),
        ] {
            let (events, mut receiver) = mpsc::channel(1);
            let result = dispatch_with_timeouts(
                &events,
                request,
                Duration::from_millis(20),
                Duration::from_millis(2),
            )
            .await;
            assert!(
                matches!(result, Err(Error::Api(error)) if error.code == code && error.retryable == retryable)
            );
            match receiver.try_recv().unwrap() {
                Event::Rpc { reply, .. } => assert!(reply.is_closed()),
                _ => panic!("unexpected event"),
            }
        }
    }

    #[tokio::test]
    async fn dropped_dispatch_replies_distinguish_reads_from_unknown_writes() {
        for request in [Request::Status, Request::Stop] {
            let mutating = matches!(&request, Request::Stop);
            let (events, mut receiver) = mpsc::channel(1);
            let responder = tokio::spawn(async move {
                match receiver.recv().await.unwrap() {
                    Event::Rpc { reply, .. } => drop(reply),
                    _ => panic!("expected an admitted RPC request"),
                }
            });
            let result = dispatch_with_timeouts(
                &events,
                request,
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .await;
            responder.await.unwrap();
            if mutating {
                assert!(matches!(result,
                    Err(Error::Api(error)) if error.code == "outcome_unknown" && !error.retryable));
            } else {
                assert!(matches!(result, Err(Error::Stopped)));
            }
        }
    }

    #[tokio::test]
    async fn writes_rejected_before_queue_admission_remain_retryable() {
        let (events, receiver) = mpsc::channel(1);
        drop(receiver);
        assert!(matches!(
            dispatch_with_timeouts(
                &events,
                Request::Stop,
                Duration::from_millis(20),
                Duration::from_millis(20),
            )
            .await,
            Err(Error::Stopped)
        ));

        let (events, mut receiver) = mpsc::channel(1);
        let (reply, _response) = oneshot::channel();
        events
            .send(Event::Rpc {
                request: Request::Status,
                reply,
            })
            .await
            .unwrap();
        let result = dispatch_with_timeouts(
            &events,
            Request::Stop,
            Duration::from_millis(2),
            Duration::from_millis(20),
        )
        .await;
        assert!(matches!(result,
            Err(Error::Api(error)) if error.code == "busy" && error.retryable));
        assert!(matches!(
            receiver.try_recv().unwrap(),
            Event::Rpc {
                request: Request::Status,
                ..
            }
        ));
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn structured_submit_response_loss_preserves_the_admission_boundary() {
        use crypto::encoding::ENCODED_LEN;
        use protocol::action::{ACTION_BODY_LEN, ACTION_LEN};
        use protocol::transaction::{Transaction, ACTION_PROOF_MAGIC, TRANSACTION_HEADER_LEN};

        // Valid wire encoding without authorization: only dispatch is exercised.
        let mut bytes = vec![0; Transaction::encoded_len_for_actions(2).unwrap()];
        bytes[0] = protocol::consensus::TX_VERSION;
        bytes[1] = protocol::consensus::TRANSFER_KIND;
        bytes[TRANSACTION_HEADER_LEN - 1] = 2;
        for index in 0..2 {
            let encrypted = TRANSACTION_HEADER_LEN + index * ACTION_BODY_LEN + 4 * ENCODED_LEN;
            bytes[encrypted] = protocol::encryption::ENCRYPTED_NOTE_VERSION;
            bytes[encrypted + 1..encrypted + 1 + ENCODED_LEN].copy_from_slice(
                &crypto::encoding::point_to_bytes(&crypto::curve::Generator::SpendAuth.point()),
            );
        }
        let proof = TRANSACTION_HEADER_LEN + 2 * ACTION_LEN;
        bytes[proof..proof + ACTION_PROOF_MAGIC.len()].copy_from_slice(ACTION_PROOF_MAGIC);
        let transaction = Transaction::from_slice(&bytes).unwrap();
        let payload = to_hex(&bytes);
        let line = format!(
            "api {}",
            serde_json::json!({
                "version":1,"id":59,"method":"submit","params":{"hex":payload},
            }),
        );

        for admitted in [false, true] {
            let (events, mut receiver) = mpsc::channel(1);
            let expected = transaction.clone();
            let responder = if admitted {
                Some(tokio::spawn(async move {
                    match receiver.recv().await.unwrap() {
                        Event::Rpc {
                            request: Request::Api(Query::Submit { transaction }),
                            reply,
                        } => {
                            assert_eq!(*transaction, expected);
                            drop(reply);
                        }
                        _ => panic!("expected the structured submission"),
                    }
                }))
            } else {
                drop(receiver);
                None
            };
            let reply = answer(&events, &line).await;
            if let Some(responder) = responder {
                responder.await.unwrap();
            }
            let reply: ApiReply = serde_json::from_str(&decode_reply(&reply).unwrap()).unwrap();
            assert_eq!(reply.version, crate::api::API_VERSION);
            assert_eq!(reply.id, 59);
            assert!(reply.result.is_none());
            let error = reply.error.unwrap();
            assert_eq!(
                error.code,
                if admitted {
                    "outcome_unknown"
                } else {
                    "unavailable"
                }
            );
            assert_eq!(error.retryable, !admitted);
            assert!(!error.message.contains(&payload));
        }
    }
}
