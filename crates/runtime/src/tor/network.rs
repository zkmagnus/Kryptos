//! Embedded Tor engine, persistent identity, service admission, and readiness.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use super::engine::DirectTorEngine as Client;
use futures_util::StreamExt;
use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::{OnionServiceConfig, RunningOnionService};
use tor_proto::stream::IncomingStreamRequest;

use p2p::address::NetAddr;
use p2p::transport::Stream;
use p2p::{Error, Result};

/// Application handshake deadline, allowing for onion circuit latency.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
/// Deadline to establish an isolated onion connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(180);
// Arti allows five minutes for descriptor upload retries and fifteen minutes
// before declaring an introduction point persistently faulty. This startup
// watchdog must let those recovery mechanisms run before restarting a service.
const SERVICE_STARTUP_TIMEOUT: Duration = Duration::from_mins(20);
const INCOMING_CAPACITY: usize = 32;
const MAX_RENDEZVOUS: usize = 32;
const MAX_ACCEPTING: usize = 8;
const MAX_P2P_HANDSHAKES: usize = 8;
const SERVICE_NICKNAME: &str = "kryptos";
/// Fixed node settings for Tor and the application stream. No setting changes
/// path length or permits non-anonymous onion services.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorSettings {
    /// Total deadline for connecting to an onion destination.
    pub connect_timeout: Duration,
    /// Application version exchange and incoming rendezvous acceptance deadline.
    pub handshake_timeout: Duration,
    /// Maximum time without incoming application traffic.
    pub idle_timeout: Duration,
    /// Deadline for reading or writing a single application message.
    pub message_timeout: Duration,
    /// Deadline for requested headers or block bodies, beginning after flush.
    pub sync_response_timeout: Duration,
    /// Deadline for each directory bootstrap attempt.
    pub bootstrap_timeout: Duration,
    /// Time allowed for anonymous onion-service publication to become reachable.
    pub service_startup_timeout: Duration,
    /// Maximum duration Arti spends obtaining a requested circuit.
    pub circuit_request_timeout: Duration,
    /// Maximum circuit construction attempts for a request.
    pub circuit_request_attempts: u32,
    /// Maximum introduction/rendezvous attempts for one onion connection.
    pub intro_rendezvous_attempts: u32,
    /// Time a used circuit remains available for new streams.
    pub max_circuit_dirtiness: Duration,
    /// Time Arti retains an unused circuit with strong stream isolation.
    pub disused_circuit_timeout: Duration,
    /// Initial delay between failed bootstrap or peer connection attempts.
    pub retry_initial: Duration,
    /// Maximum retry delay, including jitter.
    pub retry_max: Duration,
}

impl Default for TorSettings {
    fn default() -> Self {
        Self {
            connect_timeout: CONNECT_TIMEOUT,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            idle_timeout: Duration::from_mins(15),
            message_timeout: Duration::from_secs(120),
            sync_response_timeout: Duration::from_mins(5),
            bootstrap_timeout: BOOTSTRAP_TIMEOUT,
            service_startup_timeout: SERVICE_STARTUP_TIMEOUT,
            circuit_request_timeout: Duration::from_secs(60),
            circuit_request_attempts: 8,
            intro_rendezvous_attempts: 3,
            max_circuit_dirtiness: Duration::from_secs(600),
            disused_circuit_timeout: Duration::from_hours(1),
            retry_initial: Duration::from_secs(60),
            retry_max: Duration::from_hours(1),
        }
    }
}

impl TorSettings {
    /// Rejects zero deadlines and malformed retry settings.
    ///
    /// # Errors
    /// Returns a configuration error before starting Arti or accepting streams.
    pub fn validate(&self) -> Result<()> {
        if [
            self.connect_timeout,
            self.handshake_timeout,
            self.idle_timeout,
            self.message_timeout,
            self.sync_response_timeout,
            self.bootstrap_timeout,
            self.service_startup_timeout,
            self.circuit_request_timeout,
            self.max_circuit_dirtiness,
            self.disused_circuit_timeout,
            self.retry_initial,
            self.retry_max,
        ]
        .into_iter()
        .any(|duration| duration < Duration::from_secs(1))
            || self.retry_initial > self.retry_max
            || self.circuit_request_attempts == 0
            || self.intro_rendezvous_attempts == 0
        {
            return Err(Error::Tor(
                "Tor deadlines and attempts must be positive, with retry initial <= maximum".into(),
            ));
        }
        Ok(())
    }

    /// Exponential backoff with bounded jitter. All nodes share the same range;
    /// randomness applies only to retry timing, not peer or circuit counts.
    pub fn retry_delay(&self, failures: u32, entropy: u64) -> Duration {
        let shift = failures.saturating_sub(1).min(31);
        let base = self
            .retry_initial
            .saturating_mul(1u32 << shift)
            .min(self.retry_max);
        // Keep jitter even after reaching the cap, so a long outage cannot
        // synchronize every node's subsequent introduction attempts.
        let lower = base
            .saturating_sub(base.checked_div(4).unwrap_or_default())
            .max(self.retry_initial);
        let upper = base
            .saturating_add(base.checked_div(4).unwrap_or_default())
            .min(self.retry_max);
        let room = upper.saturating_sub(lower);
        let jitter_ms = u64::try_from(room.as_millis()).unwrap_or(u64::MAX);
        let jitter = entropy
            .checked_rem(jitter_ms.saturating_add(1))
            .unwrap_or(0);
        lower.saturating_add(Duration::from_millis(jitter))
    }
}

/// Current readiness reported by the embedded client and onion service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TorStatus {
    /// Arti currently has enough connectivity and directory information.
    pub client_ready: bool,
    /// Reachable local service identity, available only while service is ready.
    pub onion: Option<NetAddr>,
}

/// An accepted virtual-port stream from the onion service.
#[derive(Debug)]
pub struct Incoming {
    /// Onion virtual destination port; never a local socket port.
    pub port: u16,
    /// Accepted Tor stream.
    pub stream: Stream,
}

// Keep the rendezvous request listener alive through TLS and split framing.
// Its Arc lease is released only when the final application stream owner drops.
#[derive(Debug)]
struct AcceptedStream<S> {
    stream: S,
    _active: Arc<()>,
}

impl<S: AsyncRead + Unpin> AsyncRead for AcceptedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AcceptedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

enum Backend {
    Embedded(Arc<Client>),
    #[cfg(any(test, feature = "test-support"))]
    Memory(Arc<test_support::Route>),
}

/// Shared embedded Tor instance. Dropping its last owner stops its supervisor.
pub struct TorNetwork {
    backend: Backend,
    service: bool,
    status: watch::Sender<TorStatus>,
    supervisor: Option<JoinHandle<()>>,
    settings: TorSettings,
    session_server: OnceLock<Arc<rustls::ServerConfig>>,
    inbound_sessions: Semaphore,
}

impl std::fmt::Debug for TorNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TorNetwork")
            .field("status", &*self.status.borrow())
            .finish_non_exhaustive()
    }
}

impl Drop for TorNetwork {
    fn drop(&mut self) {
        if let Some(task) = &self.supervisor {
            task.abort();
        }
        match &self.backend {
            Backend::Embedded(client) => client.shutdown(),
            #[cfg(any(test, feature = "test-support"))]
            Backend::Memory(_) => {}
        }
    }
}

impl TorNetwork {
    /// Creates one embedded Tor client and starts API-based bootstrap monitoring.
    /// Persistent identity and cache live under `datadir/tor`. A fixed service
    /// nickname preserves its onion identity across restarts.
    ///
    /// # Errors
    /// Rejects unsafe storage permissions, invalid ports, or invalid Arti setup.
    pub fn start(
        datadir: &Path,
        service: bool,
        ports: &[u16],
    ) -> Result<(Arc<Self>, mpsc::Receiver<Incoming>)> {
        Self::start_with_settings(datadir, service, ports, &TorSettings::default())
    }

    /// Starts embedded Tor with explicit timeout, bootstrap, and circuit settings.
    ///
    /// # Errors
    /// Rejects invalid settings, unsafe storage permissions, ports, or Arti setup.
    pub fn start_with_settings(
        datadir: &Path,
        service: bool,
        ports: &[u16],
        settings: &TorSettings,
    ) -> Result<(Arc<Self>, mpsc::Receiver<Incoming>)> {
        settings.validate()?;
        if ports.contains(&0) {
            return Err(Error::Tor("virtual ports must be nonzero".into()));
        }
        let root = datadir.join("tor");
        let mut mistrust = fs_mistrust::Mistrust::builder();
        mistrust.ignore_environment();
        let mistrust = mistrust.build().map_err(tor_error)?;
        mistrust.make_directory(&root).map_err(tor_error)?;
        let state = root.join("state");
        let cache = root.join("cache");
        mistrust.make_directory(&state).map_err(tor_error)?;
        mistrust.make_directory(&cache).map_err(tor_error)?;
        let client = Client::new(&root, settings)?;
        let (incoming, receiver) = mpsc::channel(INCOMING_CAPACITY);
        let (status, _) = watch::channel(TorStatus::default());
        let supervisor = tokio::spawn(supervise(
            Arc::clone(&client),
            service,
            ports.to_vec(),
            incoming,
            status.clone(),
            settings.clone(),
        ));
        Ok((
            Arc::new(Self {
                backend: Backend::Embedded(client),
                service,
                status,
                supervisor: Some(supervisor),
                settings: settings.clone(),
                session_server: OnceLock::new(),
                inbound_sessions: Semaphore::new(MAX_P2P_HANDSHAKES),
            }),
            receiver,
        ))
    }

    /// Settings shared by outbound dials and application connection tasks.
    pub fn settings(&self) -> &TorSettings {
        &self.settings
    }

    /// Follows bootstrap and service reachability without parsing log messages.
    pub fn status(&self) -> watch::Receiver<TorStatus> {
        self.status.subscribe()
    }

    /// Whether this instance is ready to initiate application streams.
    pub fn ready(&self) -> bool {
        let status = *self.status.borrow();
        let engine_ready = match &self.backend {
            Backend::Embedded(client) => client.bootstrap_status().ready_for_traffic(),
            #[cfg(any(test, feature = "test-support"))]
            Backend::Memory(_) => true,
        };
        engine_ready && status.client_ready && (!self.service || status.onion.is_some())
    }

    /// Waits for startup readiness, bounded by the bootstrap deadline.
    ///
    /// # Errors
    /// Fails on terminal startup errors, supervisor closure, or startup timeout.
    pub async fn wait_ready(&self) -> Result<()> {
        let mut status = self.status();
        tokio::time::timeout(self.settings.bootstrap_timeout, async {
            loop {
                if matches!(&self.backend, Backend::Embedded(client) if client.terminal_failure()) {
                    return Err(Error::Tor("embedded Tor startup failed permanently".into()));
                }
                if self.ready() {
                    return Ok(());
                }
                status.changed().await.map_err(|_| Error::Closed)?;
            }
        })
        .await
        .map_err(|_| Error::Tor("embedded Tor startup timed out; supervisor will retry".into()))?
    }

    /// Opens a raw onion stream with a fresh circuit-isolation group.
    /// P2P callers must use [`Self::connect_p2p`]; RPC retains its own protocol.
    ///
    /// # Errors
    /// Rejects non-onion targets, self connections, unavailable Tor, or failed dials.
    pub async fn connect(&self, target: &str) -> Result<Stream> {
        let (address, port) = NetAddr::parse_endpoint(target)?;
        if !self.ready() {
            return Err(Error::Tor("embedded Tor is not ready".into()));
        }
        if self.status.borrow().onion == Some(address) {
            return Err(Error::Misbehavior("self connection"));
        }
        match &self.backend {
            Backend::Embedded(client) => {
                let endpoint = address.endpoint(port);
                dial_while_ready(
                    async {
                        client
                            .connect(&endpoint)
                            .await
                            .map(Stream::new)
                            .map_err(tor_error)
                    },
                    || self.ready(),
                    self.status(),
                    self.settings.connect_timeout,
                )
                .await
            }
            #[cfg(any(test, feature = "test-support"))]
            Backend::Memory(_) => test_support::connect(address, port),
        }
    }

    /// Opens an onion stream and requires onion-authenticated X25519 TLS 1.3.
    /// There is no plaintext fallback.
    ///
    /// # Errors
    /// Fails on Tor errors, timeout, wrong service identity, or session-policy mismatch.
    pub async fn connect_p2p(&self, target: &str) -> Result<Stream> {
        let (address, _) = NetAddr::parse_endpoint(target)?;
        let NetAddr::TorV3(public_key) = address;
        #[cfg(any(test, feature = "test-support"))]
        let public_key = if matches!(self.backend, Backend::Memory(_)) {
            // Fixture onion addresses can be arbitrary byte arrays, without a
            // corresponding signing key. The explicit memory routing registry
            // supplies their real TLS public key; production always pins above.
            test_support::session_public_key(address)?
        } else {
            public_key
        };
        let stream = self.connect(target).await?;
        // TLS is still connection establishment: losing readiness must release
        // its onion stream even if the peer never responds to ClientHello.
        dial_while_ready(
            async {
                super::session::connect(stream, public_key, self.settings.handshake_timeout)
                    .await
                    .map(Stream::new)
            },
            || self.ready(),
            self.status(),
            self.settings.handshake_timeout,
        )
        .await
    }

    /// Authenticates an incoming P2P session as this onion service.
    /// This authenticates our service, not the caller's advertised onion address.
    ///
    /// # Errors
    /// Fails on handshake capacity, missing identity, timeout, or invalid TLS policy.
    pub async fn accept_p2p(&self, stream: Stream) -> Result<Stream> {
        let _permit = self
            .inbound_sessions
            .try_acquire()
            .map_err(|_| Error::SecureSession("inbound handshake capacity exhausted".into()))?;
        let config = if let Some(config) = self.session_server.get() {
            Arc::clone(config)
        } else {
            let key = match &self.backend {
                Backend::Embedded(client) => {
                    let manager = client.keymgr().map_err(tor_error)?;
                    let specifier = tor_hsservice::HsIdKeypairSpecifier::new(
                        SERVICE_NICKNAME.parse().map_err(tor_error)?,
                    );
                    Arc::new(
                        manager
                            .get::<tor_hscrypto::pk::HsIdKeypair>(&specifier)
                            .map_err(tor_error)?
                            .ok_or_else(|| {
                                Error::SecureSession("onion identity key unavailable".into())
                            })?,
                    )
                }
                #[cfg(any(test, feature = "test-support"))]
                Backend::Memory(route) => Arc::clone(&route.session_key),
            };
            let config = super::session::server_config(key)?;
            let _ = self.session_server.set(Arc::clone(&config));
            self.session_server.get().cloned().unwrap_or(config)
        };
        super::session::accept(stream, config, self.settings.handshake_timeout)
            .await
            .map(Stream::new)
    }
}

fn tor_error(error: impl std::fmt::Display) -> Error {
    Error::Tor(error.to_string())
}

/// Keep dial and TLS cancellation and resource ownership in one place.
/// Readiness takes priority over a simultaneous connection;
/// recheck after polling the dial because that poll can also change readiness.
async fn dial_while_ready<T>(
    connect: impl Future<Output = Result<T>>,
    ready: impl Fn() -> bool,
    mut status: watch::Receiver<TorStatus>,
    timeout: Duration,
) -> Result<T> {
    tokio::pin!(connect);
    tokio::time::timeout(timeout, async {
        loop {
            // A loss before subscription is already marked seen by watch. Check
            // the current snapshot before polling work or awaiting another event.
            if !ready() {
                return Err(Error::Tor("Tor readiness lost during dial".into()));
            }
            tokio::select! {
                biased;
                changed = status.changed() => {
                    changed.map_err(|_| Error::Closed)?;
                    if !ready() {
                        return Err(Error::Tor("Tor readiness lost during dial".into()));
                    }
                }
                result = &mut connect => {
                    if !ready() {
                        return Err(Error::Tor("Tor readiness lost during dial".into()));
                    }
                    return result;
                }
            }
        }
    })
    .await
    .map_err(|_| Error::HandshakeTimeout)?
}

async fn supervise(
    client: Arc<Client>,
    service: bool,
    ports: Vec<u16>,
    incoming: mpsc::Sender<Incoming>,
    status: watch::Sender<TorStatus>,
    settings: TorSettings,
) {
    let mut failures = 0u32;
    loop {
        status.send_replace(TorStatus::default());
        failures = failures.saturating_add(1);
        let delay = settings.retry_delay(failures, OsRng.next_u64());
        match tokio::time::timeout(settings.bootstrap_timeout, client.bootstrap()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                eprintln!(
                    "embedded Tor bootstrap failed: {error}; status: {}; retrying in {delay:?}",
                    client.bootstrap_status()
                );
                if client.terminal_failure() {
                    client.shutdown();
                    status.send_replace(TorStatus::default());
                    return;
                }
                if !wait_retry(&client, &status, delay).await {
                    return;
                }
                continue;
            }
            Err(_) => {
                eprintln!(
                    "embedded Tor bootstrap timed out; status: {}; retrying in {delay:?}",
                    client.bootstrap_status()
                );
                if client.terminal_failure() {
                    client.shutdown();
                    status.send_replace(TorStatus::default());
                    return;
                }
                if !wait_retry(&client, &status, delay).await {
                    return;
                }
                continue;
            }
        }
        let result = if service {
            serve(
                &client,
                &ports,
                &incoming,
                &status,
                &settings,
                &mut failures,
            )
            .await
        } else {
            failures = 0;
            monitor_client(&client, &status).await;
            Ok(())
        };
        status.send_replace(TorStatus::default());
        // A healthy session breaks the run of startup failures. Do not keep
        // maximum backoff for unrelated outages later in this process's life.
        let delay = if failures == 0 {
            settings.retry_delay(1, OsRng.next_u64())
        } else {
            delay
        };
        if let Err(error) = result {
            eprintln!("embedded onion service unavailable: {error}; retrying in {delay:?}");
        }
        if client.terminal_failure() {
            client.shutdown();
            return;
        }
        if !wait_retry(&client, &status, delay).await {
            return;
        }
    }
}

/// Keep terminal protocol failures responsive while retry backoff is running.
/// Managers continue updating their directory during a retry wait, and can
/// discover a fatal protocol requirement long before the delay expires.
async fn wait_retry(client: &Client, status: &watch::Sender<TorStatus>, delay: Duration) -> bool {
    // Subscribe before checking the snapshot to avoid losing a failure between
    // the check and the wait. Runtime clones cannot restart a terminal engine.
    let events = client.bootstrap_events();
    tokio::pin!(events);
    let deadline = tokio::time::sleep(delay);
    tokio::pin!(deadline);
    if client.terminal_failure() {
        client.shutdown();
        status.send_replace(TorStatus::default());
        return false;
    }
    loop {
        tokio::select! {
            biased;
            event = events.next() => {
                if event.is_none() || client.terminal_failure() {
                    client.shutdown();
                    status.send_replace(TorStatus::default());
                    return false;
                }
            }
            () = &mut deadline => return true,
        }
    }
}

async fn monitor_client(client: &Client, status: &watch::Sender<TorStatus>) {
    let events = client.bootstrap_events();
    tokio::pin!(events);
    if client.terminal_failure() {
        status.send_replace(TorStatus::default());
        return;
    }
    let mut was_ready = client.bootstrap_status().ready_for_traffic();
    status.send_replace(TorStatus {
        client_ready: was_ready,
        onion: None,
    });
    while events.next().await.is_some() {
        // Events are wakeups: their payload can predate the snapshot used to
        // publish readiness above. Never regress to a queued startup event.
        let current = client.bootstrap_status();
        let ready = current.ready_for_traffic();
        if client.terminal_failure() || (was_ready && !ready) {
            eprintln!("embedded Tor client unavailable: {current}");
            break;
        }
        was_ready |= ready;
        status.send_replace(TorStatus {
            client_ready: ready,
            onion: None,
        });
    }
}

fn publish_status(
    client: &Client,
    service: &RunningOnionService,
    status: &watch::Sender<TorStatus>,
) {
    let client_ready = client.bootstrap_status().ready_for_traffic();
    let onion = if service_ready(client_ready, service.status().state()) {
        service
            .onion_address()
            .map(|id| NetAddr::TorV3(*id.as_ref()))
    } else {
        None
    };
    status.send_replace(TorStatus {
        client_ready,
        onion,
    });
}

// Arti's reachability predicate includes a published service whose redundant
// introduction points or HSDir uploads are partially unavailable. Requiring
// every upload to succeed would keep a reachable service offline indefinitely.
fn service_ready(client_ready: bool, state: tor_hsservice::status::State) -> bool {
    client_ready && state.is_fully_reachable()
}

/// Arti publishes `Shutdown` before its service tasks have initialized. Only
/// a shutdown after startup activity means an existing service has stopped.
#[derive(Default)]
struct ServiceLifecycle {
    started: bool,
}

impl ServiceLifecycle {
    fn stopped(&mut self, state: tor_hsservice::status::State) -> bool {
        use tor_hsservice::status::State;
        match state {
            State::Broken => true,
            State::Shutdown => self.started,
            _ => {
                self.started = true;
                false
            }
        }
    }
}

async fn serve(
    client: &Client,
    ports: &[u16],
    incoming: &mpsc::Sender<Incoming>,
    status: &watch::Sender<TorStatus>,
    settings: &TorSettings,
    failures: &mut u32,
) -> Result<()> {
    // Subscribe before checking terminal state or launching the service so a
    // fatal rejection during the handoff cannot become a missed final event.
    let bootstrap = client.bootstrap_events();
    tokio::pin!(bootstrap);
    if client.terminal_failure() {
        return Err(Error::Tor("Tor engine is terminally unavailable".into()));
    }
    // Arti 0.48.0 has no public single-onion/non-anonymous configuration.
    // Keep the normal anonymous service and full vanguards; do not shorten paths.
    let config = OnionServiceConfig::builder()
        .nickname(SERVICE_NICKNAME.parse().map_err(tor_error)?)
        .max_concurrent_streams_per_circuit(8)
        .build()
        .map_err(tor_error)?;
    let Some((service, requests)) = client.launch_onion_service(config).map_err(tor_error)? else {
        return Err(Error::Tor("onion service is disabled".into()));
    };
    let mut changes = service.status_events();
    tokio::pin!(requests);
    let mut circuits = JoinSet::new();
    let accepting = Arc::new(Semaphore::new(MAX_ACCEPTING));
    let mut limit = Admission::new(Instant::now());
    let stream_limit = Arc::new(Mutex::new(Admission::new(Instant::now())));
    let mut lifecycle = ServiceLifecycle::default();
    let mut was_ready = client.bootstrap_status().ready_for_traffic();
    let initial = service.status();
    if lifecycle.stopped(initial.state()) {
        return Err(Error::Tor(format!(
            "onion service failed at startup: {:?}; problem: {:?}",
            initial.state(),
            initial.current_problem()
        )));
    }
    publish_status(client, &service, status);
    let startup_deadline = tokio::time::sleep(settings.service_startup_timeout);
    tokio::pin!(startup_deadline);
    let mut became_ready = status.borrow().onion.is_some();
    if became_ready {
        *failures = 0;
    }
    let failure = loop {
        tokio::select! {
            () = &mut startup_deadline, if !became_ready => {
                let service_status = service.status();
                break Error::Tor(format!("onion service startup timed out: client {}; service {service_status:?}", client.bootstrap_status()));
            }
            change = bootstrap.next() => {
                let Some(_) = change else { break Error::Tor("client bootstrap status stream ended".into()); };
                let current = client.bootstrap_status();
                let ready = current.ready_for_traffic();
                if client.terminal_failure() || (was_ready && !ready) { break Error::Tor(format!("client bootstrap unavailable: {current}")); }
                was_ready |= ready;
                publish_status(client, &service, status);
                became_ready |= status.borrow().onion.is_some();
                if became_ready { *failures = 0; }
            }
            change = changes.next() => {
                let Some(_) = change else { break Error::Tor("onion service status stream ended".into()); };
                let current = service.status();
                if lifecycle.stopped(current.state()) {
                    break Error::Tor(format!("onion service stopped: {:?}; problem: {:?}", current.state(), current.current_problem()));
                }
                publish_status(client, &service, status);
                became_ready |= status.borrow().onion.is_some();
                if became_ready { *failures = 0; }
            }
            Some(_) = circuits.join_next(), if !circuits.is_empty() => {}
            request = requests.next() => {
                let Some(request) = request else { break Error::Tor("onion rendezvous request stream ended".into()); };
                if circuits.len() >= MAX_RENDEZVOUS || !limit.allow(Instant::now()) { continue; }
                let Ok(permit) = Arc::clone(&accepting).try_acquire_owned() else { continue; };
                let ports = ports.to_vec();
                let incoming = incoming.clone();
                let stream_limit = Arc::clone(&stream_limit);
                let accepting = Arc::clone(&accepting);
                let handshake_timeout = settings.handshake_timeout;
                let idle_timeout = settings.idle_timeout;
                circuits.spawn(async move {
                    let accepted = tokio::time::timeout(handshake_timeout, request.accept()).await;
                    drop(permit);
                    let Ok(Ok(mut streams)) = accepted else { return; };
                    let active = Arc::new(());
                    while let Some(request) = next_rendezvous_request(&mut streams, &active, idle_timeout).await {
                        let IncomingStreamRequest::Begin(begin) = request.request() else { continue; };
                        let port = begin.port();
                        if !ports.contains(&port) { continue; }
                        let allowed = stream_limit.lock().is_ok_and(|mut limit| limit.allow(Instant::now()));
                        if !allowed { continue; }
                        let Ok(slot) = incoming.try_reserve() else { continue; };
                        let Ok(_accept_permit) = Arc::clone(&accepting).try_acquire_owned() else { continue; };
                        if let Ok(Ok(stream)) = tokio::time::timeout(handshake_timeout, request.accept(Connected::new_empty())).await {
                            slot.send(Incoming { port, stream: Stream::new(AcceptedStream { stream, _active: Arc::clone(&active) }) });
                        }
                    }
                });
            }
        }
    };
    Err(failure)
}

/// Idle rendezvous circuits can be reaped, but a request listener must outlive
/// accepted application streams. Dropping it while a stream is active makes a
/// later BEGIN on that same circuit close the whole circuit in Arti. The outer
/// admission limit still caps these tasks, and idle circuits expire normally.
async fn next_rendezvous_request<S: futures_util::Stream + Unpin>(
    requests: &mut S,
    active: &Arc<()>,
    idle_timeout: Duration,
) -> Option<S::Item> {
    loop {
        match tokio::time::timeout(idle_timeout, requests.next()).await {
            Ok(request) => return request,
            Err(_) if Arc::strong_count(active) > 1 => {}
            Err(_) => return None,
        }
    }
}

/// Conservative admission bucket used while experimental Tor proof of work is disabled.
/// Permits two openings per second, with an initial burst of eight.
#[derive(Debug)]
struct Admission {
    tokens: u32,
    last: Instant,
}
impl Admission {
    fn new(now: Instant) -> Self {
        Self {
            tokens: 8,
            last: now,
        }
    }
    fn allow(&mut self, now: Instant) -> bool {
        let steps = now.saturating_duration_since(self.last).as_millis() / 500;
        if steps > 0 {
            self.tokens = self
                .tokens
                .saturating_add(u32::try_from(steps).unwrap_or(u32::MAX))
                .min(8);
            self.last = now;
        }
        if let Some(tokens) = self.tokens.checked_sub(1) {
            self.tokens = tokens;
            true
        } else {
            false
        }
    }
}

/// Explicit in-memory network fixtures, never selected by production startup.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::{
        mpsc, watch, Arc, Backend, Error, Incoming, NetAddr, Result, Stream, TorNetwork, TorStatus,
        INCOMING_CAPACITY,
    };
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock, Weak};

    static ROUTES: OnceLock<Mutex<HashMap<NetAddr, Weak<Route>>>> = OnceLock::new();
    pub(super) struct Route {
        identity: NetAddr,
        ports: Vec<u16>,
        incoming: mpsc::Sender<Incoming>,
        status: watch::Sender<TorStatus>,
        pub(super) session_key: Arc<tor_hscrypto::pk::HsIdKeypair>,
    }

    /// Creates an explicitly isolated in-memory onion fixture.
    pub fn network(
        identity: NetAddr,
        ports: &[u16],
    ) -> (Arc<TorNetwork>, mpsc::Receiver<Incoming>) {
        let (incoming, receiver) = mpsc::channel(INCOMING_CAPACITY);
        let (status, _) = watch::channel(TorStatus {
            client_ready: true,
            onion: Some(identity),
        });
        let route = Arc::new(Route {
            identity,
            ports: ports.to_vec(),
            incoming,
            status: status.clone(),
            session_key: {
                let NetAddr::TorV3(seed) = identity;
                let key = tor_llcrypto::pk::ed25519::Keypair::from_bytes(&seed);
                Arc::new(tor_hscrypto::pk::HsIdKeypair::from(
                    tor_llcrypto::pk::ed25519::ExpandedKeypair::from(&key),
                ))
            },
        });
        if let Ok(mut routes) = ROUTES.get_or_init(Mutex::default).lock() {
            routes.insert(identity, Arc::downgrade(&route));
        }
        (
            Arc::new(TorNetwork {
                backend: Backend::Memory(route),
                service: true,
                status,
                supervisor: None,
                settings: super::TorSettings::default(),
                session_server: OnceLock::new(),
                inbound_sessions: super::Semaphore::new(super::MAX_P2P_HANDSHAKES),
            }),
            receiver,
        )
    }

    /// Simulates loss or restoration of Tor readiness in an explicit fixture.
    pub fn set_ready(network: &TorNetwork, ready: bool) {
        if let Backend::Memory(route) = &network.backend {
            network.status.send_replace(TorStatus {
                client_ready: ready,
                onion: ready.then_some(route.identity),
            });
        }
    }

    pub(super) fn connect(identity: NetAddr, port: u16) -> Result<Stream> {
        let route = ROUTES
            .get_or_init(Mutex::default)
            .lock()
            .map_err(|_| Error::Closed)?
            .get(&identity)
            .and_then(Weak::upgrade)
            .ok_or(Error::Closed)?;
        if !route.ports.contains(&port) || !route.status.borrow().client_ready {
            return Err(Error::Closed);
        }
        let (client, server) = tokio::io::duplex(64 * 1024);
        route
            .incoming
            .try_send(Incoming {
                port,
                stream: Stream::from(server),
            })
            .map_err(|_| Error::Closed)?;
        Ok(Stream::from(client))
    }

    pub(super) fn session_public_key(identity: NetAddr) -> Result<[u8; 32]> {
        let route = ROUTES
            .get_or_init(Mutex::default)
            .lock()
            .map_err(|_| Error::Closed)?
            .get(&identity)
            .and_then(Weak::upgrade)
            .ok_or(Error::Closed)?;
        Ok(route.session_key.as_ref().as_ref().public().to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p2p::message::Message;
    use p2p::transport::split;

    fn ready_status() -> (watch::Sender<TorStatus>, watch::Receiver<TorStatus>) {
        watch::channel(TorStatus {
            client_ready: true,
            onion: None,
        })
    }

    #[tokio::test]
    async fn readiness_lost_before_subscription_rejects_dial_without_polling_it() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (status, _) = ready_status();
        // Model a loss between connect's initial ready check and subscription.
        // The new receiver has already seen this update; no further event is due.
        status.send_replace(TorStatus::default());
        let changes = status.subscribe();
        assert!(!changes.has_changed().unwrap());
        let readiness = changes.clone();
        let polled = AtomicBool::new(false);
        let capacity = Arc::new(Semaphore::new(1));
        let permit = capacity.clone().acquire_owned().await.unwrap();
        let resource = Arc::new(());
        let probe = Arc::downgrade(&resource);
        let connect = async {
            polled.store(true, Ordering::SeqCst);
            let result = std::future::pending::<Result<()>>().await;
            drop((permit, resource));
            result
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            dial_while_ready(
                connect,
                move || readiness.borrow().client_ready,
                changes,
                Duration::from_secs(60),
            ),
        )
        .await
        .expect("a preexisting readiness loss must not wait for another event");
        assert!(matches!(result, Err(Error::Tor(message)) if message.contains("readiness lost")));
        assert!(!polled.load(Ordering::SeqCst));
        assert!(probe.upgrade().is_none());
        assert_eq!(capacity.available_permits(), 1);
    }

    #[tokio::test]
    async fn readiness_loss_during_outbound_tls_cancels_stream_and_allows_retry() {
        use tokio::io::AsyncReadExt;

        let (client, _) = test_support::network(NetAddr::TorV3([211; 32]), &[19000]);
        let (server, mut incoming) = test_support::network(NetAddr::TorV3([212; 32]), &[19000]);
        let endpoint = NetAddr::TorV3([212; 32]).endpoint(19000);
        {
            let dial = client.connect_p2p(&endpoint);
            tokio::pin!(dial);
            assert!(futures_util::poll!(dial.as_mut()).is_pending());
            let mut request = incoming.recv().await.unwrap();
            // Hold the raw stream so TLS cannot complete, then lose readiness.
            test_support::set_ready(&client, false);
            let result = tokio::time::timeout(Duration::from_secs(1), dial)
                .await
                .expect("readiness loss must interrupt TLS before its handshake timeout");
            assert!(
                matches!(result, Err(Error::Tor(message)) if message.contains("readiness lost"))
            );

            // The cancelled TLS future must drop its raw stream; the remote end
            // can drain ClientHello and see EOF.
            let mut bytes = Vec::new();
            tokio::time::timeout(
                Duration::from_secs(1),
                request.stream.read_to_end(&mut bytes),
            )
            .await
            .expect("cancelled outbound TLS must close the raw stream")
            .unwrap();
            assert!(
                !bytes.is_empty(),
                "TLS must have started before cancellation"
            );
        }
        test_support::set_ready(&client, true);
        let connect = client.connect_p2p(&endpoint);
        let accept = async {
            let request = incoming.recv().await.unwrap();
            server.accept_p2p(request.stream).await
        };
        let (client, server) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(connect, accept)
        })
        .await
        .expect("restored readiness must permit a new TLS connection");
        let (mut writer, _) = split(client.unwrap());
        let (_, mut reader) = split(server.unwrap());
        writer.send(&Message::Ping(123)).await.unwrap();
        assert_eq!(reader.recv().await.unwrap(), Message::Ping(123));
    }

    #[tokio::test(start_paused = true)]
    async fn outbound_tls_keeps_its_own_handshake_deadline() {
        let (mut client, _) = test_support::network(NetAddr::TorV3([213; 32]), &[19000]);
        let (_server, mut incoming) = test_support::network(NetAddr::TorV3([214; 32]), &[19000]);
        let settings = &mut Arc::get_mut(&mut client).unwrap().settings;
        settings.connect_timeout = Duration::from_secs(1);
        settings.handshake_timeout = Duration::from_secs(3);
        let endpoint = NetAddr::TorV3([214; 32]).endpoint(19000);
        let dial = client.connect_p2p(&endpoint);
        tokio::pin!(dial);
        assert!(futures_util::poll!(dial.as_mut()).is_pending());
        let _request = incoming.recv().await.unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures_util::poll!(dial.as_mut()).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(matches!(
            futures_util::poll!(dial.as_mut()),
            Poll::Ready(Err(Error::HandshakeTimeout))
        ));
    }

    #[tokio::test]
    async fn lost_readiness_cancels_pending_dial_and_releases_resources() {
        let (status, changes) = ready_status();
        let readiness = changes.clone();
        let capacity = Arc::new(Semaphore::new(1));
        let permit = capacity.clone().acquire_owned().await.unwrap();
        let resource = Arc::new(());
        let probe = Arc::downgrade(&resource);
        let (started, running) = tokio::sync::oneshot::channel();
        let connect = async move {
            let _ = started.send(());
            let result = std::future::pending::<Result<()>>().await;
            drop((permit, resource));
            result
        };
        let dial = tokio::spawn(dial_while_ready(
            connect,
            move || readiness.borrow().client_ready,
            changes,
            Duration::from_secs(60),
        ));
        running.await.unwrap();
        assert_eq!(capacity.available_permits(), 0);
        status.send_replace(TorStatus::default());
        assert!(
            matches!(dial.await.unwrap(), Err(Error::Tor(message)) if message.contains("readiness lost"))
        );
        assert!(probe.upgrade().is_none());
        assert_eq!(capacity.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn dial_deadline_cancels_future_and_releases_resources() {
        let (_status, changes) = ready_status();
        let readiness = changes.clone();
        let capacity = Arc::new(Semaphore::new(1));
        let permit = capacity.clone().acquire_owned().await.unwrap();
        let resource = Arc::new(());
        let probe = Arc::downgrade(&resource);
        let (started, running) = tokio::sync::oneshot::channel();
        let connect = async move {
            let _ = started.send(());
            let result = std::future::pending::<Result<()>>().await;
            drop((permit, resource));
            result
        };
        let dial = tokio::spawn(dial_while_ready(
            connect,
            move || readiness.borrow().client_ready,
            changes,
            Duration::from_secs(60),
        ));
        running.await.unwrap();
        assert_eq!(capacity.available_permits(), 0);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(matches!(dial.await.unwrap(), Err(Error::HandshakeTimeout)));
        assert!(probe.upgrade().is_none());
        assert_eq!(capacity.available_permits(), 1);
    }

    #[tokio::test]
    async fn simultaneous_dial_success_and_readiness_loss_rejects_the_stream() {
        for loss_during_dial_poll in [false, true] {
            let (status, changes) = ready_status();
            let readiness = changes.clone();
            let capacity = Arc::new(Semaphore::new(1));
            let permit = capacity.clone().acquire_owned().await.unwrap();
            let resource = Arc::new(());
            let probe = Arc::downgrade(&resource);
            if !loss_during_dial_poll {
                // Both the status notification and successful future are ready
                // before select starts. The status branch must win.
                status.send_replace(TorStatus::default());
            }
            let connect = async move {
                if loss_during_dial_poll {
                    // The status branch was pending before polling connect.
                    // The result branch must recheck current readiness.
                    status.send_replace(TorStatus::default());
                }
                Ok((permit, resource))
            };
            let result = dial_while_ready(
                connect,
                move || readiness.borrow().client_ready,
                changes,
                Duration::from_secs(60),
            )
            .await;
            assert!(
                matches!(result, Err(Error::Tor(message)) if message.contains("readiness lost"))
            );
            assert!(probe.upgrade().is_none());
            assert_eq!(capacity.available_permits(), 1);
        }
    }

    // The inert service API opens the same native Arti keystore as production,
    // without starting background tasks, bootstrapping, or publishing descriptors.
    fn open_offline_onion_service(datadir: &Path) -> tor_hsservice::OnionService {
        let root = datadir.join("tor");
        super::super::engine::open_offline_service(&root).unwrap()
    }

    fn onion_identity_file(datadir: &Path) -> std::path::PathBuf {
        // Arti normalizes the spec's KS_hs_id role to a lowercase disk path.
        datadir
            .join("tor/state/keystore/hss")
            .join(SERVICE_NICKNAME)
            .join("ks_hs_id.ed25519_expanded_private")
    }

    #[tokio::test]
    async fn onion_only_client_initializes_before_bootstrap() {
        let datadir = tempfile::tempdir().unwrap();
        // The current-thread runtime cannot poll the supervisor until we yield;
        // this exercises the production config/client setup without relay access.
        let (network, _incoming) = TorNetwork::start(datadir.path(), false, &[]).unwrap();
        assert!(!network.ready());
        assert_eq!(network.status().borrow().onion, None);
    }

    #[tokio::test]
    async fn terminal_startup_stops_supervisor_without_retry_or_state_replacement() {
        let datadir = tempfile::tempdir().unwrap();
        // Current-thread execution keeps the supervisor unpolled until the
        // damaged guard file is in place. The manager constructor must reject
        // it rather than silently select new guards or retry forever.
        let (network, mut incoming) = TorNetwork::start(datadir.path(), false, &[]).unwrap();
        let guards = datadir.path().join("tor/state/state/guards.json");
        let damaged = b"{invalid persisted guard state\n";
        std::fs::write(&guards, damaged).unwrap();

        let closed = tokio::time::timeout(Duration::from_secs(2), incoming.recv())
            .await
            .expect("terminal startup must stop the supervisor and close its incoming sender");
        assert!(closed.is_none());
        assert!(!network.ready());
        let ready = network.wait_ready();
        tokio::pin!(ready);
        assert!(matches!(
            futures_util::poll!(ready),
            Poll::Ready(Err(Error::Tor(message))) if message.contains("permanently")
        ));
        assert_eq!(std::fs::read(&guards).unwrap(), damaged);
    }

    #[test]
    fn disk_onion_identity_survives_reopen() {
        let datadir = tempfile::tempdir().unwrap();
        let service = open_offline_onion_service(datadir.path());
        assert!(service.onion_address().is_none());
        let identity = service.generate_identity_key(Default::default()).unwrap();
        assert_eq!(service.onion_address(), Some(identity));
        let key_file = onion_identity_file(datadir.path());
        let original_key = std::fs::read(&key_file).unwrap();
        drop(service);

        for _ in 0..2 {
            let reopened = open_offline_onion_service(datadir.path());
            assert_eq!(reopened.onion_address(), Some(identity));
            assert_eq!(
                reopened.generate_identity_key(Default::default()).unwrap(),
                identity
            );
            assert_eq!(std::fs::read(&key_file).unwrap(), original_key);
        }
    }

    #[test]
    fn disk_onion_identity_corruption_is_rejected_without_overwrite() {
        let datadir = tempfile::tempdir().unwrap();
        let service = open_offline_onion_service(datadir.path());
        service.generate_identity_key(Default::default()).unwrap();
        drop(service);
        let key_file = onion_identity_file(datadir.path());
        let corrupt_key = b"not an OpenSSH private key\n";
        std::fs::write(&key_file, corrupt_key).unwrap();

        let reopened = open_offline_onion_service(datadir.path());
        assert!(reopened.onion_address().is_none());
        assert!(reopened.generate_identity_key(Default::default()).is_err());
        assert_eq!(std::fs::read(&key_file).unwrap(), corrupt_key);
    }

    #[test]
    fn disk_onion_identity_removal_requires_a_new_persisted_identity() {
        let datadir = tempfile::tempdir().unwrap();
        let service = open_offline_onion_service(datadir.path());
        let original = service.generate_identity_key(Default::default()).unwrap();
        drop(service);
        std::fs::remove_file(onion_identity_file(datadir.path())).unwrap();

        let reopened = open_offline_onion_service(datadir.path());
        assert!(reopened.onion_address().is_none());
        let replacement = reopened.generate_identity_key(Default::default()).unwrap();
        assert_ne!(replacement, original);
        drop(reopened);
        let reopened = open_offline_onion_service(datadir.path());
        assert_eq!(reopened.onion_address(), Some(replacement));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pending_tls_is_bounded_and_cancellation_releases_capacity() {
        let target = NetAddr::TorV3([231; 32]);
        let (server, mut incoming) = test_support::network(target, &[19000]);
        let (client, _) = test_support::network(NetAddr::TorV3([232; 32]), &[19000]);
        let endpoint = target.endpoint(19000);
        let mut silent = Vec::new();
        let mut pending = Vec::new();
        for _ in 0..MAX_P2P_HANDSHAKES {
            silent.push(client.connect(&endpoint).await.unwrap());
            let request = incoming.recv().await.unwrap();
            let server = Arc::clone(&server);
            pending.push(tokio::spawn(async move {
                server.accept_p2p(request.stream).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.inbound_sessions.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let _extra = client.connect(&endpoint).await.unwrap();
        let request = incoming.recv().await.unwrap();
        assert!(matches!(
            server.accept_p2p(request.stream).await,
            Err(Error::SecureSession(reason)) if reason.contains("capacity")
        ));

        let cancelled = pending.pop().unwrap();
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        assert_eq!(server.inbound_sessions.available_permits(), 1);
        let dialer = Arc::clone(&client);
        let dial = tokio::spawn(async move { dialer.connect_p2p(&endpoint).await });
        let request = incoming.recv().await.unwrap();
        let secured = server.accept_p2p(request.stream).await.unwrap();
        let connected = dial.await.unwrap().unwrap();
        let (mut writer, _) = split(connected);
        let (_, mut reader) = split(secured);
        writer.send(&Message::Ping(7)).await.unwrap();
        assert_eq!(reader.recv().await.unwrap(), Message::Ping(7));
        assert_eq!(server.inbound_sessions.available_permits(), 1);
        for task in pending {
            task.abort();
            let _ = task.await;
        }
        drop(silent);
        assert_eq!(
            server.inbound_sessions.available_permits(),
            MAX_P2P_HANDSHAKES
        );
    }

    #[test]
    fn retry_backoff_is_jittered_capped_and_never_aggressive() {
        let settings = TorSettings::default();
        for failures in 1..32 {
            let shortest = settings.retry_delay(failures, 0);
            let jittered = settings.retry_delay(failures, 101);
            assert!(shortest >= settings.retry_initial);
            assert!(jittered >= shortest);
            assert!(jittered <= settings.retry_max);
        }
        assert!(settings.retry_delay(1, 101) > settings.retry_delay(1, 0));
        assert!(settings.retry_delay(u32::MAX, 42) < settings.retry_max);
        assert!(settings.retry_delay(u32::MAX, 42) > settings.retry_delay(u32::MAX, 0));
    }

    #[tokio::test]
    async fn terminal_protocol_before_first_ready_stops_client_monitor() {
        let datadir = tempfile::tempdir().unwrap();
        let client = Client::new(&datadir.path().join("tor"), &TorSettings::default()).unwrap();
        let reject = client.protocol_rejection_for_test();
        let (status, changes) = ready_status();
        let monitor = monitor_client(&client, &status);
        tokio::pin!(monitor);
        assert!(futures_util::poll!(monitor.as_mut()).is_pending());
        assert_eq!(*changes.borrow(), TorStatus::default());

        reject();
        tokio::time::timeout(Duration::from_secs(2), monitor)
            .await
            .expect("fatal protocol rejection must stop a client that was never ready");
        assert!(client.terminal_failure());
        assert!(!client.bootstrap_status().ready_for_traffic());
    }

    async fn wait_for_terminal_protocol(client: &Client) {
        let events = client.bootstrap_events();
        tokio::pin!(events);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !client.terminal_failure() {
                assert!(events.next().await.is_some());
            }
        })
        .await
        .expect("production protocol monitor must report a terminal rejection");
    }

    #[tokio::test]
    async fn already_terminal_protocol_stops_client_monitor() {
        let datadir = tempfile::tempdir().unwrap();
        let client = Client::new(&datadir.path().join("tor"), &TorSettings::default()).unwrap();
        let reject = client.protocol_rejection_for_test();
        reject();
        wait_for_terminal_protocol(&client).await;

        let (status, changes) = ready_status();
        tokio::time::timeout(Duration::from_secs(2), monitor_client(&client, &status))
            .await
            .expect("a preexisting terminal rejection must not wait for another event");
        assert_eq!(*changes.borrow(), TorStatus::default());
    }

    #[tokio::test]
    async fn terminal_protocol_before_first_ready_stops_onion_service() {
        let datadir = tempfile::tempdir().unwrap();
        let settings = TorSettings::default();
        let client = Client::new(&datadir.path().join("tor"), &settings).unwrap();
        client.construct_managers_for_test();
        let reject = client.protocol_rejection_for_test();
        let (incoming, _receiver) = mpsc::channel(1);
        let (status, changes) = watch::channel(TorStatus::default());
        let mut failures = 1;
        let service = serve(
            &client,
            &[19000],
            &incoming,
            &status,
            &settings,
            &mut failures,
        );
        tokio::pin!(service);
        assert!(futures_util::poll!(service.as_mut()).is_pending());
        assert!(!client.bootstrap_status().ready_for_traffic());
        assert_eq!(*changes.borrow(), TorStatus::default());

        reject();
        let error = tokio::time::timeout(Duration::from_secs(2), service)
            .await
            .expect("fatal protocol rejection must interrupt service startup")
            .expect_err("a rejected protocol cannot keep the service running");
        assert!(matches!(error, Error::Tor(message) if message.contains("terminal")));
        assert!(client.terminal_failure());
    }

    #[tokio::test]
    async fn already_terminal_protocol_does_not_launch_onion_service() {
        let datadir = tempfile::tempdir().unwrap();
        let settings = TorSettings::default();
        let client = Client::new(&datadir.path().join("tor"), &settings).unwrap();
        client.construct_managers_for_test();
        let reject = client.protocol_rejection_for_test();
        reject();
        wait_for_terminal_protocol(&client).await;
        assert!(!onion_identity_file(datadir.path()).exists());

        let (incoming, _receiver) = mpsc::channel(1);
        let (status, _changes) = watch::channel(TorStatus::default());
        let mut failures = 1;
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            serve(
                &client,
                &[19000],
                &incoming,
                &status,
                &settings,
                &mut failures,
            ),
        )
        .await
        .expect("a preexisting terminal rejection must not launch a service")
        .expect_err("a rejected protocol cannot launch a service");
        assert!(matches!(error, Error::Tor(message) if message.contains("terminal")));
        assert!(!onion_identity_file(datadir.path()).exists());
    }

    #[tokio::test]
    async fn terminal_engine_failure_interrupts_retry_backoff_and_clears_status() {
        let datadir = tempfile::tempdir().unwrap();
        let root = datadir.path().join("tor");
        let client = Client::new(&root, &TorSettings::default()).unwrap();
        let (status, changes) = watch::channel(TorStatus {
            client_ready: true,
            onion: None,
        });
        let retry = wait_retry(&client, &status, Duration::from_hours(1));
        tokio::pin!(retry);
        assert!(futures_util::poll!(retry.as_mut()).is_pending());

        // Force a local terminal bootstrap failure after the retry wait has
        // subscribed. No public relay access or fabricated protocol state is
        // necessary to exercise the supervisor's fatal-failure notification.
        std::fs::write(
            root.join("state/state/guards.json"),
            b"invalid guard state\n",
        )
        .unwrap();
        assert!(client.bootstrap().await.is_err());
        assert!(client.terminal_failure());
        assert!(!tokio::time::timeout(Duration::from_secs(2), retry)
            .await
            .expect("terminal failure must interrupt a one-hour backoff"));
        assert_eq!(*changes.borrow(), TorStatus::default());
        assert!(!client.bootstrap_status().ready_for_traffic());
    }

    #[test]
    fn settings_reject_zero_deadlines_and_inverted_backoff() {
        let mut settings = TorSettings::default();
        assert!(settings.validate().is_ok());
        settings.connect_timeout = Duration::ZERO;
        assert!(settings.validate().is_err());
        settings = TorSettings::default();
        settings.retry_initial = settings.retry_max.saturating_add(Duration::from_secs(1));
        assert!(settings.validate().is_err());
    }

    #[test]
    fn service_readiness_requires_bootstrap_and_reachable_publication() {
        use tor_hsservice::status::State;
        for state in [State::Running, State::DegradedReachable] {
            assert!(service_ready(true, state));
            assert!(!service_ready(false, state));
        }
        for state in [
            State::Shutdown,
            State::Bootstrapping,
            State::DegradedUnreachable,
            State::Recovering,
            State::Broken,
        ] {
            assert!(!service_ready(true, state));
            assert!(!service_ready(false, state));
        }
    }

    #[test]
    fn service_initial_shutdown_does_not_cancel_startup() {
        use tor_hsservice::status::State;
        let mut lifecycle = ServiceLifecycle::default();
        for state in [
            State::Shutdown,
            State::Shutdown,
            State::Bootstrapping,
            State::Running,
            State::Recovering,
            State::Running,
        ] {
            assert!(!lifecycle.stopped(state), "premature restart at {state:?}");
        }
        assert!(lifecycle.stopped(State::Shutdown));
        assert!(ServiceLifecycle::default().stopped(State::Broken));
        let mut failed_start = ServiceLifecycle::default();
        assert!(!failed_start.stopped(State::Bootstrapping));
        assert!(failed_start.stopped(State::Shutdown));
    }

    #[test]
    fn admission_bounds_bursts_and_refills() {
        let now = Instant::now();
        let mut admission = Admission::new(now);
        for _ in 0..8 {
            assert!(admission.allow(now));
        }
        assert!(!admission.allow(now));
        assert!(!admission.allow(now + Duration::from_millis(499)));
        assert!(admission.allow(now + Duration::from_millis(500)));
        assert!(!admission.allow(now + Duration::from_millis(500)));
    }

    #[tokio::test(start_paused = true)]
    async fn rendezvous_listener_outlives_active_streams_but_reaps_idle_circuits() {
        let (sender, receiver) = mpsc::unbounded_channel::<u8>();
        let mut receiver = Box::pin(futures_util::stream::unfold(
            receiver,
            |mut receiver| async { receiver.recv().await.map(|value| (value, receiver)) },
        ));
        let active = Arc::new(());
        let stream_lease = Arc::clone(&active);
        let waiting = tokio::spawn(async move {
            let request = next_rendezvous_request(&mut receiver, &active, HANDSHAKE_TIMEOUT).await;
            (request, receiver, active)
        });
        tokio::task::yield_now().await;
        for _ in 0..3 {
            tokio::time::advance(HANDSHAKE_TIMEOUT).await;
            tokio::task::yield_now().await;
            assert!(
                !waiting.is_finished(),
                "active stream must retain its listener"
            );
        }
        sender.send(7).unwrap();
        let (request, mut receiver, active) = waiting.await.unwrap();
        assert_eq!(request, Some(7), "later circuit reuse must still work");
        drop(stream_lease);
        let idle = tokio::spawn(async move {
            next_rendezvous_request(&mut receiver, &active, HANDSHAKE_TIMEOUT).await
        });
        tokio::time::advance(HANDSHAKE_TIMEOUT).await;
        assert_eq!(
            idle.await.unwrap(),
            None,
            "idle listener must release its slot"
        );
        assert!(sender.send(8).is_err());
    }

    #[tokio::test]
    async fn memory_network_fails_closed_and_routes_ports() {
        let (alice, _) = test_support::network(NetAddr::TorV3([101; 32]), &[19000]);
        let (bob, mut incoming) = test_support::network(NetAddr::TorV3([102; 32]), &[19000]);
        let target = NetAddr::TorV3([102; 32]).endpoint(19000);
        assert!(alice.connect("127.0.0.1:19000").await.is_err());
        assert!(alice
            .connect(&NetAddr::TorV3([101; 32]).endpoint(19000))
            .await
            .is_err());
        test_support::set_ready(&bob, false);
        assert!(alice.connect(&target).await.is_err());
        test_support::set_ready(&bob, true);
        let client = alice.connect(&target).await.unwrap();
        let server = incoming.recv().await.unwrap();
        assert_eq!(server.port, 19000);
        let (mut writer, _) = split(client);
        let (_, mut reader) = split(server.stream);
        writer.send(&Message::Ping(123)).await.unwrap();
        assert_eq!(reader.recv().await.unwrap(), Message::Ping(123));
    }

    #[tokio::test]
    async fn rendezvous_lease_survives_tls_and_split_until_the_last_half_drops() {
        let key = tor_llcrypto::pk::ed25519::Keypair::from_bytes(&[233; 32]);
        let key = Arc::new(tor_hscrypto::pk::HsIdKeypair::from(
            tor_llcrypto::pk::ed25519::ExpandedKeypair::from(&key),
        ));
        let public = *tor_hscrypto::pk::HsIdKey::from(key.as_ref()).id().as_ref();
        let active = Arc::new(());
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = Stream::new(AcceptedStream {
            stream: server,
            _active: Arc::clone(&active),
        });
        let (client, server) = tokio::join!(
            super::super::session::connect(Stream::from(client), public, HANDSHAKE_TIMEOUT),
            super::super::session::accept(
                server,
                super::super::session::server_config(key).unwrap(),
                HANDSHAKE_TIMEOUT
            ),
        );
        let _client = client.unwrap();
        let (writer, reader) = split(Stream::new(server.unwrap()));
        assert_eq!(Arc::strong_count(&active), 2);
        drop(writer);
        assert_eq!(Arc::strong_count(&active), 2);
        drop(reader);
        assert_eq!(Arc::strong_count(&active), 1);
    }
}
