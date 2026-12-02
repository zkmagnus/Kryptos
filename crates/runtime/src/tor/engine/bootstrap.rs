//! Serialized bootstrap and live readiness, including expiry without events.

use futures_util::StreamExt;
use p2p::{Error, Result};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use tor_netdir::{NetDirProvider, Timeliness};
use tor_persist::StateMgr;
use tor_rtcompat::SpawnExt;

use super::{policy::ProtocolPolicy, tasks::Runtime, tor_error, DirectTorEngine};

#[derive(Clone, Debug, Default)]
pub(in crate::tor) struct Readiness {
    pub(super) channel: tor_chanmgr::ConnStatus,
    pub(super) directory: tor_dirmgr::DirBootstrapStatus,
    pub(super) terminal: bool,
}

impl Readiness {
    pub(in crate::tor) fn ready_for_traffic(&self) -> bool {
        !self.terminal && self.channel.usable() && self.directory.usable_at(SystemTime::now())
    }
}
impl std::fmt::Display for Readiness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ready={}, terminal={}",
            self.ready_for_traffic(),
            self.terminal
        )
    }
}

impl DirectTorEngine {
    pub(in crate::tor) async fn bootstrap(&self) -> Result<()> {
        let _lock = self.bootstrap_lock.lock().await;
        if self.terminal_failure() {
            return Err(Error::Tor("Tor engine is terminally unavailable".into()));
        }
        let existing = self.running.lock().map_err(tor_error)?.clone();
        let managers = if let Some(managers) = existing {
            managers
        } else {
            match self.construct() {
                Ok(managers) => {
                    *self.running.lock().map_err(tor_error)? = Some(managers.clone());
                    managers
                }
                Err(error) => {
                    *self.terminal.lock().map_err(tor_error)? = Some(error.to_string());
                    self.shutdown();
                    return Err(error);
                }
            }
        };
        let state = self.state()?;
        if !state.try_lock().map_err(tor_error)?.held() {
            *self.terminal.lock().map_err(tor_error)? = Some("Tor state lock lost".into());
            self.shutdown();
            return Err(Error::Tor("Tor state lock unavailable".into()));
        }
        // Keep exclusive ownership across retryable failures and cancellation.
        // Unlike the general-purpose façade's read-only fallback, Kryptos must
        // never let a second backend take over while these managers are alive.
        let mut readiness = self.readiness.subscribe();
        let bootstrap = managers.directory.bootstrap();
        tokio::pin!(bootstrap);
        loop {
            tokio::select! {
                result = &mut bootstrap => { result.map_err(tor_error)?; break; }
                changed = readiness.changed() => {
                    if changed.is_err() || self.terminal_failure() {
                        self.shutdown();
                        return Err(Error::Tor("Tor protocol policy or monitor failed".into()));
                    }
                }
            }
        }
        // Never accept stale directory material, including after a previous
        // bootstrap completed. Upstream download/maintenance tasks remain live.
        managers
            .directory
            .netdir(Timeliness::Timely)
            .map_err(tor_error)?;
        if self.terminal_failure() {
            return Err(Error::Tor("Tor protocol policy failed".into()));
        }
        Ok(())
    }
}

pub(super) fn monitor(
    runtime: &Runtime,
    mut channels: impl futures_util::Stream<Item = tor_chanmgr::ConnStatus> + Unpin + Send + 'static,
    mut directories: impl futures_util::Stream<Item = tor_dirmgr::DirBootstrapStatus>
        + Unpin
        + Send
        + 'static,
    directory: Arc<dyn NetDirProvider>,
    status: tokio::sync::watch::Sender<Readiness>,
    terminal: Arc<Mutex<Option<String>>>,
) -> Result<()> {
    // Subscribe before the cached check: recommendations can be authenticated
    // before the complete directory is usable.
    let mut events = directory.events();
    let mut policy = ProtocolPolicy::default();
    policy
        .check_provider(directory.as_ref())
        .map_err(tor_error)?;
    runtime.spawn(async move {
        let mut current = Readiness::default();
        let mut expiry = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                channel = channels.next() => { let Some(channel) = channel else { break; }; current.channel = channel; }
                dir = directories.next() => { let Some(dir) = dir else { break; }; current.directory = dir; }
                event = events.next() => {
                    if event.is_none() { break; }
                    if let Err(error) = policy.check_provider(directory.as_ref()) {
                        if let Ok(mut fatal) = terminal.lock() { *fatal = Some(error.to_string()); }
                        current.terminal = true;
                        status.send_replace(current);
                        return;
                    }
                }
                _ = expiry.tick() => {}
            }
            // Publish periodically even if the network emits no event. Clients
            // waiting on readiness must be woken when directory validity expires.
            status.send_replace(current.clone());
        }
        current.terminal = true;
        if let Ok(mut fatal) = terminal.lock() { *fatal = Some("Tor status monitor ended".into()); }
        status.send_replace(current);
    }).map_err(tor_error)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tor_netdir::{params::NetParameters, DirEvent, NetDir};
    use tor_netdoc::doc::netstatus::ProtoStatuses;

    struct DefaultParameters(NetParameters);

    impl AsRef<NetParameters> for DefaultParameters {
        fn as_ref(&self) -> &NetParameters {
            &self.0
        }
    }

    struct ProtocolProvider {
        recommendation: Mutex<Arc<ProtoStatuses>>,
        events: tokio::sync::watch::Sender<()>,
        subscribed: AtomicBool,
        checks: AtomicUsize,
    }

    impl ProtocolProvider {
        fn new(required: &str, recommended: &str) -> Self {
            Self {
                recommendation: Mutex::new(Self::status(required, recommended)),
                events: tokio::sync::watch::channel(()).0,
                subscribed: AtomicBool::new(false),
                checks: AtomicUsize::new(0),
            }
        }

        fn status(required: &str, recommended: &str) -> Arc<ProtoStatuses> {
            Arc::new(
                serde_json::from_value(serde_json::json!({
                    "client": {"required": required, "recommended": recommended},
                    "relay": {"required": "", "recommended": ""},
                }))
                .unwrap(),
            )
        }

        fn publish(&self, required: &str, recommended: &str) {
            *self.recommendation.lock().unwrap() = Self::status(required, recommended);
            self.events.send_replace(());
        }
    }

    impl NetDirProvider for ProtocolProvider {
        fn netdir(&self, _: Timeliness) -> tor_netdir::Result<Arc<NetDir>> {
            Err(tor_netdir::Error::NoInfo)
        }

        fn events(&self) -> futures_util::stream::BoxStream<'static, DirEvent> {
            let receiver = self.events.subscribe();
            self.subscribed.store(true, Ordering::SeqCst);
            futures_util::stream::unfold(receiver, |mut receiver| async {
                receiver.changed().await.ok()?;
                Some((DirEvent::NewProtocolRecommendation, receiver))
            })
            .boxed()
        }

        fn params(&self) -> Arc<dyn AsRef<NetParameters>> {
            Arc::new(DefaultParameters(NetParameters::default()))
        }

        fn protocol_statuses(&self) -> Option<(SystemTime, Arc<ProtoStatuses>)> {
            // Catch a startup-order regression: an update between the cached
            // check and event subscription must never be lost.
            assert!(self.subscribed.load(Ordering::SeqCst));
            self.checks.fetch_add(1, Ordering::SeqCst);
            Some((
                SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_hours(500_000))
                    .unwrap(),
                self.recommendation.lock().unwrap().clone(),
            ))
        }
    }

    impl DirectTorEngine {
        /// Exercise the production protocol monitor without contacting relays.
        pub(in crate::tor) fn protocol_rejection_for_test(&self) -> impl Fn() {
            let directory = Arc::new(ProtocolProvider::new("", ""));
            monitor(
                &self.runtime,
                futures_util::stream::pending(),
                futures_util::stream::pending(),
                directory.clone(),
                self.readiness.clone(),
                self.terminal.clone(),
            )
            .unwrap();
            move || directory.publish("FutureKryptos=1", "")
        }

        /// Prepare the real service managers without bootstrapping the network.
        pub(in crate::tor) fn construct_managers_for_test(&self) {
            let managers = self.construct().unwrap();
            let mut running = self.running.lock().unwrap();
            assert!(running.is_none());
            *running = Some(managers);
        }
    }

    #[tokio::test]
    async fn cached_required_protocol_is_rejected_before_monitor_startup() {
        let (_owner, runtime) = super::super::tasks::TaskOwner::new().unwrap();
        let directory = Arc::new(ProtocolProvider::new("FutureKryptos=1", ""));
        let (status, _) = tokio::sync::watch::channel(Readiness::default());
        assert!(monitor(
            &runtime,
            futures_util::stream::pending(),
            futures_util::stream::pending(),
            directory.clone(),
            status,
            Arc::new(Mutex::new(None)),
        )
        .is_err());
        assert_eq!(directory.checks.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn post_start_required_protocol_notifies_terminal_readiness() {
        let (_owner, runtime) = super::super::tasks::TaskOwner::new().unwrap();
        let directory = Arc::new(ProtocolProvider::new("", "FutureKryptos=1"));
        let terminal = Arc::new(Mutex::new(None));
        let (status, mut changes) = tokio::sync::watch::channel(Readiness::default());
        monitor(
            &runtime,
            futures_util::stream::pending(),
            futures_util::stream::pending(),
            directory.clone(),
            status,
            terminal.clone(),
        )
        .unwrap();
        assert!(terminal.lock().unwrap().is_none());

        // An update arriving before the spawned monitor's first poll is still
        // observed, since its event subscription already exists.
        directory.publish("FutureKryptos=1", "");
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                changes.changed().await.unwrap();
                if changes.borrow().terminal {
                    break;
                }
            }
        })
        .await
        .expect("required-protocol update must wake the supervisor");
        assert!(!changes.borrow().ready_for_traffic());
        assert!(terminal
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .contains("FutureKryptos=1"));
        assert_eq!(directory.checks.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn readiness_monitor_notifies_periodically_without_network_events() {
        let (_owner, runtime) = super::super::tasks::TaskOwner::new().unwrap();
        let directory = Arc::new(ProtocolProvider::new("", ""));
        let terminal = Arc::new(Mutex::new(None));
        let (status, mut changes) = tokio::sync::watch::channel(Readiness::default());
        monitor(
            &runtime,
            futures_util::stream::pending(),
            futures_util::stream::pending(),
            directory.clone(),
            status,
            terminal.clone(),
        )
        .unwrap();
        // Consume the interval's immediate first notification.
        tokio::time::timeout(Duration::from_secs(1), changes.changed())
            .await
            .unwrap()
            .unwrap();
        changes.borrow_and_update();
        tokio::time::advance(Duration::from_millis(999)).await;
        tokio::task::yield_now().await;
        assert!(!changes.has_changed().unwrap());
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::time::timeout(Duration::from_millis(100), changes.changed())
            .await
            .expect("expiry timer must notify even with no network events")
            .unwrap();
        assert!(terminal.lock().unwrap().is_none());
        assert_eq!(directory.checks.load(Ordering::SeqCst), 1);
        // Upstream's status constructors are private; this verifies the
        // event-free wakeup path, not a fabricated usable/expired status.
        assert!(!changes.borrow().ready_for_traffic());
    }
}
