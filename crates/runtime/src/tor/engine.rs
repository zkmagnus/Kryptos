//! Direct orchestration of the pinned upstream Tor managers.
//!
//! Manager ordering and bootstrap locking follow Arti 0.48.0
//! `arti-client/src/client.rs`. Adapted glue is MIT licensed; the full upstream
//! copyright and permission notice is retained in `engine/policy.rs`.
//! Tor protocol implementation remains entirely in upstream `tor-*` crates.

mod bootstrap;
mod config;
mod onion;
mod policy;
mod tasks;

use futures_util::StreamExt;
use p2p::{Error, Result};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
use tor_circmgr::{hspool::HsCircPool, CircMgr, IsolationToken};
use tor_dirmgr::{DirMgr, DirMgrStore, DirProvider};
use tor_netdir::{DirEvent, NetDirProvider};
use tor_persist::{FsStateMgr, StateMgr};
use tor_rtcompat::scheduler::TaskHandle;

use super::network::TorSettings;
use config::EngineConfig;
use tasks::{Runtime, TaskOwner};

fn tor_error(error: impl std::fmt::Display) -> Error {
    Error::Tor(error.to_string())
}

/// Managers do not exist before an explicit bootstrap request. A failed
/// constructor or protocol enforcement permanently poisons this engine.
pub(super) struct DirectTorEngine {
    tasks: TaskOwner,
    runtime: Runtime,
    config: EngineConfig,
    state: Mutex<Option<FsStateMgr>>,
    state_directory: tor_persist::state_dir::StateDirectory,
    keymgr: Arc<tor_keymgr::KeyMgr>,
    store: Mutex<Option<DirMgrStore<Runtime>>>,
    memory: Arc<tor_memquota::MemoryQuotaTracker>,
    owner: IsolationToken,
    running: Mutex<Option<Arc<Managers>>>,
    bootstrap_lock: tokio::sync::Mutex<()>,
    terminal: Arc<Mutex<Option<String>>>,
    readiness: tokio::sync::watch::Sender<bootstrap::Readiness>,
}

struct Managers {
    directory: Arc<DirMgr<Runtime>>,
    connector: tor_hsclient::HsClientConnector<Runtime>,
    pool: Arc<HsCircPool<Runtime>>,
    // Keep all schedules alive, including those returned by the onion pool.
    _schedules: Vec<TaskHandle>,
    _channel: Arc<tor_chanmgr::ChanMgr<Runtime>>,
    _circuit: Arc<CircMgr<Runtime>>,
    _guard: tor_guardmgr::GuardMgr<Runtime>,
}

impl DirectTorEngine {
    pub(super) fn new(root: &Path, settings: &TorSettings) -> Result<Arc<Self>> {
        config::check_privileges()?;
        let (tasks, runtime) = TaskOwner::new().map_err(tor_error)?;
        let (state_directory, keymgr, trust) = config::storage(root)?;
        let config = EngineConfig::new(root, settings, trust.clone())?;
        let state =
            FsStateMgr::from_path_and_mistrust(root.join("state"), &trust).map_err(tor_error)?;
        // A Kryptos process must own its state. Never silently run a second
        // engine read-only on this directory or replace damaged guard state.
        if !state.try_lock().map_err(tor_error)?.held() {
            return Err(Error::Tor(
                "Tor persistent state is locked by another owner".into(),
            ));
        }
        let store =
            DirMgrStore::new(&config.directory, runtime.clone(), false).map_err(tor_error)?;
        let memory = tor_memquota::MemoryQuotaTracker::new(
            &runtime,
            tor_memquota::Config::builder().build().map_err(tor_error)?,
        )
        .map_err(tor_error)?;
        let (readiness, _) = tokio::sync::watch::channel(bootstrap::Readiness::default());
        Ok(Arc::new(Self {
            tasks,
            runtime,
            config,
            state: Mutex::new(Some(state)),
            state_directory,
            keymgr,
            store: Mutex::new(Some(store)),
            memory,
            owner: IsolationToken::new(),
            running: Mutex::new(None),
            bootstrap_lock: tokio::sync::Mutex::new(()),
            terminal: Arc::new(Mutex::new(None)),
            readiness,
        }))
    }

    fn managers(&self) -> Result<Arc<Managers>> {
        self.running
            .lock()
            .map_err(tor_error)?
            .clone()
            .ok_or_else(|| Error::Tor("Tor bootstrap required".into()))
    }

    fn construct(&self) -> Result<Arc<Managers>> {
        let runtime = &self.runtime;
        let state = self.state()?;
        let store = self
            .store
            .lock()
            .map_err(tor_error)?
            .clone()
            .ok_or_else(|| Error::Tor("Tor store is shut down".into()))?;
        let channel = Arc::new(
            tor_chanmgr::ChanMgr::new(
                runtime.clone(),
                tor_chanmgr::ChanMgrConfig::new(tor_chanmgr::ChannelConfig::default()),
                tor_chanmgr::Dormancy::Active,
                &tor_netdir::params::NetParameters::default(),
                self.memory.clone(),
            )
            .map_err(tor_error)?,
        );
        let guard = tor_guardmgr::GuardMgr::new(runtime.clone(), state.clone(), &self.config)
            .map_err(tor_error)?;
        let circuit = Arc::new(
            CircMgr::new(
                &self.config,
                state.clone(),
                runtime,
                channel.clone(),
                &guard,
            )
            .map_err(tor_error)?,
        );
        let directory = DirMgr::create_unbootstrapped(
            self.config.directory.clone(),
            runtime.clone(),
            store,
            circuit.clone(),
        )
        .map_err(tor_error)?;
        let provider: Arc<dyn NetDirProvider> = directory.clone();
        let mut schedules = circuit
            .launch_background_tasks(runtime, &provider, state)
            .map_err(tor_error)?;
        schedules.extend(DirProvider::download_task_handle(&directory));
        schedules.extend(
            channel
                .launch_background_tasks(runtime, provider.clone())
                .map_err(tor_error)?,
        );
        let pool = Arc::new(HsCircPool::new(&circuit));
        schedules.extend(
            pool.launch_background_tasks(runtime, &provider)
                .map_err(tor_error)?,
        );
        let housekeeping = directory
            .events()
            .filter_map(|event| async move {
                if matches!(event, DirEvent::NewConsensus) {
                    Some(())
                } else {
                    None
                }
            })
            .boxed();
        let connector = tor_hsclient::HsClientConnector::new(
            runtime.clone(),
            pool.clone(),
            &self.config,
            housekeeping,
        )
        .map_err(tor_error)?;
        bootstrap::monitor(
            runtime,
            channel.bootstrap_events(),
            directory.bootstrap_events(),
            directory.clone(),
            self.readiness.clone(),
            self.terminal.clone(),
        )?;
        Ok(Arc::new(Managers {
            directory,
            connector,
            pool,
            _schedules: schedules,
            _channel: channel,
            _circuit: circuit,
            _guard: guard,
        }))
    }

    pub(super) fn terminal_failure(&self) -> bool {
        self.terminal.lock().map_or(true, |error| error.is_some())
    }

    fn state(&self) -> Result<FsStateMgr> {
        self.state
            .lock()
            .map_err(tor_error)?
            .clone()
            .ok_or_else(|| Error::Tor("Tor state is shut down".into()))
    }

    #[cfg(test)]
    pub(super) fn keymgr(&self) -> Result<&tor_keymgr::KeyMgr> {
        if self.terminal_failure() {
            return Err(Error::Tor("Tor engine has shut down".into()));
        }
        Ok(self.keymgr.as_ref())
    }

    pub(super) fn bootstrap_status(&self) -> bootstrap::Readiness {
        let mut status = self.readiness.borrow().clone();
        if self.terminal_failure() {
            status.terminal = true;
        }
        status
    }

    pub(super) fn bootstrap_events(&self) -> impl futures_util::Stream<Item = ()> + Send + 'static {
        futures_util::stream::unfold(self.readiness.subscribe(), |mut rx| async {
            rx.changed().await.ok()?;
            Some(((), rx))
        })
    }

    pub(super) async fn connect(
        &self,
        target: &str,
    ) -> Result<tor_proto::client::stream::DataStream> {
        let managers = self.managers()?;
        if !self.bootstrap_status().ready_for_traffic() {
            return Err(Error::Tor("Tor is not ready".into()));
        }
        onion::connect(
            &managers.connector,
            managers.directory.as_ref(),
            &self.keymgr,
            self.owner,
            target,
        )
        .await
    }

    pub(super) fn launch_onion_service(
        &self,
        config: tor_hsservice::OnionServiceConfig,
    ) -> Result<
        Option<(
            Arc<tor_hsservice::RunningOnionService>,
            impl futures_util::Stream<Item = tor_hsservice::RendRequest> + Send + 'static,
        )>,
    > {
        let managers = self.managers()?;
        onion::launch(
            self.runtime.clone(),
            managers.directory.clone(),
            managers.pool.clone(),
            self.keymgr.clone(),
            self.state_directory.clone(),
            Arc::new(tor_config_path::arti_client_base_resolver()),
            config,
        )
    }

    /// Stop runtime tasks and poison readiness on terminal failures. Scheduler
    /// `cancel()` is insufficient: detached manager tasks retain persistent state.
    pub(super) fn shutdown(&self) {
        if let Ok(mut terminal) = self.terminal.lock() {
            if terminal.is_none() {
                *terminal = Some("Tor engine shut down".into());
            }
        }
        self.readiness.send_replace(bootstrap::Readiness {
            terminal: true,
            ..Default::default()
        });
        self.tasks.shutdown();
        if let Ok(mut running) = self.running.lock() {
            running.take();
        }
        if let Ok(mut store) = self.store.lock() {
            store.take();
        }
        if let Ok(mut state) = self.state.lock() {
            state.take();
        }
        // Tasks release manager/state clones as Tokio polls their cancellation.
        // FsStateMgr owns the lock until the last clone is actually dropped.
    }
}

impl Drop for DirectTorEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Open the production keystore without tasks, bootstrap, or descriptor
/// publication. Used for persistent identity regression checks.
#[cfg(test)]
pub(super) fn open_offline_service(root: &Path) -> Result<tor_hsservice::OnionService> {
    let (directory, keymgr, _) = config::storage(root)?;
    let service = tor_hsservice::OnionServiceConfig::builder()
        .nickname("kryptos".parse().map_err(tor_error)?)
        .build()
        .map_err(tor_error)?;
    onion::open_service(keymgr, directory, service)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    fn identity_file(root: &Path) -> PathBuf {
        root.join("state/keystore/hss/kryptos/ks_hs_id.ed25519_expanded_private")
    }

    fn lock_probe(root: &Path) -> FsStateMgr {
        let (_, _, trust) = config::storage(root).unwrap();
        FsStateMgr::from_path_and_mistrust(root.join("state"), &trust).unwrap()
    }

    async fn wait_for_lock(probe: &FsStateMgr) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if probe.try_lock().unwrap().held() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Tor tasks must release their persistent state after cancellation");
    }

    #[test]
    fn direct_service_reopen_preserves_persisted_identity_and_bytes() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tor");
        let service = open_offline_service(root.as_path()).unwrap();
        let identity = service
            .generate_identity_key(tor_keymgr::KeystoreSelector::default())
            .unwrap();
        let bytes = std::fs::read(identity_file(root.as_path())).unwrap();
        drop(service);
        for _ in 0..2 {
            let reopened = open_offline_service(root.as_path()).unwrap();
            assert_eq!(reopened.onion_address(), Some(identity));
            assert_eq!(
                reopened
                    .generate_identity_key(tor_keymgr::KeystoreSelector::default())
                    .unwrap(),
                identity
            );
            assert_eq!(std::fs::read(identity_file(root.as_path())).unwrap(), bytes);
        }
    }

    #[tokio::test]
    async fn engine_restart_preserves_existing_identity_and_key_bytes() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tor");
        let original = open_offline_service(&root).unwrap();
        let identity = original
            .generate_identity_key(tor_keymgr::KeystoreSelector::default())
            .unwrap();
        let bytes = std::fs::read(identity_file(&root)).unwrap();
        drop(original);

        for _ in 0..2 {
            let engine = DirectTorEngine::new(&root, &TorSettings::default()).unwrap();
            let probe = lock_probe(&root);
            assert!(!probe.try_lock().unwrap().held());
            let reopened = open_offline_service(&root).unwrap();
            assert_eq!(reopened.onion_address(), Some(identity));
            assert_eq!(
                reopened
                    .generate_identity_key(tor_keymgr::KeystoreSelector::default())
                    .unwrap(),
                identity
            );
            drop(reopened);
            engine.shutdown();
            wait_for_lock(&probe).await;
            assert_eq!(std::fs::read(identity_file(&root)).unwrap(), bytes);
        }
    }

    #[test]
    fn corrupt_identity_is_rejected_without_overwriting_the_key() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tor");
        let service = open_offline_service(root.as_path()).unwrap();
        service
            .generate_identity_key(tor_keymgr::KeystoreSelector::default())
            .unwrap();
        drop(service);
        let damaged = b"invalid persisted OpenSSH identity\n";
        std::fs::write(identity_file(root.as_path()), damaged).unwrap();
        let reopened = open_offline_service(root.as_path()).unwrap();
        assert!(reopened
            .generate_identity_key(tor_keymgr::KeystoreSelector::default())
            .is_err());
        assert_eq!(
            std::fs::read(identity_file(root.as_path())).unwrap(),
            damaged
        );
    }

    #[tokio::test]
    async fn state_lock_collision_is_rejected_and_drop_releases_ownership() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tor");
        let settings = TorSettings::default();
        let engine = DirectTorEngine::new(root.as_path(), &settings).unwrap();
        let probe = lock_probe(root.as_path());
        assert!(!probe.try_lock().unwrap().held());
        let collision = DirectTorEngine::new(root.as_path(), &settings);
        assert!(matches!(collision, Err(Error::Tor(message)) if message.contains("locked")));
        assert!(!probe.try_lock().unwrap().held());
        drop(engine);
        wait_for_lock(&probe).await;
    }

    #[tokio::test]
    async fn corrupt_directory_startup_preserves_store_and_releases_state_lock() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tor");
        let probe = lock_probe(root.as_path());
        let cache_file = root.as_path().join("cache/dir.sqlite3");
        let damaged = b"invalid Tor directory database\n";
        std::fs::write(&cache_file, damaged).unwrap();
        assert!(DirectTorEngine::new(root.as_path(), &TorSettings::default()).is_err());
        assert_eq!(std::fs::read(&cache_file).unwrap(), damaged);
        wait_for_lock(&probe).await;
    }

    #[tokio::test]
    async fn manager_shutdown_cancels_tasks_and_releases_lock_with_engine_still_owned() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tor");
        let engine = DirectTorEngine::new(root.as_path(), &TorSettings::default()).unwrap();
        let probe = lock_probe(root.as_path());
        // Construct all manager tasks without bootstrapping or polling them;
        // shutdown must cancel tasks even before their first executor poll.
        let managers = engine.construct().unwrap();
        let directory = Arc::downgrade(&managers.directory);
        #[allow(clippy::used_underscore_binding)] // The retained manager is also a teardown probe.
        let circuit = Arc::downgrade(&managers._circuit);
        *engine.running.lock().unwrap() = Some(managers);
        assert!(!probe.try_lock().unwrap().held());
        engine.shutdown();
        assert!(!engine.bootstrap_status().ready_for_traffic());
        assert!(engine.running.lock().unwrap().is_none());
        wait_for_lock(&probe).await;
        assert!(directory.upgrade().is_none());
        assert!(circuit.upgrade().is_none());
        assert!(engine.bootstrap().await.is_err());
        assert!(engine.running.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn corrupt_guard_state_is_terminal_preserved_and_unlocked_after_cleanup() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("tor");
        let engine = DirectTorEngine::new(&root, &TorSettings::default()).unwrap();
        let probe = lock_probe(&root);
        let file = root.join("state/state/guards.json");
        let damaged = b"invalid guard state\n";
        std::fs::write(&file, damaged).unwrap();
        assert!(engine.bootstrap().await.is_err());
        assert!(engine.terminal_failure());
        assert!(engine.running.lock().unwrap().is_none());
        wait_for_lock(&probe).await;
        assert_eq!(std::fs::read(&file).unwrap(), damaged);
    }
}
