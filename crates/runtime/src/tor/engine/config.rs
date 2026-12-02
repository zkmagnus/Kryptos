//! Pinned lower-level Tor manager defaults and Kryptos policy.
//!
//! Audited against `arti-client/src/config.rs`; each upstream manager keeps its
//! own defaults. No bridge, exit prediction, proxy, or network override is set.

use std::path::Path;

use p2p::Result;
use tor_circmgr::{CircuitTiming, PathConfig, PreemptiveCircuitConfig};
use tor_dircommon::{
    config::{DirTolerance, DownloadScheduleConfig, NetworkConfig},
    fallback::FallbackList,
};
use tor_guardmgr::{bridge::BridgeConfig, VanguardConfig};

use super::{tor_error, TorSettings};

pub(super) struct EngineConfig {
    pub(super) directory: tor_dirmgr::DirMgrConfig,
    pub(super) timing: CircuitTiming,
    pub(super) path: PathConfig,
    pub(super) prediction: PreemptiveCircuitConfig,
    pub(super) vanguards: VanguardConfig,
}

impl EngineConfig {
    pub(super) fn new(
        root: &Path,
        settings: &TorSettings,
        trust: fs_mistrust::Mistrust,
    ) -> Result<Self> {
        let mut timing = CircuitTiming::builder();
        timing
            .request_timeout(settings.circuit_request_timeout)
            .request_max_retries(settings.circuit_request_attempts)
            .hs_intro_rend_attempts(settings.intro_rendezvous_attempts)
            .max_dirtiness(settings.max_circuit_dirtiness)
            .disused_circuit_timeout(settings.disused_circuit_timeout);
        let mut schedule = DownloadScheduleConfig::builder();
        schedule
            .retry_bootstrap()
            .initial_delay(settings.retry_initial);
        let mut prediction = PreemptiveCircuitConfig::builder();
        prediction.disable_at_threshold(0);
        let mut vanguards = VanguardConfig::builder();
        vanguards.mode(tor_config::ExplicitOrAuto::Explicit(
            tor_guardmgr::VanguardMode::Full,
        ));
        Ok(Self {
            directory: tor_dirmgr::DirMgrConfig {
                cache_dir: root.join("cache"),
                cache_trust: trust,
                network: NetworkConfig::default(),
                schedule: schedule.build().map_err(tor_error)?,
                tolerance: DirTolerance::default(),
                override_net_params: tor_netdoc::doc::netstatus::NetParams::default(),
                extensions: tor_dirmgr::config::DirMgrExtensions::default(),
            },
            timing: timing.build().map_err(tor_error)?,
            path: PathConfig::default(),
            prediction: prediction.build().map_err(tor_error)?,
            vanguards: vanguards.build().map_err(tor_error)?,
        })
    }
}

impl AsRef<FallbackList> for EngineConfig {
    fn as_ref(&self) -> &FallbackList {
        self.directory.network.fallback_caches()
    }
}
impl AsRef<[BridgeConfig]> for EngineConfig {
    fn as_ref(&self) -> &[BridgeConfig] {
        &[]
    }
}
impl AsRef<CircuitTiming> for EngineConfig {
    fn as_ref(&self) -> &CircuitTiming {
        &self.timing
    }
}
impl AsRef<PathConfig> for EngineConfig {
    fn as_ref(&self) -> &PathConfig {
        &self.path
    }
}
impl AsRef<PreemptiveCircuitConfig> for EngineConfig {
    fn as_ref(&self) -> &PreemptiveCircuitConfig {
        &self.prediction
    }
}
impl AsRef<VanguardConfig> for EngineConfig {
    fn as_ref(&self) -> &VanguardConfig {
        &self.vanguards
    }
}
impl tor_guardmgr::GuardMgrConfig for EngineConfig {
    fn bridges_enabled(&self) -> bool {
        false
    }
}
impl tor_circmgr::CircMgrConfig for EngineConfig {}
impl tor_hsclient::HsClientConnectorConfig for EngineConfig {}

/// Native keystore shared by TLS signing and onion service, with the original
/// state/keystore layout and strict permissions independent of the environment.
pub(super) fn storage(
    root: &Path,
) -> Result<(
    tor_persist::state_dir::StateDirectory,
    std::sync::Arc<tor_keymgr::KeyMgr>,
    fs_mistrust::Mistrust,
)> {
    let mut trust = fs_mistrust::Mistrust::builder();
    trust.ignore_environment();
    let trust = trust.build().map_err(tor_error)?;
    trust.make_directory(root).map_err(tor_error)?;
    let state = root.join("state");
    trust.make_directory(&state).map_err(tor_error)?;
    trust
        .make_directory(root.join("cache"))
        .map_err(tor_error)?;
    let directory =
        tor_persist::state_dir::StateDirectory::new(&state, &trust).map_err(tor_error)?;
    let store =
        tor_keymgr::ArtiNativeKeystore::from_path_and_mistrust(state.join("keystore"), &trust)
            .map_err(tor_error)?;
    let keymgr = tor_keymgr::KeyMgrBuilder::default()
        .primary_store(Box::new(store))
        .build()
        .map_err(tor_error)?;
    Ok((directory, std::sync::Arc::new(keymgr), trust))
}

/// Equivalent to the façade's private `util::running_as_setuid`, using the
/// safe wrappers already used by fs-mistrust. Includes saved IDs where the
/// upstream platform supports them. See engine/policy.rs for upstream license.
pub(super) fn check_privileges() -> Result<()> {
    #[cfg(any(
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "l4re",
        target_os = "android",
        target_os = "emscripten",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd"
    ))]
    let elevated = {
        let (real, effective, saved) = pwd_grp::getresuid();
        let (real_gid, effective_gid, saved_gid) = pwd_grp::getresgid();
        real != effective || real != saved || real_gid != effective_gid || real_gid != saved_gid
    };
    #[cfg(all(
        unix,
        not(any(
            target_os = "fuchsia",
            target_os = "linux",
            target_os = "l4re",
            target_os = "android",
            target_os = "emscripten",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd"
        ))
    ))]
    let elevated =
        pwd_grp::getuid() != pwd_grp::geteuid() || pwd_grp::getgid() != pwd_grp::getegid();
    #[cfg(not(unix))]
    let elevated = false;
    if elevated {
        return Err(p2p::Error::Tor(
            "Tor does not support a setuid or setgid context".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::time::Duration;
    use tor_guardmgr::GuardMgrConfig;

    fn engine_config(root: &Path, settings: &TorSettings) -> EngineConfig {
        let mut trust = fs_mistrust::Mistrust::builder();
        trust.ignore_environment();
        EngineConfig::new(root, settings, trust.build().unwrap()).unwrap()
    }

    fn assert_upstream_policy(config: &EngineConfig) {
        assert_eq!(config.path, PathConfig::default());
        assert_eq!(config.directory.network, NetworkConfig::default());
        assert_eq!(config.directory.tolerance, DirTolerance::default());
        assert!(config.directory.override_net_params.iter().next().is_none());
        assert_eq!(
            <EngineConfig as AsRef<FallbackList>>::as_ref(config),
            NetworkConfig::default().fallback_caches(),
        );
        assert!(<EngineConfig as AsRef<[BridgeConfig]>>::as_ref(config).is_empty());
        assert!(!config.bridges_enabled());

        let mut prediction = PreemptiveCircuitConfig::builder();
        prediction.disable_at_threshold(0);
        assert_eq!(config.prediction, prediction.build().unwrap());
        let mut vanguards = VanguardConfig::builder();
        vanguards.mode(tor_config::ExplicitOrAuto::Explicit(
            tor_guardmgr::VanguardMode::Full,
        ));
        assert_eq!(config.vanguards, vanguards.build().unwrap());
    }

    #[test]
    fn effective_defaults_preserve_upstream_policy_and_onion_only_overrides() {
        let datadir = tempfile::tempdir().unwrap();
        let root = datadir.path().join("tor");
        let config = engine_config(&root, &TorSettings::default());
        assert_upstream_policy(&config);
        assert_eq!(config.directory.cache_dir, root.join("cache"));

        // Pin Kryptos defaults independently of the settings-to-manager mapping.
        let mut timing = CircuitTiming::builder();
        timing
            .request_timeout(Duration::from_secs(60))
            .request_max_retries(8)
            .hs_intro_rend_attempts(3)
            .max_dirtiness(Duration::from_secs(600))
            .disused_circuit_timeout(Duration::from_secs(3600));
        assert_eq!(config.timing, timing.build().unwrap());
        let mut schedule = DownloadScheduleConfig::builder();
        schedule
            .retry_bootstrap()
            .initial_delay(Duration::from_secs(60));
        assert_eq!(config.directory.schedule, schedule.build().unwrap());
    }

    #[test]
    fn explicit_tor_settings_change_only_timing_and_bootstrap_schedule() {
        let datadir = tempfile::tempdir().unwrap();
        let root = datadir.path().join("Tor data with spaces");
        let defaults = TorSettings::default();
        let settings = TorSettings {
            connect_timeout: Duration::from_secs(97),
            circuit_request_timeout: Duration::from_secs(41),
            circuit_request_attempts: 5,
            intro_rendezvous_attempts: 7,
            max_circuit_dirtiness: Duration::from_secs(271),
            disused_circuit_timeout: Duration::from_secs(953),
            retry_initial: Duration::from_secs(17),
            ..defaults.clone()
        };
        settings.validate().unwrap();
        let config = engine_config(&root, &settings);
        assert_upstream_policy(&config);

        let mut timing = CircuitTiming::builder();
        timing
            .request_timeout(Duration::from_secs(41))
            .request_max_retries(5)
            .hs_intro_rend_attempts(7)
            .max_dirtiness(Duration::from_secs(271))
            .disused_circuit_timeout(Duration::from_secs(953));
        assert_eq!(config.timing, timing.build().unwrap());
        let mut schedule = DownloadScheduleConfig::builder();
        schedule
            .retry_bootstrap()
            .initial_delay(Duration::from_secs(17));
        assert_eq!(config.directory.schedule, schedule.build().unwrap());

        let unchanged = engine_config(&root, &defaults);
        assert_ne!(config.timing, unchanged.timing);
        assert_ne!(config.directory.schedule, unchanged.directory.schedule);
        assert_eq!(config.path, unchanged.path);
        assert_eq!(config.prediction, unchanged.prediction);
        assert_eq!(config.vanguards, unchanged.vanguards);
        assert_eq!(
            config.directory.cache_trust,
            unchanged.directory.cache_trust
        );
        assert_eq!(config.directory.cache_dir, root.join("cache"));
    }

    #[test]
    fn default_memory_quota_remains_automatic_and_enabled() {
        let default = tor_memquota::Config::builder().build().unwrap();
        let mut automatic = tor_memquota::Config::builder();
        automatic
            .max(tor_config::ExplicitOrAuto::<usize>::Auto)
            .low_water(tor_config::ExplicitOrAuto::<usize>::Auto);
        assert_eq!(default, automatic.build().unwrap());
        let mut disabled = tor_memquota::Config::builder();
        disabled.max(usize::MAX);
        assert_ne!(default, disabled.build().unwrap());
    }

    #[test]
    fn persistent_storage_uses_the_existing_state_and_keystore_layout() {
        let datadir = tempfile::tempdir().unwrap();
        let root = datadir.path().join("tor");
        let (directory, keymgr, trust) = storage(&root).unwrap();
        let config = EngineConfig::new(&root, &TorSettings::default(), trust).unwrap();
        assert_upstream_policy(&config);
        assert_eq!(config.directory.cache_dir, root.join("cache"));
        assert!(root.join("state/keystore").is_dir());
        assert!(root.join("cache").is_dir());
        assert!(keymgr.list().unwrap().is_empty());

        // Exercise the actual StateDirectory without generating an identity.
        let nickname: tor_persist::hsnickname::HsNickname = "kryptos".parse().unwrap();
        let instance = directory.acquire_instance(&nickname).unwrap();
        let mut marker = instance.storage_handle::<u32>("layout-check").unwrap();
        marker.store(&42).unwrap();
        let persisted = root.join("state/hss/kryptos/layout-check.json");
        assert_eq!(
            serde_json::from_slice::<u32>(&std::fs::read(persisted).unwrap()).unwrap(),
            42
        );
        assert!(keymgr.list().unwrap().is_empty());
    }
}
