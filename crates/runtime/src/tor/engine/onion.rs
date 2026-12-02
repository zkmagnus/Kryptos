//! Onion-only streams and the service launch boundary.
//!
//! The descriptor-key lookup, isolation composition, and BEGIN policy below
//! adapt `arti-client` 0.48.0 `src/client.rs` (`connect_with_prefs`, `isolation`,
//! and `launch_onion_service`), upstream revision
//! 7c038125baef924a4bf287429c192c5af606f79c.
//!
//! Copyright The Tor Project, Inc. and Arti contributors.
//! SPDX-License-Identifier: MIT OR Apache-2.0
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in all
//! copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! SOFTWARE.

use std::sync::Arc;

use futures_util::Stream;
use p2p::address::NetAddr;
use p2p::{Error, Result};
use tor_circmgr::hspool::HsCircPool;
use tor_circmgr::isolation::StreamIsolation;
use tor_circmgr::{ClientOnionServiceDataTunnel, IsolationToken};
use tor_config_path::CfgPathResolver;
use tor_hsclient::{HsClientConnector, HsClientDescEncKeypairSpecifier, HsClientSecretKeysBuilder};
use tor_hscrypto::pk::{HsClientDescEncKeypair, HsId};
use tor_hsservice::{OnionService, OnionServiceConfig, RendRequest, RunningOnionService};
use tor_keymgr::KeyMgr;
use tor_netdir::{NetDirProvider, Timeliness};
use tor_persist::state_dir::StateDirectory;
use tor_proto::client::stream::{DataStream, StreamParameters};
use tor_rtcompat::Runtime;

fn tor_error(error: impl std::fmt::Display) -> Error {
    Error::Tor(error.to_string())
}

/// Combine the engine's owner token with a new token for this dial. The
/// connector's circuit cache can never reuse a tunnel for another dial.
fn dial_isolation(owner: IsolationToken) -> Result<StreamIsolation> {
    StreamIsolation::builder()
        .owner_token(owner)
        .stream_isolation(Box::new(IsolationToken::new()))
        .build()
        .map_err(tor_error)
}

/// Open an onion stream. The network supervisor owns the deadline and cancels
/// this future if current channel/directory readiness is lost.
pub(super) async fn connect<R: Runtime>(
    connector: &HsClientConnector<R>,
    directory: &dyn NetDirProvider,
    keymgr: &KeyMgr,
    owner: IsolationToken,
    target: &str,
) -> Result<DataStream> {
    // Parse before requesting directory data or starting any connector work.
    // No clearnet target, resolver, exit tunnel, or local DNS path exists here.
    let (address, port) = NetAddr::parse_endpoint(target)?;
    let NetAddr::TorV3(public_key) = address;
    let hsid = HsId::from(public_key);
    let netdir = directory.netdir(Timeliness::Timely).map_err(tor_error)?;

    let mut keys = HsClientSecretKeysBuilder::default();
    let specifier = HsClientDescEncKeypairSpecifier::new(hsid);
    if let Some(key) = keymgr
        .get::<HsClientDescEncKeypair>(&specifier)
        .map_err(tor_error)?
    {
        keys.ks_hsc_desc_enc(key);
    }
    let keys = keys.build().map_err(tor_error)?;
    // Keep the specialized onion data tunnel: a generic/exit tunnel must never
    // enter this path, even though its begin_stream method has the same shape.
    let tunnel: Arc<ClientOnionServiceDataTunnel> = connector
        .get_or_launch_tunnel(&netdir, hsid, keys, dial_isolation(owner)?)
        .await
        .map_err(tor_error)?;

    let mut parameters = StreamParameters::new();
    parameters
        .suppress_hostname()
        .suppress_begin_flags()
        .optimistic(false);
    tunnel
        .begin_stream(&address.to_string(), port, Some(parameters))
        .await
        .map_err(tor_error)
}

/// Launch using the same state directory and key manager used by the engine
/// and TLS signer. The caller retains both the service and rendezvous listener.
pub(super) fn launch<R: Runtime>(
    runtime: R,
    directory: Arc<dyn NetDirProvider>,
    pool: Arc<HsCircPool<R>>,
    keymgr: Arc<KeyMgr>,
    state_dir: StateDirectory,
    resolver: Arc<CfgPathResolver>,
    config: OnionServiceConfig,
) -> Result<
    Option<(
        Arc<RunningOnionService>,
        impl Stream<Item = RendRequest> + Send + 'static,
    )>,
> {
    // Match the façade: a disabled configuration does not generate a key.
    if !config.enabled() {
        return Ok(None);
    }
    open_service(keymgr, state_dir, config)?
        .launch(runtime, directory, pool, resolver)
        .map_err(tor_error)
}

/// Open an inert service without launching tasks or generating an identity.
/// Offline identity checks can use upstream `generate_identity_key` with the
/// same `KeyMgr` and state directory that the running engine will use.
pub(super) fn open_service(
    keymgr: Arc<KeyMgr>,
    state_dir: StateDirectory,
    config: OnionServiceConfig,
) -> Result<OnionService> {
    OnionService::builder()
        .config(config)
        .keymgr(keymgr)
        .state_dir(state_dir)
        .build()
        .map_err(tor_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::SystemTime;
    use tor_circmgr::isolation::Isolation;
    use tor_netdir::{params::NetParameters, DirEvent, NetDir};

    struct DefaultParameters(NetParameters);

    impl AsRef<NetParameters> for DefaultParameters {
        fn as_ref(&self) -> &NetParameters {
            &self.0
        }
    }

    /// An unavailable directory, with every query observed. In particular,
    /// fallback to Unchecked material or waiting for a future directory would
    /// change the immediate rejection contract of the outgoing onion path.
    struct UnavailableDirectory {
        failure: tor_netdir::Error,
        queries: Mutex<Vec<Timeliness>>,
        subscriptions: AtomicUsize,
        parameter_queries: AtomicUsize,
    }

    impl NetDirProvider for UnavailableDirectory {
        fn netdir(&self, timeliness: Timeliness) -> tor_netdir::Result<Arc<NetDir>> {
            self.queries.lock().unwrap().push(timeliness);
            Err(self.failure.clone())
        }

        fn events(&self) -> futures_util::stream::BoxStream<'static, DirEvent> {
            self.subscriptions.fetch_add(1, Ordering::Relaxed);
            Box::pin(futures_util::stream::pending())
        }

        fn params(&self) -> Arc<dyn AsRef<NetParameters>> {
            self.parameter_queries.fetch_add(1, Ordering::Relaxed);
            Arc::new(DefaultParameters(NetParameters::default()))
        }

        fn protocol_statuses(
            &self,
        ) -> Option<(SystemTime, Arc<tor_netdoc::doc::netstatus::ProtoStatuses>)> {
            None
        }
    }

    #[tokio::test]
    async fn unavailable_directory_rejects_dial_before_connector_work() {
        let root = tempfile::tempdir().unwrap();
        let engine = super::super::DirectTorEngine::new(
            &root.path().join("tor"),
            &super::super::TorSettings::default(),
        )
        .unwrap();
        // Construct the real connector, pools, and managers, but never request
        // bootstrap. The dial must fail on its first poll, before asking the
        // connector to obtain a descriptor or construct an onion tunnel.
        let managers = engine.construct().unwrap();
        for failure in [tor_netdir::Error::DirExpired, tor_netdir::Error::NoInfo] {
            let expected = failure.to_string();
            let directory = UnavailableDirectory {
                failure,
                queries: Mutex::new(Vec::new()),
                subscriptions: AtomicUsize::new(0),
                parameter_queries: AtomicUsize::new(0),
            };
            let target = NetAddr::TorV3([7; 32]).endpoint(19000);
            let error = connect(
                &managers.connector,
                &directory,
                engine.keymgr().unwrap(),
                engine.owner,
                &target,
            )
            .now_or_never()
            .expect("unavailable directory must reject without waiting for network work")
            .expect_err("unavailable directory cannot produce an onion stream");
            assert!(matches!(error, Error::Tor(message) if message == expected));
            assert_eq!(*directory.queries.lock().unwrap(), [Timeliness::Timely]);
            assert_eq!(directory.subscriptions.load(Ordering::Relaxed), 0);
            assert_eq!(directory.parameter_queries.load(Ordering::Relaxed), 0);
        }
        drop(managers);
        engine.shutdown();
    }

    #[test]
    fn dial_isolation_prevents_reuse_within_and_between_engines() {
        let owner = IsolationToken::new();
        let first = dial_isolation(owner).unwrap();
        let second = dial_isolation(owner).unwrap();
        let other_engine = dial_isolation(IsolationToken::new()).unwrap();
        assert!(first.compatible(&first.clone()));
        assert!(!first.compatible(&second));
        assert!(!first.compatible(&other_engine));
        assert!(first.join(&second).is_none());
        assert!(first.join(&other_engine).is_none());
    }

    #[test]
    fn endpoint_policy_requires_a_valid_v3_onion_and_virtual_port() {
        for target in [
            "example.com:443",
            "127.0.0.1:19000",
            "[::1]:19000",
            "abcdefghijklmnop.onion:80",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:80",
        ] {
            assert!(NetAddr::parse_endpoint(target).is_err(), "{target}");
        }
        let address = NetAddr::TorV3([7; 32]);
        assert_eq!(
            NetAddr::parse_endpoint(&address.endpoint(19000)).unwrap(),
            (address, 19000)
        );
        assert!(NetAddr::parse_endpoint(&address.endpoint(0)).is_err());
        assert!(NetAddr::parse_endpoint(&format!("{address}:65536")).is_err());
    }
}
