//! Required/recommended Tor subprotocol enforcement for the direct engine.
//!
//! Adapted from Arti 0.48.0 `arti-client/src/{protostatus,lib,release_date}.rs`,
//! commit `7c038125baef924a4bf287429c192c5af606f79c` (The Tor Project, Inc. and
//! contributors), distributed upstream under `MIT OR Apache-2.0`.
//! This adaptation uses the MIT license:
//!
//! Copyright (c) The Tor Project, Inc. and contributors
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in
//! all copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
//! THE SOFTWARE.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tor_netdir::NetDirProvider;
use tor_netdoc::doc::netstatus::{ProtoStatuses, ProtocolSupportError};
use tor_protover::Protocols;

/// Midnight UTC 2026-11-04, the publication date of the pinned Arti 0.48.0.
///
/// This must track `arti-client/src/release_date.rs` when updating Arti, never
/// the application's build date: newer consensuses may deprecate this software.
const PUBLICATION_UNIX_SECONDS: u64 = 1_793_750_400;

/// A protocol failure is terminal for an engine, including subsequent retries.
#[derive(Clone, Debug, thiserror::Error)]
#[error("Tor protocol requirements reject this software: {0}")]
pub(super) struct ProtocolFailure(#[source] ProtocolSupportError);

/// Protocol state shared by the initial cached check and directory event loop.
///
/// Subscribe to provider events *before* the initial check, then check on every
/// `NewProtocolRecommendation`. This avoids losing an update during startup.
pub(super) struct ProtocolPolicy {
    supported: Protocols,
    last_evaluated: Option<Arc<ProtoStatuses>>,
    terminal: Option<ProtocolFailure>,
}

impl Default for ProtocolPolicy {
    fn default() -> Self {
        Self {
            supported: supported_protocols(),
            last_evaluated: None,
            terminal: None,
        }
    }
}

impl ProtocolPolicy {
    /// Check the latest authenticated recommendations, even before a complete
    /// directory is available. Only fatal failures are returned.
    pub(super) fn check_provider(
        &mut self,
        provider: &dyn NetDirProvider,
    ) -> Result<(), ProtocolFailure> {
        if let Some(fatal) = &self.terminal {
            return Err(fatal.clone());
        }
        if let Some((timestamp, status)) = provider.protocol_statuses() {
            self.check(timestamp, status)?;
        }
        Ok(())
    }

    fn check(
        &mut self,
        timestamp: SystemTime,
        status: Arc<ProtoStatuses>,
    ) -> Result<(), ProtocolFailure> {
        if let Some(fatal) = &self.terminal {
            return Err(fatal.clone());
        }
        if timestamp < publication_time() || self.last_evaluated.as_ref() == Some(&status) {
            return Ok(());
        }

        if let Err(error) = evaluate(timestamp, &status, &self.supported) {
            self.terminal = Some(error.clone());
            return Err(error);
        }
        self.last_evaluated = Some(status);
        Ok(())
    }
}

// A fixed 2026 date fits every supported platform; never substitute a build date.
#[allow(clippy::arithmetic_side_effects)]
fn publication_time() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(PUBLICATION_UNIX_SECONDS)
}

/// Use the same union as `arti-client::supported_protocols` with both onion
/// client and service features enabled, including upstream's torspec#319 fix.
fn supported_protocols() -> Protocols {
    use tor_protover::named::{HSDIR_V3, HSINTRO_RATELIM, HSINTRO_V3, HSREND_V3};

    let hs_workaround = [HSINTRO_V3, HSINTRO_RATELIM, HSREND_V3, HSDIR_V3]
        .into_iter()
        .collect();
    tor_proto::supported_client_protocols()
        .union(&tor_netdoc::supported_protocols())
        .union(&tor_dirmgr::supported_client_protocols())
        .union(&tor_hsservice::supported_hsservice_protocols())
        .union(&tor_hsclient::supported_hsclient_protocols())
        .union(&hs_workaround)
}

fn evaluate(
    timestamp: SystemTime,
    status: &ProtoStatuses,
    supported: &Protocols,
) -> Result<(), ProtocolFailure> {
    match status.client().check_protocols(supported) {
        Ok(()) => Ok(()),
        Err(ProtocolSupportError::MissingRecommended(missing)) => {
            let expected_missing = [tor_protover::named::FLOWCTRL_CC].into_iter().collect();
            if missing.difference(&expected_missing).is_empty() {
                tracing::debug!(%missing, "Recommended Tor protocols are expected to be unimplemented");
            } else {
                tracing::info!(%missing, ?timestamp,
                    "Recommended Tor protocols are missing; upgrade the pinned Tor engine");
            }
            Ok(())
        }
        Err(error) if error.should_shutdown() => {
            tracing::error!(%error, ?timestamp,
                "Required Tor protocols are missing; terminating the Tor engine");
            Err(ProtocolFailure(error))
        }
        Err(error) => {
            // The upstream enum is non-exhaustive. Future nonfatal statuses
            // should retain the upstream behavior rather than becoming fatal.
            tracing::warn!(%error, "Unexpected Tor protocol recommendation status");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recommendation(required: &str, recommended: &str) -> Arc<ProtoStatuses> {
        Arc::new(
            serde_json::from_value(serde_json::json!({
                "client": {"required": required, "recommended": recommended},
                "relay": {"required": "", "recommended": ""},
            }))
            .expect("valid protocol recommendation fixture"),
        )
    }

    #[test]
    fn supports_upstream_consensus_requirements_and_recommendations() {
        // These are the protocol sets tested by Arti 0.48.0 itself.
        let supported = supported_protocols();
        for protocol_list in [
            "Cons=2 Desc=2 Link=4 Microdesc=2 Relay=2",
            "Cons=2 Desc=2 DirCache=2 HSDir=2 HSIntro=4 HSRend=2 Link=4-5 Microdesc=2 Relay=2",
            "Cons=2 Desc=2 FlowCtrl=1 Link=4 Microdesc=2 Relay=2",
            "Cons=2 Desc=2 DirCache=2 FlowCtrl=1-2 HSDir=2 HSIntro=4 HSRend=2 Link=4-5 Microdesc=2 Relay=2-4",
        ] {
            let protocols: Protocols = protocol_list.parse().expect("valid fixture");
            assert!(protocols.difference(&supported).is_empty(), "{protocol_list}");
        }
    }

    #[test]
    fn missing_recommendation_is_nonfatal_and_updated_requirement_is_terminal() {
        let mut policy = ProtocolPolicy::default();
        // An invented protocol ensures the fixture remains unsupported even
        // if upstream adds more versions to the existing protocol sets.
        assert!(policy
            .check(publication_time(), recommendation("", "FutureKryptos=1"))
            .is_ok());
        assert!(policy
            .check(publication_time(), recommendation("FutureKryptos=1", ""))
            .is_err());
        // A later replacement consensus cannot silently restart an engine
        // that has already encountered a required-protocol failure.
        assert!(policy
            .check(
                publication_time() + Duration::from_secs(1),
                recommendation("", ""),
            )
            .is_err());
    }

    #[test]
    fn recommendations_before_upstream_publication_are_ignored() {
        let status = recommendation("FutureKryptos=1", "");
        let mut policy = ProtocolPolicy::default();
        assert!(policy
            .check(publication_time() - Duration::from_secs(1), status.clone())
            .is_ok());
        // Ignored statuses must not be deduplicated against a later, timely
        // consensus with the same requirement.
        assert!(policy.check(publication_time(), status).is_err());
    }

    #[test]
    fn repeated_status_is_deduplicated_but_consensus_changes_are_checked() {
        let status = recommendation("", "FutureKryptos=1");
        let mut policy = ProtocolPolicy::default();
        assert!(policy.check(publication_time(), status.clone()).is_ok());
        let last = policy.last_evaluated.clone().expect("status evaluated");
        assert!(policy.check(publication_time(), status).is_ok());
        assert!(Arc::ptr_eq(
            &last,
            policy
                .last_evaluated
                .as_ref()
                .expect("status still retained")
        ));
        assert!(policy
            .check(publication_time(), recommendation("FutureKryptos=1", ""))
            .is_err());
    }
}
