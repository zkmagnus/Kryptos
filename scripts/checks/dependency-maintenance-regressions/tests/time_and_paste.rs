//! Regression vectors for the Arti configuration and proc-macro replacements.

use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Deserialize, PartialEq, Serialize)]
struct SavedState {
    #[serde(with = "humantime_serde")]
    retry: Duration,
    #[serde(with = "humantime_serde")]
    published: SystemTime,
    #[serde(with = "humantime_serde")]
    optional_retry: Option<Duration>,
}

#[test]
fn legacy_arti_serde_bytes_survive_reopen() {
    let bytes = r#"{"retry":"1day 2h 3m 4s 5ms 6us 7ns","published":"2026-12-01T00:00:00.000000001Z","optional_retry":"12h"}"#;
    let state: SavedState = serde_json::from_str(bytes).expect("historical stored state");
    assert_eq!(state.retry, Duration::new(93_784, 5_006_007));
    assert_eq!(
        state.published,
        UNIX_EPOCH + Duration::new(1_796_083_200, 1)
    );
    assert_eq!(state.optional_retry, Some(Duration::from_secs(43_200)));
    let stored = serde_json::to_string(&state).expect("serialize state");
    assert_eq!(stored, bytes);
    for _ in 0..2 {
        let reopened: SavedState = serde_json::from_str(&stored).expect("reopen state");
        assert_eq!(reopened, state);
        assert_eq!(serde_json::to_string(&reopened).unwrap(), bytes);
    }
}

#[test]
fn human_configuration_and_invalid_input_remain_distinct() {
    let state: SavedState = serde_json::from_str(
        r#"{"retry":"1 hour 30 min","published":"2026-12-01 00:00:00","optional_retry":null}"#,
    )
    .expect("human-written Arti configuration");
    assert_eq!(state.retry, Duration::from_secs(5_400));
    assert_eq!(
        state.published,
        UNIX_EPOCH + Duration::from_secs(1_796_083_200)
    );
    assert_eq!(state.optional_retry, None);
    for invalid in [
        r#"{"retry":"-1s","published":"2026-12-01T00:00:00Z","optional_retry":null}"#,
        r#"{"retry":"1fortnight","published":"2026-12-01T00:00:00Z","optional_retry":null}"#,
        r#"{"retry":"1s","published":"2026-02-30T00:00:00Z","optional_retry":null}"#,
        r#"{"retry":"1s","published":"2026-12-01T00:00:00Zjunk","optional_retry":null}"#,
    ] {
        assert!(serde_json::from_str::<SavedState>(invalid).is_err());
    }
}

paste::paste! {
    /// Token concatenation and case conversion used by Tor's generated APIs.
    struct [<Tor Macro :camel Identity>];
    impl [<Tor Macro :camel Identity>] {
        fn [<STATE:lower _ VERSION:lower>]() -> u8 { 7 }
    }
    const [<arti:upper _ state:upper>]: &str = stringify!([<disk _ key>]);
}

#[test]
fn generated_tor_identifiers_keep_their_spelling() {
    assert_eq!(TorMacroIdentity::state_version(), 7);
    assert_eq!(ARTI_STATE, "disk_key");
}
