//! Wallet consumers use versioned requests and end public I/O before scanning.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crypto::keys::SpendingKey;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use runtime::api::ApiRequest;
use runtime::cli::sync_wallet;
use runtime::config::Config;
use runtime::node::spawn;
use runtime::rpc::{Connection, Control};
use wallet::wallet::Wallet;

struct VersionedOnly<'a> {
    connection: Connection,
    wallet: &'a Wallet,
    initial_scan: Option<u32>,
    methods: Vec<String>,
    closed: bool,
}

impl Control for VersionedOnly<'_> {
    async fn call(&mut self, line: &str) -> runtime::Result<String> {
        assert!(!self.closed, "no requests may follow session closure");
        assert_eq!(
            self.wallet.scanned_height().unwrap(),
            self.initial_scan,
            "private wallet scanning must wait until public I/O has ended"
        );
        let request: ApiRequest = serde_json::from_str(
            line.strip_prefix("api ")
                .expect("wallet must use API v1 exclusively"),
        )
        .unwrap();
        assert_eq!(request.version, 1);
        self.methods.push(request.method);
        self.connection.call(line).await
    }

    async fn close(&mut self) -> runtime::Result<()> {
        assert!(!self.closed, "download session must close once");
        assert_eq!(self.wallet.scanned_height().unwrap(), self.initial_scan);
        self.closed = true;
        self.connection.close().await
    }
}

#[tokio::test]
async fn full_and_light_wallet_consumers_use_v1_and_close_before_scanning() {
    let node = spawn(Config::test()).await.unwrap();
    let genesis = chain::genesis::genesis(&chain::params::ChainParams::test()).hash();
    let directory = tempfile::tempdir().unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(418);
    let key = SpendingKey::random(&mut rng);
    for light in [false, true] {
        let name = if light { "light.redb" } else { "full.redb" };
        let wallet = Wallet::create(
            directory.path().join(name),
            &key,
            genesis,
            b"consumer regression password",
            &mut rng,
        )
        .unwrap();
        let mut source = VersionedOnly {
            connection: Connection::Embedded(node.events()),
            initial_scan: wallet.scanned_height().unwrap(),
            wallet: &wallet,
            methods: Vec::new(),
            closed: false,
        };
        assert_eq!(sync_wallet(&mut source, &wallet, light).await.unwrap(), 0);
        assert!(source.closed);
        assert!(source.methods.iter().any(|method| method == "status"));
        let download = if light { "compact_range" } else { "block" };
        assert!(source.methods.iter().any(|method| method == download));
        assert_eq!(wallet.next_height().unwrap(), 1);
        assert_eq!(wallet.balance().unwrap(), 0);

        // The already-synchronized branch must propagate close through the
        // borrowed typed client as well, without requesting block bytes.
        let mut current = VersionedOnly {
            connection: Connection::Embedded(node.events()),
            initial_scan: wallet.scanned_height().unwrap(),
            wallet: &wallet,
            methods: Vec::new(),
            closed: false,
        };
        assert_eq!(sync_wallet(&mut current, &wallet, light).await.unwrap(), 0);
        assert!(current.closed);
        assert!(!current
            .methods
            .iter()
            .any(|method| method == "block" || method == "compact_range"));
    }
    node.shutdown().await;
}
