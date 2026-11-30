//! The main executable must preserve the wallet service's private stdio protocol.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use crypto::keys::SpendingKey;
use runtime::api::ApiReply;
use runtime::config::Network;
use runtime::rpc::Token;
use wallet::wallet::Wallet;

fn session(directory: &Path, node_token: &Path, input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kryptos"))
        .arg("wallet-api")
        .arg("--network")
        .arg("test")
        .arg("--wallet")
        .arg(directory.join("wallet.redb"))
        .arg("--token-file")
        .arg(directory.join("wallet.token"))
        .arg("--rpc")
        .arg(p2p::address::NetAddr::TorV3([44; 32]).endpoint(1))
        .arg("--rpc-token-file")
        .arg(node_token)
        .arg("--datadir")
        .arg(directory.join("client-state"))
        .current_dir(directory)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(input.as_bytes()).unwrap();
    drop(pipe);
    child.wait_with_output().unwrap()
}

#[test]
fn main_binary_serves_auth_unlock_and_json_without_terminal_output_or_nested_runtime() {
    let directory = tempfile::tempdir().unwrap();
    let genesis = chain::genesis::genesis(&Network::Testnet.params()).hash();
    let wallet = Wallet::create(
        directory.path().join("wallet.redb"),
        &SpendingKey::from_bytes([67; 32]),
        genesis,
        b"wallet subprocess password",
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let expected = wallet
        .current_receive_address()
        .unwrap()
        .unwrap()
        .1
        .encode(Network::Testnet.address_network());
    drop(wallet);
    let wallet_token = directory.path().join("wallet.token");
    let node_token = directory.path().join("node.token");
    Token::new("wallet-subprocess-token")
        .unwrap()
        .write_to(&wallet_token)
        .unwrap();
    Token::new("node-subprocess-token")
        .unwrap()
        .write_to(&node_token)
        .unwrap();
    let input = r#"api {"version":1,"id":1,"method":"address"}
auth wallet-subprocess-token
api {"version":1,"id":2,"method":"address"}
unlock "wallet subprocess password"
api {"version":1,"id":3,"method":"address"}
api {"version":1,"id":4,"method":"operations"}
"#;
    let output = session(directory.path(), &node_token, input);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        6,
        "stdout must contain exactly one protocol reply per request"
    );
    assert_eq!(
        &lines[..4],
        &["err unauthorized", "ok", "err wallet is locked", "ok"]
    );
    let address: ApiReply = serde_json::from_str(lines[4].strip_prefix("ok ").unwrap()).unwrap();
    assert_eq!(address.id, 3);
    assert_eq!(address.result.unwrap()["address"], expected);
    let operations: ApiReply = serde_json::from_str(lines[5].strip_prefix("ok ").unwrap()).unwrap();
    assert_eq!(operations.id, 4);
    assert_eq!(
        operations.result.unwrap()["operations"],
        serde_json::json!([])
    );
    for secret in [
        "wallet-subprocess-token",
        "node-subprocess-token",
        "wallet subprocess password",
    ] {
        assert!(!stdout.contains(secret));
    }
    assert!(
        !directory.path().join("client-state").exists(),
        "local wallet methods never start a Tor client"
    );

    let rejected = session(directory.path(), &wallet_token, "");
    assert!(!rejected.status.success());
    assert!(rejected.stdout.is_empty());
    let error = String::from_utf8(rejected.stderr).unwrap();
    assert!(error.contains("different tokens"));
    assert!(!error.contains("wallet-subprocess-token"));
}
