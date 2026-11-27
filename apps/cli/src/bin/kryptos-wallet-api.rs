//! Local authenticated wallet API process; standard output is protocol-only.

use std::path::PathBuf;

use clap::Parser;
use runtime::config::Network;
use kryptos_cli::wallet_api::{self, WalletApiOptions};

#[derive(Parser)]
#[command(
    name = "kryptos-wallet-api",
    version,
    about = "Authenticated wallet API over local stdin/stdout"
)]
struct Args {
    /// Existing wallet database; never created or restored by this service.
    #[arg(long)]
    wallet: PathBuf,
    /// Wallet and node network.
    #[arg(long, default_value = "main")]
    network: Network,
    /// Existing local-service token file, distinct from the node RPC token.
    #[arg(long)]
    token_file: PathBuf,
    /// Node Tor v3 onion control endpoint.
    #[arg(long)]
    rpc: String,
    /// Existing node RPC token file.
    #[arg(long)]
    rpc_token_file: PathBuf,
    /// Persistent Tor state directory for this client.
    #[arg(long)]
    datadir: Option<PathBuf>,
}

fn main() {
    let args = Args::parse();
    let options = WalletApiOptions {
        wallet: args.wallet,
        network: args.network,
        token_file: args.token_file,
        rpc: args.rpc,
        rpc_token_file: args.rpc_token_file,
        datadir: args.datadir,
    };
    let input = std::io::stdin();
    let output = std::io::stdout();
    if let Err(error) = wallet_api::serve(input.lock(), output.lock(), options) {
        eprintln!("wallet API stopped: {error}");
        std::process::exit(1);
    }
}
