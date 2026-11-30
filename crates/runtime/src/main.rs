//! The `kryptos` binary.

use clap::Parser;
use runtime::cli::{Cli, Command};

fn main() {
    if let Err(error) = execute(Cli::parse()) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn execute(cli: Cli) -> runtime::Result<()> {
    match cli.command {
        // The stdio service owns its executor and writes protocol frames only.
        Command::WalletApi(options) => runtime::wallet_api::serve_stdio(options),
        command => tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(runtime::cli::run(Cli { command })),
    }
}
