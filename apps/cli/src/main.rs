//! The `kryptos` binary.

use clap::Parser;

#[tokio::main]
async fn main() {
    let cli = kryptos_cli::cli::Cli::parse();
    if let Err(error) = kryptos_cli::cli::run(cli).await {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
