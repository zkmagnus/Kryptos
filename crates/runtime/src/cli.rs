//! The `Kryptos` command line.

use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use chain::genesis::genesis;
use circuit::proof::ProvingKey;
use clap::{Parser, Subcommand};
use crypto::encoding::{from_hex, to_hex};
use crypto::keys::{FullViewingKey, SpendingKey, FULL_VIEWING_KEY_LEN};
use protocol::address::KryptosAddress;
use protocol::amount::RawCoin;
use protocol::block::{Block, BlockHash, BlockHeader};
use protocol::bytes::Encodable;
use protocol::compact::CompactBlock;
use protocol::consensus::{next_height, BranchId};
use protocol::transaction::Transaction;
use serde::{Deserialize, Serialize};
use storage::store::Store;
use wallet::keys::WalletKeys;
use wallet::operations::{Operation, OperationStatus};
use wallet::seed::SeedPhrase;
use wallet::spend::{build_payment_with_options, prepare_payment_operation, Payment};
use wallet::wallet::Wallet;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{Config, Network};
use crate::node::TxStatus;
use crate::paths;
use crate::rpc::api::ApiClient;
use crate::rpc::{Client, Control, Endpoint, Token, TOKEN_FILE};
use crate::shutdown::Shutdown;
use crate::tor::TorConfig;
use crate::{Error, Result};

/// Environment variable that supplies the control socket token.
const TOKEN_ENV: &str = "RPC_TOKEN";
/// Environment variable that supplies a seed phrase to restore from.
const PHRASE_ENV: &str = "SEED_PHRASE";

/// The node daemon and wallet tools.
#[derive(Parser, Debug)]
#[command(name = "Kryptos", version)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// Wallet file used by a wallet command.
#[derive(clap::Args, Debug)]
pub struct WalletArgs {
    /// Wallet file.
    #[arg(long)]
    pub wallet: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ViewKeyBundle {
    format: String,
    version: u32,
    encoding: String,
    genesis: String,
    full_viewing_key: String,
    address_end: u64,
    current_receive_index: Option<u64>,
}

impl Drop for ViewKeyBundle {
    fn drop(&mut self) {
        self.full_viewing_key.zeroize();
    }
}

/// How a command reaches a node's control socket.
#[derive(clap::Args, Debug)]
pub struct RpcArgs {
    /// Node onion control service, as `<v3 hostname>.onion:port`.
    #[arg(long)]
    pub rpc: String,
    /// Directory for this client's persistent embedded Tor state.
    #[arg(long)]
    pub datadir: Option<PathBuf>,
    /// The node's token; also read from `RPC_TOKEN`.
    #[arg(long, env = TOKEN_ENV, conflicts_with = "rpc_token_file", hide_env_values = true)]
    pub rpc_token: Option<String>,
    /// File holding the node's token, such as `rpc.token` in its data
    /// directory.
    #[arg(long)]
    pub rpc_token_file: Option<PathBuf>,
}

impl RpcArgs {
    /// The token from the flag, the environment or the file.
    ///
    /// # Errors
    /// Returns [`Error::Argument`] when none was given.
    pub fn token(&self) -> Result<Token> {
        match (&self.rpc_token, &self.rpc_token_file) {
            (Some(text), _) => Token::new(text),
            (None, Some(path)) => Token::from_file(path),
            (None, None) => Err(Error::Argument(format!(
                "pass --rpc-token, --rpc-token-file or set {TOKEN_ENV}"
            ))),
        }
    }

    /// The endpoint these arguments describe.
    ///
    /// # Errors
    /// See [`Self::token`].
    pub async fn endpoint(&self) -> Result<Endpoint> {
        p2p::address::NetAddr::parse_endpoint(&self.rpc)?;
        let token = self.token()?;
        let directory = self.datadir.clone().map_or_else(
            || paths::user_data_dir().map(|path| path.join("rpc-client")),
            Ok,
        )?;
        let (network, _incoming) = crate::tor::TorNetwork::start(&directory, false, &[])?;
        network.wait_ready().await?;
        let endpoint = Endpoint {
            addr: self.rpc.clone(),
            token,
            network,
        };
        endpoint.validate()?;
        Ok(endpoint)
    }

    /// Connects and authenticates.
    ///
    /// # Errors
    /// Fails without a token, if the socket is unreachable, or with
    /// [`Error::Unauthorized`].
    pub async fn connect(&self) -> Result<Client> {
        self.endpoint().await?.connect().await
    }
}

/// Node startup flags, converted directly to a runtime configuration.
#[derive(clap::Args, Debug)]
pub struct RunArgs {
    /// Network: `test` or `main`.
    #[arg(long, default_value = "main")]
    pub network: Network,
    /// Data directory holding `chain.redb` and `rpc.token`; defaults to
    /// `<user data>/<network>/chain`.
    #[arg(long)]
    pub datadir: Option<PathBuf>,
    /// Disable inbound P2P service streams.
    #[arg(long)]
    pub no_p2p: bool,
    /// Tor v3 peers to connect to as `<hostname>.onion:port`; repeatable.
    #[arg(long)]
    pub connect: Vec<String>,
    /// Extra Tor v3 seed peers as `<hostname>.onion:port`; repeatable.
    #[arg(long)]
    pub seed: Vec<String>,
    /// Additional onion peers to maintain; repeatable.
    #[arg(long)]
    pub addnode: Vec<String>,
    /// Disable built-in seed peers.
    #[arg(long)]
    pub no_seeds: bool,
    /// Maximum maintained authenticated peers.
    #[arg(long, default_value_t = crate::config::OUTBOUND_TARGET)]
    pub max_outbound: usize,
    /// Public port of the Tor hidden service.
    #[arg(long, default_value_t = crate::config::DEFAULT_P2P_PORT)]
    pub p2p_port: u16,
    /// Seconds allowed to establish an onion connection.
    #[arg(long, default_value_t = 60)]
    pub connect_timeout: u64,
    /// Seconds allowed for the application version exchange.
    #[arg(long, default_value_t = 60)]
    pub handshake_timeout: u64,
    /// Seconds without incoming peer traffic before disconnecting.
    #[arg(long, default_value_t = 900)]
    pub idle_timeout: u64,
    /// Seconds allowed to read or write one peer message.
    #[arg(long, default_value_t = 120)]
    pub message_timeout: u64,
    /// Seconds allowed for a headers or body response after its request is flushed.
    #[arg(long, default_value_t = 300)]
    pub sync_response_timeout: u64,
    /// Seconds allowed per Tor directory bootstrap attempt.
    #[arg(long, default_value_t = 180)]
    pub tor_bootstrap_timeout: u64,
    /// Seconds allowed for anonymous onion-service publication.
    #[arg(long, default_value_t = 1200)]
    pub tor_service_startup_timeout: u64,
    /// Seconds Arti may spend building a requested circuit.
    #[arg(long, default_value_t = 60)]
    pub tor_circuit_request_timeout: u64,
    /// Maximum Arti circuit construction attempts per request.
    #[arg(long, default_value_t = 8)]
    pub tor_circuit_request_attempts: u32,
    /// Maximum onion introduction/rendezvous attempts per connection.
    #[arg(long, default_value_t = 3)]
    pub tor_intro_rendezvous_attempts: u32,
    /// Seconds a used circuit remains eligible for new streams.
    #[arg(long, default_value_t = 600)]
    pub tor_max_circuit_dirtiness: u64,
    /// Seconds to retain disused circuits with strong stream isolation.
    #[arg(long, default_value_t = 3600)]
    pub tor_disused_circuit_timeout: u64,
    /// Initial seconds between failed peer or Tor bootstrap attempts.
    #[arg(long, default_value_t = 60)]
    pub retry_initial: u64,
    /// Maximum retry seconds including jitter.
    #[arg(long, default_value_t = 3600)]
    pub retry_max: u64,
    /// Maximum inbound peers; Tor identities do not identify inbound dialers.
    #[arg(long, default_value_t = crate::config::DEFAULT_MAX_INBOUND)]
    pub max_inbound: usize,
    /// Mine to this payout address instead of using a wallet.
    #[arg(long)]
    pub mine: Option<String>,
    /// Wallet file for mining rewards. Defaults to ./wallet.dat when present.
    /// The wallet's current receiving address is used unless --mine is given.
    #[arg(long)]
    pub wallet: Option<PathBuf>,
    /// Miner worker threads; defaults to one. Ignored when mining is disabled.
    #[arg(long, default_value_t = 1)]
    pub mining_threads: usize,
    /// Distinct authenticated maintained peers required before online mining (at least 1).
    #[arg(long, default_value_t = 1)]
    pub mining_min_peers: usize,
    /// Seconds readiness must remain stable before mining starts or resumes.
    #[arg(long, default_value_t = 5)]
    pub mining_ready_secs: u64,
    /// Control socket address. Disabled unless explicitly set.
    #[arg(long)]
    pub rpc: Option<SocketAddr>,
    /// Token the control socket demands; also read from `RPC_TOKEN`.
    /// When `--rpc` is set, a token is generated and saved to `rpc.token`
    /// in the data directory when omitted; later starts reuse it.
    #[arg(long, env = TOKEN_ENV, hide_env_values = true)]
    pub rpc_token: Option<String>,
    /// Shell command to run on every new main-chain tip, with `%s`
    /// replaced by the block hash.
    #[arg(long)]
    pub blocknotify: Option<String>,
    /// Log level: debug, info, warn or error.
    #[arg(long, default_value = "info")]
    pub log_level: crate::logging::Level,
    /// Also append log lines to this file, dated and without colors.
    #[arg(long)]
    pub log_file: Option<PathBuf>,
}

/// Commands.
#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)] // Parsed once at startup; keep run options together for clap.
pub enum Command {
    /// Run a node.
    Run(RunArgs),
    /// Serve the authenticated wallet API over local stdin/stdout.
    WalletApi(crate::wallet_api::WalletApiOptions),
    /// Generate a seed phrase with its account 0 spending key and default
    /// address, without a file.
    Keygen {
        /// Network to write the address for.
        #[arg(long, default_value = "main")]
        network: Network,
    },
    /// Print a node's status line.
    Status {
        /// The node.
        #[command(flatten)]
        rpc: RpcArgs,
    },
    /// Create a wallet database from a new seed phrase, a phrase
    /// to restore, or a spending key.
    Create {
        /// Wallet file to create.
        #[arg(long)]
        wallet: PathBuf,
        /// Spending key to import, hex.
        #[arg(long, conflicts_with = "phrase", requires = "restore_through")]
        sk: Option<String>,
        /// Restore from a seed phrase, taken from `SEED_PHRASE` or
        /// prompted. A fresh phrase is generated and printed if not given.
        #[arg(long, requires = "restore_through")]
        phrase: bool,
        /// Highest address index to recover, inclusive (0..4095).
        /// Required when restoring a phrase/key; scan costs grow with this range.
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..4096))]
        restore_through: Option<u64>,
        /// First height that could contain a payment to this wallet. Defaults
        /// to genesis when unknown; retain this value with the recovery phrase.
        #[arg(long, conflicts_with = "chain")]
        birthday_height: Option<u32>,
        /// Start a fresh wallet at the block after this local chain's tip.
        /// Pass the existing chain.redb file after stopping the node.
        #[arg(long, conflicts_with_all = ["birthday_height", "phrase", "sk"])]
        chain: Option<PathBuf>,
        /// Account of the seed phrase to use.
        #[arg(long, default_value_t = 0, conflicts_with = "sk")]
        account: u32,
        /// Network the wallet is for.
        #[arg(long, default_value = "main")]
        network: Network,
    },
    /// Export a complete plaintext JSON backup of a wallet.
    #[command(name = "backupwallet")]
    BackupWallet {
        /// The wallet to back up.
        #[command(flatten)]
        wallet: WalletArgs,
        /// Where to create the JSON backup, usually `wallet.json`.
        #[arg(long)]
        out: PathBuf,
        /// Network, for a wallet file.
        #[arg(long, default_value = "main")]
        network: Network,
    },
    /// Restore a plaintext JSON backup to a new encrypted wallet database.
    #[command(name = "restorewallet")]
    RestoreWallet {
        /// Version 1 JSON backup created by backupwallet.
        #[arg(long)]
        backup: PathBuf,
        /// New destination wallet file; an existing path is never overwritten.
        #[arg(long)]
        wallet: PathBuf,
        /// Network recorded in the backup.
        #[arg(long, default_value = "main")]
        network: Network,
    },
    /// Export a plaintext full viewing key for read-only wallet use.
    #[command(name = "export-view-key")]
    ExportViewKey {
        /// The wallet.
        #[command(flatten)]
        wallet: WalletArgs,
        /// Where to create the plaintext viewing-key bundle.
        #[arg(long)]
        out: PathBuf,
        /// Network, for a wallet file.
        #[arg(long, default_value = "main")]
        network: Network,
    },
    /// Create an encrypted watch-only wallet from a viewing-key bundle.
    #[command(name = "import-view-key")]
    ImportViewKey {
        /// Plaintext viewing-key bundle.
        #[arg(long)]
        view_key: PathBuf,
        /// New encrypted watch-only wallet file.
        #[arg(long)]
        wallet: PathBuf,
        /// Network, for a wallet file.
        #[arg(long, default_value = "main")]
        network: Network,
    },
    /// Show the current unused receiving address of a wallet.
    Address {
        /// The wallet.
        #[command(flatten)]
        wallet: WalletArgs,
        /// Network, for a wallet file.
        #[arg(long, default_value = "main")]
        network: Network,
    },
    /// Enable or disable automatic rotation after a payment to the current receive address.
    #[command(name = "set-receive-rotation")]
    SetReceiveRotation {
        /// The wallet.
        #[command(flatten)]
        wallet: WalletArgs,
        /// Enable automatic rotation (`true` or `false`).
        #[arg(long, action = clap::ArgAction::Set, value_parser = clap::value_parser!(bool))]
        enabled: bool,
        /// Network, for a wallet file.
        #[arg(long, default_value = "main")]
        network: Network,
    },
    /// Scan a local chain database into a wallet; stop the node first.
    Scan {
        /// Chain network.
        #[arg(long, default_value = "main")]
        network: Network,
        /// Existing chain database; defaults to kryptos-data/<network>/chain/chain.redb.
        #[arg(long)]
        chain: Option<PathBuf>,
        /// Existing wallet database; defaults to kryptos-data/<network>/wallet.redb.
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Scan compact blocks derived from the local full blocks.
        #[arg(long)]
        light: bool,
        /// Print each note found while scanning.
        #[arg(long)]
        verbose: bool,
    },
    /// Scan the chain through a node and show the balance.
    Balance {
        /// The wallet.
        #[command(flatten)]
        wallet: WalletArgs,
        /// The node.
        #[command(flatten)]
        rpc: RpcArgs,
        /// recovered, but the balance and witnesses are the same.
        #[arg(long)]
        light: bool,
    },
    /// Pay an address through a node.
    Send {
        /// The wallet.
        #[command(flatten)]
        wallet: WalletArgs,
        /// Recipient address.
        #[arg(long)]
        to: String,
        /// Kryptos in smallest units.
        #[arg(long)]
        amount: u64,
        /// Intentionally make another payment, even if recipient and amount match a saved send.
        #[arg(long)]
        new_payment: bool,
        /// The node.
        #[command(flatten)]
        rpc: RpcArgs,
        /// Scan compact blocks instead of full ones.
        #[arg(long)]
        light: bool,
    },
    /// Check a saved send and, if unknown, resubmit its exact signed transaction.
    #[command(name = "retry-send")]
    RetrySend {
        /// The wallet containing the saved payment.
        #[command(flatten)]
        wallet: WalletArgs,
        /// Saved payment operation id, printed before the first submission.
        #[arg(long)]
        operation: u64,
        /// The node.
        #[command(flatten)]
        rpc: RpcArgs,
    },
}

/// Runs the parsed command.
///
/// # Errors
/// Returns the first failure.
pub async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Run(args) => {
            crate::logging::init(args.log_level, args.log_file.as_deref())?;
            run_node(args.try_into()?).await
        }
        // The executable handles this command before creating its async runtime.
        // Keep direct async library callers supported without nesting block_on.
        Command::WalletApi(options) => {
            tokio::task::spawn_blocking(move || crate::wallet_api::serve_stdio(options))
                .await
                .map_err(|_| Error::Argument("wallet API task stopped".into()))?
        }
        Command::Status { rpc } => {
            let status = ApiClient::new(rpc.connect().await?).status().await?;
            println!(
                "height={} hash={} peers={} mempool={} mined={} in_chain={} syncing={}",
                status.height,
                status.hash,
                status.peers,
                status.mempool,
                status.mined,
                status.in_chain,
                status.syncing,
            );
            Ok(())
        }
        Command::Keygen { network } => keygen(network),
        Command::Create {
            wallet,
            sk,
            phrase,
            restore_through,
            birthday_height,
            chain,
            account,
            network,
        } => create_wallet(
            &wallet,
            sk.as_deref(),
            phrase,
            account,
            network,
            restore_through,
            birthday_height,
            chain.as_deref(),
        ),
        Command::BackupWallet {
            wallet,
            out,
            network,
        } => backup_wallet(&wallet, &out, network),
        Command::RestoreWallet {
            backup,
            wallet,
            network,
        } => restore_wallet(&backup, &wallet, network),
        Command::ExportViewKey {
            wallet,
            out,
            network,
        } => export_view_key(&wallet, &out, network),
        Command::ImportViewKey {
            view_key,
            wallet,
            network,
        } => import_view_key(&view_key, &wallet, network),
        Command::Address { wallet, network } => show_address(&wallet, network),
        Command::SetReceiveRotation {
            wallet,
            enabled,
            network,
        } => set_receive_rotation(&wallet, enabled, network),
        Command::Scan {
            network,
            chain,
            wallet,
            light,
            verbose,
        } => {
            let password = prompt_wallet_password()?;
            scan_local_chain(network, chain, wallet, light, verbose, password.as_bytes())
        }
        Command::Balance { wallet, rpc, light } => balance(&wallet, &rpc, light).await,
        Command::Send {
            wallet,
            to,
            amount,
            new_payment,
            rpc,
            light,
        } => send(&wallet, &to, amount, new_payment, &rpc, light).await,
        Command::RetrySend {
            wallet,
            operation,
            rpc,
        } => retry_send(&wallet, operation, &rpc).await,
    }
}

fn scan_local_chain(
    network: Network,
    chain: Option<PathBuf>,
    wallet: Option<PathBuf>,
    light: bool,
    verbose: bool,
    password: &[u8],
) -> Result<()> {
    let network_dir = match (chain.as_ref(), wallet.as_ref()) {
        (None, None) => paths::default_network_dir(network)?,
        _ => std::env::current_dir()?
            .join("kryptos-data")
            .join(network.to_string()),
    };
    let chain_path = chain.unwrap_or_else(|| paths::chain_dir(&network_dir).join("chain.redb"));
    let wallet_path = wallet.unwrap_or_else(|| paths::wallet_file(&network_dir));
    let genesis = chain::genesis::genesis(&network.params());
    let store = Store::open(&chain_path)?;
    let tip = store
        .tip()?
        .ok_or_else(|| Error::Argument("chain has no genesis block".into()))?;
    if store.hash_at(0)? != Some(genesis.hash()) {
        return Err(Error::Argument(
            "wallet genesis does not match the local chain".into(),
        ));
    }
    let wallet = Wallet::open(&wallet_path, genesis.hash(), password)?;
    prepare_local_scan(&store, &wallet, tip.height)?;

    let start = wallet.next_height()?;
    for height in start..=tip.height {
        let hash = store
            .hash_at(height)?
            .ok_or_else(|| Error::Argument(format!("missing block at height {height}")))?;
        let block = store
            .block(&hash)?
            .ok_or_else(|| Error::Argument(format!("missing block data at height {height}")))?;
        if light {
            let compact = CompactBlock::from_block(&block)?;
            wallet.scan_compact(&compact)?;
        } else {
            wallet.scan(&block)?;
        }
        if verbose {
            for note in wallet
                .notes()?
                .into_iter()
                .filter(|note| note.height == height && note.txid.is_some())
            {
                println!(
                    "found note: height={} position={} value={}",
                    note.height,
                    note.position,
                    note.note.value().raw()
                );
            }
        }
        println!("scanned height {height}/{}", tip.height);
    }

    println!("network: {}", network);
    println!("chain tip: {} ({})", tip.height, tip.hash);
    println!(
        "new blocks scanned: {}",
        tip.height.saturating_add(1).saturating_sub(start)
    );
    println!("balance: {} raw", wallet.balance()?);
    println!("unspent notes: {}", wallet.unspent()?.len());
    Ok(())
}

fn prepare_local_scan(store: &Store, wallet: &Wallet, tip: u32) -> Result<()> {
    if let Some((base, hash)) = wallet.scan_base()? {
        if base > tip || store.hash_at(base)? != Some(hash) {
            wallet.reset_scan_to_genesis()?;
        }
    } else if let Some(base) = wallet
        .birthday_height()?
        .checked_sub(1)
        .filter(|h| *h <= tip)
    {
        let checkpoint = match store.hash_at(base)? {
            Some(hash) => store.header(&hash)?.zip(store.commitment_tree_at(&hash)?),
            None => None,
        };
        if let Some((header, tree)) = checkpoint {
            wallet.initialize_scan_checkpoint(&header, tree.frontier())?;
        } else {
            wallet.reset_scan_to_genesis()?;
        }
    }

    let Some(scanned) = wallet.scanned_height()? else {
        return Ok(());
    };
    if scanned <= tip && wallet.scanned_hash(scanned)? == store.hash_at(scanned)? {
        return Ok(());
    }
    if let Some(oldest) = wallet.oldest_checkpoint()? {
        for height in (oldest..=scanned.saturating_sub(1).min(tip)).rev() {
            if let Some(hash) = wallet.scanned_hash(height)? {
                if store.hash_at(height)? == Some(hash) {
                    wallet.rewind_after_reorg(Some(height))?;
                    return Ok(());
                }
            }
        }
    }
    wallet.rewind_after_reorg(None)?;
    Ok(())
}

async fn balance(wallet: &WalletArgs, rpc: &RpcArgs, light: bool) -> Result<()> {
    let mut client = rpc.connect().await?;
    let genesis = fetch_genesis(&mut client).await?;
    let _network = network_of(&genesis)?;
    let wallet = open_wallet(wallet, genesis)?;
    let scanned = sync_wallet(&mut client, &wallet, light).await?;
    for note in wallet.unspent()? {
        println!(
            "note at height {} position {}: {}",
            note.height,
            note.position,
            note.note.value().raw()
        );
    }
    println!("scanned to height {scanned}, balance {}", wallet.balance()?);
    print_pending_payments(&wallet)?;
    Ok(())
}

fn print_pending_payments(wallet: &Wallet) -> Result<()> {
    for operation in wallet.operations()? {
        if let OperationStatus::Submitted { txid, .. } = operation.status {
            println!("pending payment operation {}: txid {}", operation.id, txid);
        }
    }
    Ok(())
}

/// Syncs the wallet through the node, then builds and submits a payment.
async fn send(
    wallet: &WalletArgs,
    to: &str,
    amount: u64,
    new_payment: bool,
    rpc: &RpcArgs,
    light: bool,
) -> Result<()> {
    let amount = RawCoin::from_raw(amount)?;
    let endpoint = rpc.endpoint().await?;
    let mut client = endpoint.connect().await?;
    let genesis = fetch_genesis(&mut client).await?;
    let network = network_of(&genesis)?;
    let recipient = KryptosAddress::decode(to, network.address_network())?;
    let wallet = open_wallet(wallet, genesis)?;
    ensure_spending_wallet(&wallet)?;
    let params = network.params();
    let scanned = sync_wallet(&mut client, &wallet, light).await?;
    print_pending_payments(&wallet)?;
    drop(client);
    let branch = params.branch_at(next_height(scanned)?);
    let payment = Payment { recipient, amount };
    let operation = prepare_wallet_payment(&wallet, payment, branch, new_payment)?;
    let transaction = saved_payment_transaction(&operation)?;
    println!(
        "saved payment operation {} transaction {} (fee {} raw units)",
        operation.id,
        transaction.txid(),
        transaction.fee().raw()
    );
    // Download closes its session before private scanning; proof generation
    // can also exceed the server's idle deadline. Submit on a fresh connection.
    let mut client = endpoint
        .connect()
        .await
        .map_err(|error| payment_error(&operation, error))?;
    let txid = submit_saved_payment(&mut client, &wallet, operation).await?;
    println!("payment transaction {txid}");
    Ok(())
}

/// Prepares or recovers a payment using the persistent wallet journal.
pub(crate) fn prepare_wallet_payment(
    wallet: &Wallet,
    payment: Payment,
    branch: BranchId,
    new_payment: bool,
) -> Result<Operation> {
    Ok(prepare_payment_operation(
        wallet,
        payment.clone(),
        new_payment,
        crate::now(),
        |excluded| {
            let pk = ProvingKey::build().map_err(protocol::Error::from)?;
            build_payment_with_options(
                wallet,
                payment,
                &pk,
                branch,
                excluded,
                u32::MAX,
                &mut rand::rngs::OsRng,
            )
        },
    )?)
}

async fn retry_send(wallet: &WalletArgs, id: u64, rpc: &RpcArgs) -> Result<()> {
    let mut client = rpc.connect().await?;
    let genesis = fetch_genesis(&mut client).await?;
    let wallet = open_wallet(wallet, genesis)?;
    ensure_spending_wallet(&wallet)?;
    let operation = wallet.operation(id)?;
    let txid = submit_saved_payment(&mut client, &wallet, operation).await?;
    println!("payment operation {id} transaction {txid}");
    Ok(())
}

/// The chain directory for `Kryptos run`: the given one, the per-user
/// default. Directories are created owner-only.
fn node_datadir(datadir: Option<PathBuf>, network: Network) -> Result<PathBuf> {
    let dir = match datadir {
        Some(dir) => dir,
        None => paths::chain_dir(&paths::default_network_dir(network)?),
    };
    paths::private_directory(&dir)?;
    Ok(dir)
}

impl TryFrom<RunArgs> for Config {
    type Error = Error;

    fn try_from(args: RunArgs) -> Result<Self> {
        let rpc_token = args.rpc_token.as_deref().map(Token::new).transpose()?;
        let datadir = node_datadir(args.datadir, args.network)?;
        let mine_to = if let Some(address) = args.mine {
            Some(KryptosAddress::decode(
                &address,
                args.network.address_network(),
            )?)
        } else {
            let explicit_wallet = args.wallet.is_some();
            let wallet_path = args.wallet.unwrap_or_else(|| PathBuf::from("wallet.dat"));
            if wallet_path.is_file() {
                let password = prompt_wallet_password()?;
                Some(mining_address(
                    &wallet_path,
                    args.network,
                    password.as_bytes(),
                )?)
            } else if explicit_wallet {
                return Err(Error::Argument(format!(
                    "mining wallet does not exist: {}",
                    wallet_path.display()
                )));
            } else {
                None
            }
        };
        let mut targets = args.connect;
        targets.extend(args.seed);
        Ok(Self {
            network: args.network,
            datadir,
            cleanup_datadir: false,
            offline: false,
            p2p: !args.no_p2p,
            connect: targets,
            addnode: args.addnode,
            no_seeds: args.no_seeds,
            max_outbound: args.max_outbound,
            tor: TorConfig {
                p2p_port: args.p2p_port,
                settings: crate::tor::TorSettings {
                    connect_timeout: std::time::Duration::from_secs(args.connect_timeout),
                    handshake_timeout: std::time::Duration::from_secs(args.handshake_timeout),
                    idle_timeout: std::time::Duration::from_secs(args.idle_timeout),
                    message_timeout: std::time::Duration::from_secs(args.message_timeout),
                    sync_response_timeout: std::time::Duration::from_secs(
                        args.sync_response_timeout,
                    ),
                    bootstrap_timeout: std::time::Duration::from_secs(args.tor_bootstrap_timeout),
                    service_startup_timeout: std::time::Duration::from_secs(
                        args.tor_service_startup_timeout,
                    ),
                    circuit_request_timeout: std::time::Duration::from_secs(
                        args.tor_circuit_request_timeout,
                    ),
                    circuit_request_attempts: args.tor_circuit_request_attempts,
                    intro_rendezvous_attempts: args.tor_intro_rendezvous_attempts,
                    max_circuit_dirtiness: std::time::Duration::from_secs(
                        args.tor_max_circuit_dirtiness,
                    ),
                    disused_circuit_timeout: std::time::Duration::from_secs(
                        args.tor_disused_circuit_timeout,
                    ),
                    retry_initial: std::time::Duration::from_secs(args.retry_initial),
                    retry_max: std::time::Duration::from_secs(args.retry_max),
                },
            },
            mine_to,
            mining_threads: args.mining_threads,
            mining_min_peers: args.mining_min_peers,
            mining_ready_secs: args.mining_ready_secs,
            rpc: args.rpc,
            rpc_token,
            block_notify: args.blocknotify,
            max_inbound: args.max_inbound,
        })
    }
}

/// Starts a configured node and runs it until interrupted.
async fn run_node(config: Config) -> Result<()> {
    let network = config.network;
    let p2p = config.p2p;
    let mining_enabled = config.mine_to.is_some();
    let mining_payout = config
        .mine_to
        .as_ref()
        .map(|address| address.encode(network.address_network()));
    let mining_min_peers = config.mining_min_peers;
    let token_file = config.datadir.join(TOKEN_FILE);
    let token_given = config.rpc_token.is_some();
    let shutdown = Shutdown::listen()?;
    let mut handle = crate::node::spawn(config).await?;
    let log = crate::node::log;
    log(&format!("Kryptos up on the {network} network"));
    if mining_enabled {
        if let Some(address) = mining_payout {
            log(&format!("mining payout {address}"));
        }
        log(&format!(
            "mining requires {mining_min_peers} distinct authenticated peers and completed sync"
        ));
    }
    log(if p2p {
        "peers      embedded onion service enabled"
    } else {
        "peers      outbound only"
    });
    match handle.rpc_addr {
        Some(addr) => log(&format!("control    {addr}")),
        None => log("control    disabled"),
    }
    // Say where the token is, or that it was supplied by the operator.
    if handle.rpc_addr.is_some() {
        if token_given {
            log("token      as supplied");
        } else {
            log(&format!("token      {}", token_file.display()));
        }
    }
    tokio::select! {
        () = shutdown.requested() => {},
        () = handle.stopped() => {},
    }
    handle.shutdown().await;
    Ok(())
}

/// Opens the configured wallet and selects its current receiving address for
/// mining payouts.
fn mining_address(path: &Path, network: Network, password: &[u8]) -> Result<KryptosAddress> {
    let wallet = Wallet::open(path, genesis(&network.params()).hash(), password)?;
    wallet
        .current_receive_address()?
        .map(|(_, address)| address)
        .ok_or_else(|| {
            Error::Argument(
                "mining wallet has exhausted its receiving addresses; use another wallet".into(),
            )
        })
}

/// Durably prepares and submits a payment, returning its local transaction id.
/// Repeating the recipient and amount resumes the latest matching operation,
/// including a confirmed one. Use [`pay_new`] for an intentional repeat payment.
///
/// # Errors
/// Fails on insufficient funds, a building error, or a refused submit.
pub async fn pay(
    client: &mut Client,
    wallet: &Wallet,
    pk: &ProvingKey,
    recipient: KryptosAddress,
    amount: RawCoin,
    branch: BranchId,
) -> Result<String> {
    pay_with_options(client, wallet, pk, recipient, amount, branch, false).await
}

/// Intentionally makes an additional payment even if an identical one is saved.
/// Pending operations keep their input reservations; they are never rebuilt.
///
/// # Errors
/// Returns the same wallet, building and submission errors as [`pay`].
pub async fn pay_new(
    client: &mut Client,
    wallet: &Wallet,
    pk: &ProvingKey,
    recipient: KryptosAddress,
    amount: RawCoin,
    branch: BranchId,
) -> Result<String> {
    pay_with_options(client, wallet, pk, recipient, amount, branch, true).await
}

async fn pay_with_options(
    client: &mut impl Control,
    wallet: &Wallet,
    pk: &ProvingKey,
    recipient: KryptosAddress,
    amount: RawCoin,
    branch: BranchId,
    new_payment: bool,
) -> Result<String> {
    let payment = Payment { recipient, amount };
    let operation = prepare_payment_operation(
        wallet,
        payment.clone(),
        new_payment,
        crate::now(),
        |excluded| {
            build_payment_with_options(
                wallet,
                payment,
                pk,
                branch,
                excluded,
                u32::MAX,
                &mut rand::rngs::OsRng,
            )
        },
    )?;
    submit_saved_payment(client, wallet, operation).await
}

fn payment_error(operation: &Operation, error: Error) -> Error {
    let txid = operation
        .status
        .txid()
        .map_or_else(|| "unavailable".into(), |id| id.to_string());
    let message = format!(
        "payment operation {} transaction {txid}: {error}; retained in the wallet; \
         recover with retry-send --operation {} and the same --wallet/RPC options",
        operation.id, operation.id,
    );
    match error {
        Error::Io(error) => Error::Io(std::io::Error::new(error.kind(), message)),
        _ => Error::Argument(message),
    }
}

pub(crate) fn saved_payment_transaction(operation: &Operation) -> Result<Transaction> {
    let bytes = operation.transaction.as_deref().ok_or_else(|| {
        Error::Argument(
            "no recorded signed payment; rerun the original send to finish building".into(),
        )
    })?;
    let transaction = Transaction::from_slice(bytes)?;
    if operation.status.txid() != Some(transaction.txid())
        || transaction.kind() != protocol::consensus::TRANSFER_KIND
    {
        return Err(Error::Argument(
            "saved payment transaction/status mismatch; reconcile manually".into(),
        ));
    }
    Ok(transaction)
}

// Every request uses a transaction already committed together with its input
// reservations. An unknown status, expired anchor or rejected submit never
// authorizes building another payment or releasing its reservations.
pub(crate) async fn submit_saved_payment(
    client: &mut impl Control,
    wallet: &Wallet,
    operation: Operation,
) -> Result<String> {
    let mut client = ApiClient::new(client);
    submit_saved_payment_inner(&mut client, wallet, &operation)
        .await
        .map_err(|error| payment_error(&operation, error))
}

async fn submit_saved_payment_inner(
    client: &mut ApiClient<impl Control>,
    wallet: &Wallet,
    operation: &Operation,
) -> Result<String> {
    let active = saved_payment_transaction(operation)?;
    let built_at = match operation.status {
        OperationStatus::Submitted { built_at, .. } => built_at,
        OperationStatus::Confirmed { height, .. } => height,
        _ => {
            return Err(Error::Argument(
                "payment is not recorded for broadcast".into(),
            ))
        }
    };
    let mut known = None;
    let mut confirmed = false;
    for bytes in operation.transactions() {
        let transaction = Transaction::from_slice(bytes)?;
        let status = client
            .transaction_status(transaction.txid())
            .await?
            .decode()?;
        if matches!(status, TxStatus::Confirmed { .. }) {
            if confirmed {
                return Err(Error::Argument(
                    "multiple payment attempts confirmed; reconcile manually".into(),
                ));
            }
            confirmed = true;
            known = Some((transaction, status));
        } else if matches!(status, TxStatus::Pooled) && known.is_none() {
            known = Some((transaction, status));
        }
    }
    let mut updated = operation.clone();
    if let Some((transaction, status)) = known {
        let txid = transaction.txid();
        updated.record_transaction(transaction.to_vec());
        updated.status = match status {
            TxStatus::Confirmed { height, .. }
                if wallet
                    .scanned_height()?
                    .is_some_and(|scanned| scanned >= height) =>
            {
                // Keep raw bytes and locked positions for rollback to Submitted.
                OperationStatus::Confirmed { txid, height }
            }
            _ => OperationStatus::Submitted { txid, built_at },
        };
        store_payment_update(wallet, operation, &updated)?;
        return Ok(txid.to_string());
    }
    if !operation.previous_transactions.is_empty() {
        return Err(Error::Argument(
            "earlier payment attempts have unknown status; reconcile manually before broadcasting"
                .into(),
        ));
    }
    let txid = active.txid();
    updated.status = OperationStatus::Submitted { txid, built_at };
    store_payment_update(wallet, operation, &updated)?;
    client.submit(&active).await?;
    Ok(txid.to_string())
}

fn store_payment_update(wallet: &Wallet, previous: &Operation, updated: &Operation) -> Result<()> {
    if !wallet.compare_and_swap_operation(previous, updated)? {
        return Err(Error::Argument(
            "payment changed during reconciliation; retry its operation id".into(),
        ));
    }
    Ok(())
}

fn sk_from_hex(sk: &str) -> Result<SpendingKey> {
    let bytes: [u8; 32] = from_hex(sk)?
        .try_into()
        .map_err(|_| Error::Argument("spending key must be 32 bytes".into()))?;
    Ok(SpendingKey::from_bytes(bytes))
}

/// Creates a wallet file from an imported key, a restored phrase, or a
/// fresh phrase, which is printed once.
fn create_wallet(
    path: &Path,
    sk: Option<&str>,
    restore: bool,
    account: u32,
    network: Network,
    restore_through: Option<u64>,
    birthday_height: Option<u32>,
    chain: Option<&Path>,
) -> Result<()> {
    if (restore || sk.is_some()) != restore_through.is_some() {
        return Err(Error::Argument(
            "restoring a phrase/key requires --restore-through; omit it for a new seed".into(),
        ));
    }
    let (birthday_height, initial_checkpoint) = match chain {
        Some(path) => {
            let (birthday, header, tree) = birthday_from_chain(path, network)?;
            (birthday, Some((header, tree)))
        }
        None => (birthday_height.unwrap_or(0), None),
    };
    let (sk, fresh) = match (sk, restore) {
        (Some(hex), _) => (sk_from_hex(hex)?, None),
        (None, true) => (seed_phrase()?.spending_key(account)?, None),
        (None, false) => {
            let phrase = SeedPhrase::generate(&mut rand::rngs::OsRng)?;
            (phrase.spending_key(account)?, Some(phrase))
        }
    };
    let password = prompt_new_wallet_password()?;
    let genesis = genesis(&network.params()).hash();
    let created = match restore_through {
        Some(last) => Wallet::restore_with_birthday(
            path,
            &sk,
            genesis,
            password.as_bytes(),
            last,
            birthday_height,
            &mut rand::rngs::OsRng,
        )?,
        None => Wallet::create_with_birthday(
            path,
            &sk,
            genesis,
            password.as_bytes(),
            birthday_height,
            &mut rand::rngs::OsRng,
        )?,
    };
    if let Some((header, tree)) = initial_checkpoint {
        created.initialize_scan_checkpoint(&header, tree.frontier())?;
    }
    if let Some(phrase) = fresh {
        println!("seed_phrase: {}", *phrase.words());
        println!(
            "record the seed phrase, birthday height and highest issued address index for recovery"
        );
    }
    let receiving = created.current_receive_address()?;
    let range = created.address_scan_range()?;
    let last_index = range
        .end
        .checked_sub(1)
        .ok_or_else(|| Error::Argument("wallet address scan range is empty".into()))?;
    println!("scan_address_indices: {}..={}", range.start, last_index);
    println!("next_address_index: {}", range.end);
    println!("birthday_height: {}", created.birthday_height()?);
    match receiving {
        Some((index, address)) => {
            println!("address_index: {index}");
            println!("address: {}", address.encode(network.address_network()));
        }
        None => println!(
            "address_rotation_exhausted: true; use another account or wallet for new addresses"
        ),
    }
    Ok(())
}

fn birthday_from_chain(
    path: &Path,
    network: Network,
) -> Result<(u32, BlockHeader, storage::tree::CommitmentTree)> {
    if !path.is_file() {
        return Err(Error::Argument(
            "--chain must name an existing local chain database".into(),
        ));
    }
    let store = storage::store::Store::open(path)?;
    if store.hash_at(0)? != Some(genesis(&network.params()).hash()) {
        return Err(Error::Argument(
            "birthday chain is on another network".into(),
        ));
    }
    let tip = store
        .tip()?
        .ok_or_else(|| Error::Argument("birthday chain has no tip".into()))?;
    let header = store
        .header(&tip.hash)?
        .ok_or_else(|| Error::Argument("birthday chain tip is missing".into()))?;
    if header.height != tip.height
        || header.hash() != tip.hash
        || store.hash_at(tip.height)? != Some(tip.hash)
    {
        return Err(Error::Argument("birthday chain tip is inconsistent".into()));
    }
    let birthday = tip
        .height
        .checked_add(1)
        .ok_or_else(|| Error::Argument("chain tip has no following birthday height".into()))?;
    let tree = store
        .commitment_tree_at(&tip.hash)?
        .ok_or_else(|| Error::Argument("birthday chain frontier is missing".into()))?;
    if tree.root() != header.commitment_root {
        return Err(Error::Argument(
            "birthday chain frontier is inconsistent".into(),
        ));
    }
    Ok((birthday, header, tree))
}

/// Writes a complete wallet backup as owner-readable JSON.
fn backup_wallet(wallet: &WalletArgs, out: &Path, network: Network) -> Result<()> {
    let genesis = genesis(&network.params()).hash();
    let wallet = open_wallet(wallet, genesis)?;
    write_wallet_backup(&wallet, out)
}

fn export_view_key(wallet_args: &WalletArgs, out: &Path, network: Network) -> Result<()> {
    let genesis_hash = genesis(&network.params()).hash();
    let wallet = open_wallet(wallet_args, genesis_hash)?;
    let bytes = encode_view_key_bundle(&wallet, genesis_hash)?;
    write_sensitive_file(out, &bytes, ".kryptos-view-key-")?;
    println!("wrote plaintext full viewing key to {}", out.display());
    println!("the key can reveal this wallet's activity but cannot spend funds");
    Ok(())
}

fn encode_view_key_bundle(wallet: &Wallet, genesis_hash: BlockHash) -> Result<Zeroizing<Vec<u8>>> {
    let range = wallet.address_scan_range()?;
    let current_receive_index = wallet.current_receive_address()?.map(|(index, _)| index);
    let fvk_bytes = Zeroizing::new(wallet.keys().full_viewing_key().to_bytes());
    let bundle = ViewKeyBundle {
        format: "kryptos-view-key".into(),
        version: 1,
        encoding: "hex".into(),
        genesis: to_hex(genesis_hash.as_bytes()),
        full_viewing_key: to_hex(&fvk_bytes[..]),
        address_end: range.end,
        current_receive_index,
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&bundle)
            .map_err(|_| Error::Argument("could not encode view-key bundle".into()))?,
    );
    Ok(bytes)
}

fn import_view_key(input: &Path, out: &Path, network: Network) -> Result<()> {
    let bytes = Zeroizing::new(std::fs::read(input)?);
    let genesis_hash = genesis(&network.params()).hash();
    let (fvk, address_end, current_receive_index) = decode_view_key_bundle(&bytes, genesis_hash)?;
    let password = prompt_new_wallet_password()?;
    let wallet = Wallet::create_view_only(
        out,
        fvk,
        genesis_hash,
        password.as_bytes(),
        address_end,
        current_receive_index,
        &mut rand::rngs::OsRng,
    )?;
    println!("created encrypted watch-only wallet at {}", out.display());
    println!("scanning starts at genesis; this wallet cannot send funds");
    if let Some((index, address)) = wallet.current_receive_address()? {
        println!("current_receive_index: {index}");
        println!("address: {}", address.encode(network.address_network()));
    }
    Ok(())
}

fn decode_view_key_bundle(
    bytes: &[u8],
    expected_genesis: BlockHash,
) -> Result<(FullViewingKey, u64, Option<u64>)> {
    let bundle: ViewKeyBundle = serde_json::from_slice(bytes)
        .map_err(|error| Error::Argument(format!("invalid view-key bundle: {error}")))?;
    if bundle.format != "kryptos-view-key" || bundle.version != 1 || bundle.encoding != "hex" {
        return Err(Error::Argument("unsupported view-key bundle format".into()));
    }
    let bundled_genesis: [u8; 32] = from_hex(&bundle.genesis)?
        .try_into()
        .map_err(|_| Error::Argument("view-key genesis must be 32 bytes".into()))?;
    if bundled_genesis != *expected_genesis.as_bytes() {
        return Err(Error::Argument(
            "view-key bundle is for another network".into(),
        ));
    }
    let fvk_bytes = Zeroizing::new(from_hex(&bundle.full_viewing_key)?);
    let fvk_bytes: Zeroizing<[u8; FULL_VIEWING_KEY_LEN]> = Zeroizing::new(
        fvk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::Argument("full viewing key has the wrong length".into()))?,
    );
    let fvk = FullViewingKey::from_bytes(&fvk_bytes)?;
    Ok((fvk, bundle.address_end, bundle.current_receive_index))
}

fn write_sensitive_file(out: &Path, bytes: &[u8], prefix: &str) -> Result<()> {
    let parent = out
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::Builder::new()
        .prefix(prefix)
        .tempfile_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(out).map_err(|error| error.error)?;
    Ok(())
}

fn write_wallet_backup(wallet: &Wallet, out: &Path) -> Result<()> {
    let bytes = wallet.backup_json()?;
    write_sensitive_file(out, &bytes, ".kryptos-wallet-backup-")?;
    println!("wrote plaintext JSON wallet backup to {}", out.display());
    Ok(())
}

/// Restores a complete backup without allocating or changing any address.
fn restore_wallet(backup: &Path, out: &Path, network: Network) -> Result<()> {
    let password = prompt_new_wallet_password()?;
    restore_wallet_file(backup, out, network, password.as_bytes())
}

fn restore_wallet_file(backup: &Path, out: &Path, network: Network, password: &[u8]) -> Result<()> {
    let bytes = std::fs::read(backup)?;
    Wallet::restore_backup_json(out, &bytes, genesis(&network.params()).hash(), password)?;
    println!("restored encrypted wallet to {}", out.display());
    println!("synchronize with the node before spending; retain the original backup");
    Ok(())
}

/// Prints a fresh seed phrase with its account 0 key and address.
fn keygen(network: Network) -> Result<()> {
    let phrase = SeedPhrase::generate(&mut rand::rngs::OsRng)?;
    let keys = WalletKeys::from_spending_key(phrase.spending_key(0)?)?;
    println!("seed_phrase: {}", *phrase.words());
    println!(
        "spending_key: {}",
        to_hex(
            &keys
                .spending_key()
                .ok_or_else(|| Error::Argument("generated wallet has no spending key".into()))?
                .to_bytes()
        )
    );
    println!(
        "address: {}",
        keys.default_address()?.encode(network.address_network())
    );
    Ok(())
}

/// Prints the wallet's current unused receiving address for `network`.
fn show_address(wallet: &WalletArgs, network: Network) -> Result<()> {
    let genesis = genesis(&network.params()).hash();
    let wallet = open_wallet(wallet, genesis)?;
    let (_, address) = wallet.current_receive_address()?.ok_or_else(|| {
        Error::Argument(
            "address rotation exhausted; use another account or wallet for new addresses".into(),
        )
    })?;
    println!("{}", address.encode(network.address_network()));
    Ok(())
}

/// Sets the persisted automatic receive-address rotation preference.
fn set_receive_rotation(wallet: &WalletArgs, enabled: bool, network: Network) -> Result<()> {
    let genesis = genesis(&network.params()).hash();
    let wallet = open_wallet(wallet, genesis)?;
    wallet.set_auto_rotate_receive(enabled)?;
    println!(
        "automatic receive-address rotation {}",
        if enabled { "enabled" } else { "disabled" }
    );
    Ok(())
}

/// The network a node is on, from its genesis hash.
fn network_of(genesis: &BlockHash) -> Result<Network> {
    Network::for_genesis(genesis)
        .ok_or_else(|| Error::Argument("node is on an unknown network".into()))
}

/// The seed phrase from the environment, or prompted on standard input.
fn seed_phrase() -> Result<SeedPhrase> {
    let text = if let Ok(value) = std::env::var(PHRASE_ENV) {
        value
    } else {
        print!("Seed phrase: ");
        std::io::stdout().flush()?;
        let mut text = String::new();
        std::io::stdin().read_line(&mut text)?;
        text.trim().to_owned()
    };
    Ok(SeedPhrase::parse(&text)?)
}

/// Opens an encrypted wallet file after reading its password without echo.
fn open_wallet(args: &WalletArgs, genesis: BlockHash) -> Result<Wallet> {
    let password = prompt_wallet_password()?;
    open_wallet_file(&args.wallet, genesis, password.as_bytes())
}

fn open_wallet_file(path: &Path, genesis: BlockHash, password: &[u8]) -> Result<Wallet> {
    Ok(Wallet::open(path, genesis, password)?)
}

fn ensure_spending_wallet(wallet: &Wallet) -> Result<()> {
    if wallet.can_spend() {
        Ok(())
    } else {
        Err(Error::Argument(
            "watch-only wallet cannot send or retry payments".into(),
        ))
    }
}

fn prompt_wallet_password() -> Result<Zeroizing<String>> {
    let password = Zeroizing::new(rpassword::prompt_password("Wallet password: ")?);
    if password.is_empty() {
        return Err(Error::Argument("wallet password must not be empty".into()));
    }
    Ok(password)
}

fn prompt_new_wallet_password() -> Result<Zeroizing<String>> {
    let password = Zeroizing::new(rpassword::prompt_password("Create wallet password: ")?);
    if password.is_empty() {
        return Err(Error::Argument("wallet password must not be empty".into()));
    }
    let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm wallet password: ")?);
    if password.as_bytes() != confirmation.as_bytes() {
        return Err(Error::Argument("wallet passwords do not match".into()));
    }
    Ok(password)
}

/// Brings the wallet up to the node's tip, rolling back first if the
/// node's chain diverged from what the wallet scanned. Returns the tip.
/// Downloads the public snapshot to an anonymous temporary file before any
/// scanning, so requests for successive blocks do not expose trial-decryption
/// or wallet database timing. Memory use is bounded by one full block or one
/// compact-range page; temporary disk use is proportional to the missing
/// snapshot and is released on return.
/// Closes the download session before scanning; callers performing later RPCs
/// must establish a fresh connection.
///
/// # Errors
/// Fails on a control socket or wallet error.
pub async fn sync_wallet(client: &mut impl Control, wallet: &Wallet, light: bool) -> Result<u32> {
    let mut client = ApiClient::new(client);
    let status = client.status().await?;
    let tip = status.height;
    let tip_hash = BlockHash::from_bytes(
        from_hex(&status.hash)?
            .try_into()
            .map_err(|_| Error::Argument("wallet snapshot tip hash length".into()))?,
    );
    match wallet.scan_base()? {
        Some((base, hash)) => {
            if base > tip || fetch_hash(&mut client, base).await? != Some(hash) {
                wallet.reset_scan_to_genesis()?;
            }
        }
        None => bootstrap_wallet_frontier(&mut client, wallet, tip).await?,
    }
    if let Some(scanned) = wallet.scanned_height()? {
        let canonical = match scanned.cmp(&tip) {
            std::cmp::Ordering::Less => fetch_hash(&mut client, scanned).await?,
            std::cmp::Ordering::Equal => Some(tip_hash),
            std::cmp::Ordering::Greater => None,
        };
        if canonical.is_none() || wallet.scanned_hash(scanned)? != canonical {
            let mut common = None;
            if let Some(oldest) = wallet.oldest_checkpoint()? {
                let candidate = scanned.saturating_sub(1).min(tip);
                for height in (oldest..=candidate).rev() {
                    if let Some(hash) = wallet.scanned_hash(height)? {
                        if fetch_hash(&mut client, height).await? == Some(hash) {
                            common = Some(height);
                            break;
                        }
                    }
                }
            }
            wallet.rewind_after_reorg(common)?;
        }
    }
    let first = wallet.next_height()?;
    if first > tip {
        client.close().await?;
        return Ok(tip);
    }
    let previous_hash = match first.checked_sub(1) {
        Some(height) => wallet
            .scanned_hash(height)?
            .ok_or_else(|| Error::Argument("wallet snapshot parent hash missing".into()))?,
        None => BlockHash::ZERO,
    };
    let mut downloaded =
        download_wallet_snapshot(&mut client, first, tip, previous_hash, tip_hash, light).await?;
    if fetch_hash(&mut client, tip).await? != Some(tip_hash) {
        return Err(Error::Argument(
            "chain changed during wallet snapshot download".into(),
        ));
    }
    // End-of-session timing must depend on downloading public bytes, not on
    // the subsequent private scan or database writes.
    client.close().await?;
    for h in first..=tip {
        let mut length = [0u8; 8];
        downloaded.read_exact(&mut length)?;
        let length = usize::try_from(u64::from_le_bytes(length))
            .map_err(|_| Error::Argument("downloaded block too large".into()))?;
        if length > MAX_WALLET_BLOCK_BYTES {
            return Err(Error::Argument("downloaded block too large".into()));
        }
        let mut bytes = vec![0; length];
        downloaded.read_exact(&mut bytes)?;
        if light {
            let block = CompactBlock::from_slice(&bytes)?;
            if block.height != h {
                return Err(Error::Argument("downloaded block height mismatch".into()));
            }
            wallet.scan_compact(&block)?;
        } else {
            let block = Block::from_slice(&bytes)?;
            if block.header().height != h {
                return Err(Error::Argument("downloaded block height mismatch".into()));
            }
            wallet.scan(&block)?;
        }
        tokio::task::yield_now().await;
    }
    Ok(tip)
}

async fn bootstrap_wallet_frontier(
    client: &mut ApiClient<impl Control>,
    wallet: &Wallet,
    tip: u32,
) -> Result<()> {
    if let Some(base) = wallet
        .birthday_height()?
        .checked_sub(1)
        .filter(|h| *h <= tip)
    {
        if let Some((header, tree)) = fetch_scan_checkpoint(client, base).await? {
            if fetch_hash(client, base).await? == Some(header.hash()) {
                wallet.initialize_scan_checkpoint(&header, tree.frontier())?;
                return Ok(());
            }
        }
        // The node may still have the blocks needed to replay from genesis
        // even if it has lost or replaced the birthday frontier.
        wallet.reset_scan_to_genesis()?;
    }
    Ok(())
}

async fn fetch_scan_checkpoint(
    client: &mut ApiClient<impl Control>,
    height: u32,
) -> Result<Option<(BlockHeader, storage::tree::CommitmentTree)>> {
    match client.scan_checkpoint(height).await {
        Ok(checkpoint) => Ok(Some(checkpoint.decode()?)),
        Err(Error::Api(error))
            if matches!(error.code.as_str(), "not_found" | "data_unavailable") =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The genesis hash, over the structured header request without a block body.
pub(crate) async fn fetch_genesis(client: &mut impl Control) -> Result<BlockHash> {
    fetch_hash(&mut ApiClient::new(client), 0)
        .await?
        .ok_or_else(|| Error::Argument("node has no genesis".into()))
}

/// The hash of the canonical header at `height`, or `None` past the tip.
/// Reorganization checks do not download block bodies.
async fn fetch_hash(
    client: &mut ApiClient<impl Control>,
    height: u32,
) -> Result<Option<BlockHash>> {
    match client.header(height).await {
        Ok(header) => Ok(Some(header.decode()?.hash())),
        Err(Error::Api(error)) if error.code == "not_found" => Ok(None),
        Err(error) => Err(error),
    }
}

// Wallet scans accept the same encoded block-size bound as consensus.
const MAX_WALLET_BLOCK_BYTES: usize = protocol::consensus::MAX_BLOCK_SIZE;

async fn download_wallet_snapshot(
    client: &mut ApiClient<impl Control>,
    first: u32,
    tip: u32,
    mut previous_hash: BlockHash,
    tip_hash: BlockHash,
    light: bool,
) -> Result<std::fs::File> {
    let mut file = tempfile::tempfile()?;
    if light {
        download_compact_snapshot(client, &mut file, first, tip, tip_hash).await?;
        file.seek(SeekFrom::Start(0))?;
        return Ok(file);
    }
    for height in first..=tip {
        let block = client.block(height).await?.decode()?;
        let bytes = block.to_vec();
        if bytes.len() > MAX_WALLET_BLOCK_BYTES {
            return Err(Error::Argument("downloaded block too large".into()));
        }
        // Link the whole spool to the saved scan/birthday parent. A transient
        // fork can otherwise supply middle blocks while the captured tip
        // returns to the original chain before the final recheck.
        if block.header().prev_hash != previous_hash || (height == tip && block.hash() != tip_hash)
        {
            return Err(Error::Argument(
                "chain changed during wallet snapshot download".into(),
            ));
        }
        previous_hash = block.hash();
        file.write_all(&(bytes.len() as u64).to_le_bytes())?;
        file.write_all(&bytes)?;
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

async fn download_compact_snapshot(
    client: &mut ApiClient<impl Control>,
    file: &mut std::fs::File,
    first: u32,
    tip: u32,
    tip_hash: BlockHash,
) -> Result<()> {
    let mut start = first;
    loop {
        let count = tip
            .saturating_sub(start)
            .saturating_add(1)
            .min(crate::api::MAX_COMPACT_RANGE_COUNT);
        let range = client.compact_range(start, count, tip_hash).await?;
        if range.tip_height != tip {
            return Err(Error::Argument(
                "chain changed during wallet snapshot download".into(),
            ));
        }
        let mut bytes_in_page = 0usize;
        for item in &range.blocks {
            if item.hex.len() > MAX_WALLET_BLOCK_BYTES.saturating_mul(2) {
                return Err(Error::Argument("downloaded block too large".into()));
            }
            let bytes = from_hex(&item.hex)?;
            let block = CompactBlock::from_slice(&bytes)?;
            if block.height != item.height || block.hash.to_string() != item.hash {
                return Err(Error::Argument("downloaded compact block mismatch".into()));
            }
            if block.height == tip && block.hash != tip_hash {
                return Err(Error::Argument(
                    "chain changed during wallet snapshot download".into(),
                ));
            }
            bytes_in_page = bytes_in_page
                .checked_add(bytes.len())
                .ok_or_else(|| Error::Argument("downloaded compact range too large".into()))?;
            file.write_all(&(bytes.len() as u64).to_le_bytes())?;
            file.write_all(&bytes)?;
        }
        if bytes_in_page != range.bytes {
            return Err(Error::Argument(
                "downloaded compact range byte count mismatch".into(),
            ));
        }
        match range.next_start {
            Some(next) => start = next,
            None => return Ok(()),
        }
    }
}

/// The full block at `height`.
///
/// # Errors
/// Fails if the node has no such block or the reply is malformed.
pub async fn fetch_block(client: &mut impl Control, height: u32) -> Result<Block> {
    ApiClient::new(client).block(height).await?.decode()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_scan_imports_the_birthday_frontier_and_replays_if_replaced() {
        use protocol::block::empty_header;

        let dir = tempfile::tempdir().unwrap();
        let chain_path = dir.path().join("chain.redb");
        let (genesis, tree) = chain::genesis::genesis_with_tree(&Network::Testnet.params());
        let original = {
            let store = Store::open(&chain_path).unwrap();
            store.apply(&genesis, &tree, &[0; 32]).unwrap();
            let mut header = empty_header(1, genesis.hash(), tree.root());
            header.history_root = store
                .header_frontier(&genesis.hash())
                .unwrap()
                .unwrap()
                .root();
            let original = Block::new(header, vec![]);
            store.apply(&original, &tree, &[0; 32]).unwrap();
            original
        };
        let scan = |wallet_path: &Path, light| {
            let mut argv = vec![
                "kryptos",
                "scan",
                "--network",
                "test",
                "--chain",
                chain_path.to_str().unwrap(),
                "--wallet",
                wallet_path.to_str().unwrap(),
                "--verbose",
            ];
            if light {
                argv.push("--light");
            }
            let Command::Scan {
                network,
                chain,
                wallet,
                light,
                verbose,
            } = Cli::try_parse_from(argv).unwrap().command
            else {
                panic!("expected local scan command");
            };
            scan_local_chain(
                network,
                chain,
                wallet,
                light,
                verbose,
                b"wallet test password",
            )
            .unwrap();
            Wallet::open(wallet_path, genesis.hash(), b"wallet test password").unwrap()
        };
        let modes = [
            (dir.path().join("full.redb"), false),
            (dir.path().join("compact.redb"), true),
        ];
        for (wallet_path, light) in &modes {
            Wallet::create_with_birthday(
                wallet_path,
                &SpendingKey::from_bytes([31; 32]),
                genesis.hash(),
                b"wallet test password",
                2,
                &mut rand::rngs::OsRng,
            )
            .unwrap();
            let wallet = scan(wallet_path, *light);
            assert_eq!(wallet.scan_base().unwrap(), Some((1, original.hash())));
            assert_eq!(wallet.scanned_hash(0).unwrap(), None);
        }
        let replacement = {
            let store = Store::open(&chain_path).unwrap();
            store.revert().unwrap();
            let mut header = original.header().clone();
            header.timestamp = header.timestamp.saturating_add(1);
            let replacement = Block::new(header, vec![]);
            store.apply(&replacement, &tree, &[0; 32]).unwrap();
            replacement
        };
        for (wallet_path, light) in &modes {
            let wallet = scan(wallet_path, *light);
            assert_eq!(wallet.scan_base().unwrap(), None);
            assert_eq!(wallet.scanned_hash(0).unwrap(), Some(genesis.hash()));
            assert_eq!(wallet.scanned_hash(1).unwrap(), Some(replacement.hash()));
            assert_eq!(wallet.next_height().unwrap(), 2);
        }
    }

    #[test]
    fn view_key_bundle_round_trips_with_network_and_address_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        let mut rng = rand::rngs::OsRng;
        let wallet = Wallet::create(
            &path,
            &SpendingKey::from_bytes([73; 32]),
            BlockHash::ZERO,
            b"wallet test password",
            &mut rng,
        )
        .unwrap();
        let bytes = encode_view_key_bundle(&wallet, BlockHash::ZERO).unwrap();
        let (fvk, address_end, current_receive_index) =
            decode_view_key_bundle(&bytes, BlockHash::ZERO).unwrap();
        assert_eq!(fvk.to_bytes(), wallet.keys().full_viewing_key().to_bytes());
        assert_eq!(address_end, 1);
        assert_eq!(current_receive_index, Some(0));
        assert!(decode_view_key_bundle(&bytes, BlockHash::from_bytes([1; 32])).is_err());
    }

    fn journal_transaction() -> Transaction {
        use crypto::encoding::ENCODED_LEN;
        use protocol::action::{ACTION_BODY_LEN, ACTION_LEN};
        use protocol::consensus::{TRANSFER_KIND, TX_VERSION};
        use protocol::encryption::ENCRYPTED_NOTE_VERSION;
        use protocol::transaction::{ACTION_PROOF_MAGIC, TRANSACTION_HEADER_LEN};
        // Dummy authorization, only for journal/transport recovery tests.
        let mut bytes = vec![0; Transaction::encoded_len_for_actions(2).unwrap()];
        bytes[0] = TX_VERSION;
        bytes[1] = TRANSFER_KIND;
        bytes[TRANSACTION_HEADER_LEN - 1] = 2;
        for index in 0..2 {
            let encryption_offset =
                TRANSACTION_HEADER_LEN + index * ACTION_BODY_LEN + 4 * ENCODED_LEN;
            bytes[encryption_offset] = ENCRYPTED_NOTE_VERSION;
            bytes[encryption_offset + 1..encryption_offset + 1 + ENCODED_LEN].copy_from_slice(
                &crypto::encoding::point_to_bytes(&crypto::curve::Generator::SpendAuth.point()),
            );
        }
        let proof = TRANSACTION_HEADER_LEN + 2 * ACTION_LEN;
        bytes[proof..proof + ACTION_PROOF_MAGIC.len()].copy_from_slice(ACTION_PROOF_MAGIC);
        Transaction::from_slice(&bytes).unwrap()
    }

    fn journal_fixture(path: &Path) -> (Wallet, Operation) {
        let wallet = Wallet::create(
            path,
            &SpendingKey::from_bytes([81; 32]),
            BlockHash::ZERO,
            b"wallet test password",
            &mut rand::rngs::OsRng,
        )
        .unwrap();
        let payment = Payment {
            recipient: wallet.keys().default_address().unwrap(),
            amount: RawCoin::from_raw(123).unwrap(),
        };
        let operation = prepare_payment_operation(&wallet, payment, false, 1, |_| {
            Ok(wallet::spend::Built {
                transaction: journal_transaction(),
                spent: vec![7],
            })
        })
        .unwrap();
        (wallet, operation)
    }

    #[derive(Clone, Copy)]
    enum PaymentReply {
        Accepted,
        Rejected,
        WrongTxid,
        Lost,
    }

    fn payment_status_result(
        txid: protocol::transaction::TxId,
        status: TxStatus,
    ) -> serde_json::Value {
        match status {
            TxStatus::Confirmed { height, index } => serde_json::json!({
                "txid":txid.to_string(),"status":"confirmed",
                "block_hash":BlockHash::from_bytes([8; 32]).to_string(),
                "height":height,"index":index,"confirmations":1,
            }),
            TxStatus::Unknown | TxStatus::Pooled => serde_json::json!({
                "txid":txid.to_string(),
                "status":if status == TxStatus::Pooled { "pooled" } else { "unknown" },
                "block_hash":null,"height":null,"index":null,"confirmations":0,
            }),
        }
    }

    struct PaymentSource<'a> {
        wallet: &'a Wallet,
        operation: u64,
        status: TxStatus,
        reply: PaymentReply,
        submissions: Vec<String>,
        requests: usize,
    }

    impl Control for PaymentSource<'_> {
        async fn call(&mut self, line: &str) -> Result<String> {
            self.requests += 1;
            let request: crate::api::ApiRequest = serde_json::from_str(
                line.strip_prefix("api ")
                    .expect("payment requests must use the structured API"),
            )
            .unwrap();
            assert_eq!(request.version, crate::api::API_VERSION);
            let saved = self.wallet.operation(self.operation).unwrap();
            let transaction = saved_payment_transaction(&saved).unwrap();
            assert_eq!(
                transaction.to_vec(),
                journal_transaction().to_vec(),
                "signed bytes must already be durable before any network request"
            );
            if request.method == "transaction_status" {
                assert_eq!(
                    request.params,
                    serde_json::json!({"txid":transaction.txid().to_string()}),
                );
                return Ok(serde_json::to_string(&crate::api::ApiReply::success(
                    request.id,
                    payment_status_result(transaction.txid(), self.status),
                ))
                .unwrap());
            }
            assert_eq!(
                request.method, "submit",
                "only status or exact resubmission"
            );
            let raw = request.params["hex"].as_str().unwrap();
            assert_eq!(request.params, serde_json::json!({"hex":raw}));
            assert_eq!(raw, to_hex(saved.transaction.as_deref().unwrap()));
            assert_eq!(self.wallet.locked_positions().unwrap(), vec![7]);
            self.submissions.push(raw.into());
            let reply = match self.reply {
                PaymentReply::Accepted => crate::api::ApiReply::success(
                    request.id,
                    serde_json::json!({"txid":transaction.txid().to_string(),"status":"pooled"}),
                ),
                PaymentReply::Rejected => crate::api::ApiReply::failure(
                    request.id,
                    crate::api::ApiError::new("stale_anchor", "saved transaction rejected", false),
                ),
                PaymentReply::WrongTxid => crate::api::ApiReply::success(
                    request.id,
                    serde_json::json!({"txid":protocol::transaction::TxId::from_bytes([0xab; 32]).to_string(),"status":"pooled"}),
                ),
                PaymentReply::Lost => {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "accepted but reply lost",
                    )));
                }
            };
            Ok(serde_json::to_string(&reply).unwrap())
        }
    }

    #[tokio::test]
    async fn payment_reply_loss_survives_reopen_and_unknown_retry_resubmits_identical_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallet.redb");
        let (wallet, operation) = journal_fixture(&path);
        let txid = saved_payment_transaction(&operation).unwrap().txid();
        let mut source = PaymentSource {
            wallet: &wallet,
            operation: operation.id,
            status: TxStatus::Unknown,
            reply: PaymentReply::Lost,
            submissions: vec![],
            requests: 0,
        };
        let error = submit_saved_payment(&mut source, &wallet, operation.clone())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(&txid.to_string()));
        assert!(error.contains(&format!("retry-send --operation {}", operation.id)));
        assert_eq!(source.submissions.len(), 1);
        let sent = source.submissions.pop().unwrap();
        drop(source);
        drop(wallet);

        let wallet = Wallet::open(&path, BlockHash::ZERO, b"wallet test password").unwrap();
        let recovered = prepare_payment_operation(
            &wallet,
            operation.recipients[0].clone(),
            false,
            99_999,
            |_| panic!("an unknown/expired saved transaction must not be rebuilt"),
        )
        .unwrap();
        assert_eq!(recovered, operation);
        let mut source = PaymentSource {
            wallet: &wallet,
            operation: recovered.id,
            status: TxStatus::Unknown,
            reply: PaymentReply::Accepted,
            submissions: vec![],
            requests: 0,
        };
        assert_eq!(
            submit_saved_payment(&mut source, &wallet, recovered)
                .await
                .unwrap(),
            txid.to_string()
        );
        assert_eq!(source.submissions, vec![sent]);
        assert_eq!(wallet.operations().unwrap().len(), 1);
        assert_eq!(wallet.locked_positions().unwrap(), vec![7]);
    }

    #[tokio::test]
    async fn payment_pooled_or_confirmed_recovery_does_not_broadcast_again() {
        for status in [
            TxStatus::Pooled,
            TxStatus::Confirmed {
                height: 0,
                index: 0,
            },
        ] {
            let directory = tempfile::tempdir().unwrap();
            let (wallet, operation) = journal_fixture(&directory.path().join("wallet.redb"));
            wallet
                .scan_compact(&CompactBlock {
                    height: 0,
                    hash: BlockHash::ZERO,
                    actions: vec![],
                })
                .unwrap();
            let mut source = PaymentSource {
                wallet: &wallet,
                operation: operation.id,
                status,
                reply: PaymentReply::Lost,
                submissions: vec![],
                requests: 0,
            };
            let txid = saved_payment_transaction(&operation).unwrap().txid();
            assert_eq!(
                submit_saved_payment(&mut source, &wallet, operation.clone())
                    .await
                    .unwrap(),
                txid.to_string()
            );
            assert!(source.submissions.is_empty());
            assert_eq!(source.requests, 1);
            let recorded = wallet.operation(operation.id).unwrap();
            assert_eq!(recorded.transaction, operation.transaction);
            assert_eq!(recorded.locked, vec![7]);
            if matches!(status, TxStatus::Confirmed { .. }) {
                assert!(matches!(recorded.status, OperationStatus::Confirmed { .. }));
                assert!(wallet.locked_positions().unwrap().is_empty());
            }
            let reused = prepare_payment_operation(
                &wallet,
                operation.recipients[0].clone(),
                false,
                100,
                |_| panic!("matching confirmed payments are retries too"),
            )
            .unwrap();
            assert_eq!(reused.id, operation.id);
        }
    }

    #[tokio::test]
    async fn payment_bad_acknowledgements_and_rejection_keep_the_signed_record_and_locks() {
        for reply in [
            PaymentReply::WrongTxid,
            PaymentReply::Rejected,
            PaymentReply::Lost,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let (wallet, operation) = journal_fixture(&directory.path().join("wallet.redb"));
            let mut source = PaymentSource {
                wallet: &wallet,
                operation: operation.id,
                status: TxStatus::Unknown,
                reply,
                submissions: vec![],
                requests: 0,
            };
            let error = submit_saved_payment(&mut source, &wallet, operation.clone())
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(
                &saved_payment_transaction(&operation)
                    .unwrap()
                    .txid()
                    .to_string()
            ));
            assert_eq!(wallet.operation(operation.id).unwrap(), operation);
            assert_eq!(wallet.locked_positions().unwrap(), vec![7]);
            assert_eq!(source.requests, 2);
            assert_eq!(source.submissions.len(), 1);
        }
    }

    #[tokio::test]
    async fn payment_structured_submit_errors_preserve_machine_readable_codes() {
        for (reply, code) in [
            (PaymentReply::Rejected, "stale_anchor"),
            (PaymentReply::WrongTxid, "invalid_response"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let (wallet, operation) = journal_fixture(&directory.path().join("wallet.redb"));
            let mut source = PaymentSource {
                wallet: &wallet,
                operation: operation.id,
                status: TxStatus::Unknown,
                reply,
                submissions: vec![],
                requests: 0,
            };
            let mut client = ApiClient::new(&mut source);
            assert!(matches!(
                submit_saved_payment_inner(&mut client, &wallet, &operation).await,
                Err(Error::Api(error)) if error.code == code && !error.retryable
            ));
            assert_eq!(source.submissions.len(), 1);
            assert_eq!(wallet.operation(operation.id).unwrap(), operation);
            assert_eq!(wallet.locked_positions().unwrap(), vec![7]);
        }
    }

    #[tokio::test]
    async fn payment_missing_malformed_or_mismatched_signed_record_never_reaches_rpc() {
        let directory = tempfile::tempdir().unwrap();
        let (wallet, operation) = journal_fixture(&directory.path().join("wallet.redb"));
        for raw in [
            None,
            Some(vec![1, 2]),
            Some({
                let mut bytes = journal_transaction().to_vec();
                bytes[2] = 1;
                bytes
            }),
        ] {
            let mut corrupt = operation.clone();
            corrupt.transaction = raw;
            wallet.put_operation(&corrupt).unwrap();
            let mut source = PaymentSource {
                wallet: &wallet,
                operation: operation.id,
                status: TxStatus::Unknown,
                reply: PaymentReply::Accepted,
                submissions: vec![],
                requests: 0,
            };
            assert!(submit_saved_payment(&mut source, &wallet, corrupt.clone())
                .await
                .is_err());
            assert_eq!(source.requests, 0);
            assert_eq!(wallet.operation(operation.id).unwrap(), corrupt);
            assert_eq!(wallet.locked_positions().unwrap(), vec![7]);
        }
    }

    #[tokio::test]
    async fn payment_confirmation_rollback_reactivates_saved_reservations_for_exact_retry() {
        let directory = tempfile::tempdir().unwrap();
        let (wallet, mut operation) = journal_fixture(&directory.path().join("wallet.redb"));
        for height in 0..=1 {
            wallet
                .scan_compact(&CompactBlock {
                    height,
                    hash: BlockHash::ZERO,
                    actions: vec![],
                })
                .unwrap();
        }
        operation.status = OperationStatus::Confirmed {
            txid: journal_transaction().txid(),
            height: 1,
        };
        wallet.put_operation(&operation).unwrap();
        assert!(wallet.locked_positions().unwrap().is_empty());
        wallet.rollback_to(0).unwrap();
        let reopened = wallet.operation(operation.id).unwrap();
        assert_eq!(reopened.transaction, operation.transaction);
        assert_eq!(wallet.locked_positions().unwrap(), vec![7]);
        let mut source = PaymentSource {
            wallet: &wallet,
            operation: operation.id,
            status: TxStatus::Unknown,
            reply: PaymentReply::Accepted,
            submissions: vec![],
            requests: 0,
        };
        assert_eq!(
            submit_saved_payment(&mut source, &wallet, reopened)
                .await
                .unwrap(),
            journal_transaction().txid().to_string()
        );
        assert_eq!(
            source.submissions,
            vec![to_hex(operation.transaction.as_deref().unwrap())]
        );
    }

    #[tokio::test]
    async fn payment_status_change_during_reconciliation_prevents_broadcast() {
        struct CancelDuringStatus<'a> {
            wallet: &'a Wallet,
            operation: u64,
            submissions: usize,
        }
        impl Control for CancelDuringStatus<'_> {
            async fn call(&mut self, line: &str) -> Result<String> {
                let request: crate::api::ApiRequest = serde_json::from_str(
                    line.strip_prefix("api ")
                        .expect("payment requests must use the structured API"),
                )
                .unwrap();
                assert_eq!(request.version, crate::api::API_VERSION);
                if request.method == "transaction_status" {
                    let mut changed = self.wallet.operation(self.operation)?;
                    let txid = saved_payment_transaction(&changed)?.txid();
                    assert_eq!(request.params, serde_json::json!({"txid":txid.to_string()}));
                    changed.status = OperationStatus::Cancelled;
                    self.wallet.put_operation(&changed)?;
                    Ok(serde_json::to_string(&crate::api::ApiReply::success(
                        request.id,
                        payment_status_result(txid, TxStatus::Unknown),
                    ))
                    .unwrap())
                } else {
                    assert_eq!(request.method, "submit");
                    self.submissions += 1;
                    Err(Error::Stopped)
                }
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let (wallet, operation) = journal_fixture(&directory.path().join("wallet.redb"));
        let mut source = CancelDuringStatus {
            wallet: &wallet,
            operation: operation.id,
            submissions: 0,
        };
        assert!(
            submit_saved_payment(&mut source, &wallet, operation.clone())
                .await
                .is_err()
        );
        assert_eq!(source.submissions, 0);
        assert!(matches!(
            wallet.operation(operation.id).unwrap().status,
            OperationStatus::Cancelled
        ));
    }

    #[test]
    fn payment_recovery_and_intentional_repeat_have_explicit_cli_options() {
        let command = Cli::try_parse_from([
            "kryptos",
            "send",
            "--wallet",
            "wallet.redb",
            "--to",
            "address",
            "--amount",
            "123",
            "--rpc",
            "node.onion:1",
            "--new-payment",
        ])
        .unwrap();
        assert!(matches!(
            command.command,
            Command::Send {
                new_payment: true,
                ..
            }
        ));
        let command = Cli::try_parse_from([
            "kryptos",
            "retry-send",
            "--wallet",
            "wallet.redb",
            "--operation",
            "1",
            "--rpc",
            "node.onion:1",
        ])
        .unwrap();
        assert!(matches!(
            command.command,
            Command::RetrySend { operation: 1, .. }
        ));
    }

    #[test]
    fn restore_requires_an_explicit_bounded_address_range() {
        let base = ["kryptos", "create", "--wallet", "unused.redb", "--phrase"];
        assert!(Cli::try_parse_from(base).is_err());
        for bound in ["0", "4095"] {
            assert!(
                Cli::try_parse_from(base.into_iter().chain(["--restore-through", bound])).is_ok()
            );
        }
        for bound in ["4096", "18446744073709551615"] {
            assert!(
                Cli::try_parse_from(base.into_iter().chain(["--restore-through", bound])).is_err()
            );
        }
        assert!(Cli::try_parse_from([
            "kryptos",
            "create",
            "--wallet",
            "unused.redb",
            "--sk",
            "00"
        ])
        .is_err());
    }

    #[test]
    fn receive_rotation_command_requires_an_explicit_boolean() {
        for value in ["true", "false"] {
            assert!(Cli::try_parse_from([
                "kryptos",
                "set-receive-rotation",
                "--wallet",
                "wallet.redb",
                "--enabled",
                value,
            ])
            .is_ok());
        }
        assert!(Cli::try_parse_from([
            "kryptos",
            "set-receive-rotation",
            "--wallet",
            "wallet.redb",
        ])
        .is_err());
    }

    struct SnapshotSource<'a> {
        wallet: &'a Wallet,
        blocks: Vec<Block>,
        light: bool,
        expected_next: u32,
        requests: Vec<u32>,
        fail_at: Option<u32>,
    }

    fn snapshot_request(line: &str) -> crate::api::ApiRequest {
        let json = line
            .strip_prefix("api ")
            .expect("wallet synchronization must use API v1, never legacy commands");
        let request: crate::api::ApiRequest = serde_json::from_str(json).unwrap();
        request.validate().unwrap();
        crate::api::parse_query(&request.method, request.params.clone()).unwrap();
        request
    }

    fn snapshot_reply(
        request: &crate::api::ApiRequest,
        result: std::result::Result<serde_json::Value, crate::api::ApiError>,
    ) -> String {
        let reply = match result {
            Ok(result) => crate::api::ApiReply::success(request.id, result),
            Err(error) => crate::api::ApiReply::failure(request.id, error),
        };
        serde_json::to_string(&reply).unwrap()
    }

    impl Control for SnapshotSource<'_> {
        fn close(&mut self) -> impl std::future::Future<Output = Result<()>> {
            assert_eq!(
                self.wallet.next_height().unwrap(),
                self.expected_next,
                "end-of-session must precede private scanning"
            );
            std::future::ready(Ok(()))
        }

        fn call(&mut self, line: &str) -> impl std::future::Future<Output = Result<String>> {
            std::future::ready((|| {
                // Invariant: no note scanning or database update between requests.
                assert_eq!(self.wallet.next_height().unwrap(), self.expected_next);
                let request = snapshot_request(line);
                let tip = self.blocks.last().unwrap();
                let result = match request.method.as_str() {
                    "status" => serde_json::json!({
                        "height":tip.header().height,"hash":tip.hash().to_string(),
                        "peers":0,"mempool":0,"mined":0,"in_chain":0,"syncing":false,
                    }),
                    "header" | "block" => {
                        let height =
                            u32::try_from(request.params["height"].as_u64().unwrap()).unwrap();
                        let Some(block) = self.blocks.get(height as usize) else {
                            return Ok(snapshot_reply(
                                &request,
                                Err(crate::api::ApiError::not_found("header not found")),
                            ));
                        };
                        if request.method == "header" {
                            crate::api::header_json(block.header())
                        } else {
                            assert!(!self.light);
                            self.requests.push(height);
                            if self.fail_at == Some(height) {
                                return Err(Error::Stopped);
                            }
                            serde_json::json!({"height":height,"hash":block.hash().to_string(),
                                "hex":to_hex(&block.to_vec()),"canonical":true})
                        }
                    }
                    "compact_range" => {
                        assert!(self.light);
                        let start =
                            u32::try_from(request.params["start"].as_u64().unwrap()).unwrap();
                        let count =
                            u32::try_from(request.params["count"].as_u64().unwrap()).unwrap();
                        assert!(count > 0 && count <= crate::api::MAX_COMPACT_RANGE_COUNT);
                        if request.params["tip_hash"].as_str().unwrap() != tip.hash().to_string() {
                            return Ok(snapshot_reply(
                                &request,
                                Err(crate::api::ApiError::chain_changed()),
                            ));
                        }
                        let mut page =
                            crate::api::CompactPage::new(start, tip.header().height, tip.hash());
                        for height in start..start.saturating_add(count) {
                            let Some(block) = self.blocks.get(height as usize) else {
                                break;
                            };
                            self.requests.push(height);
                            if self.fail_at == Some(height) {
                                return Err(Error::Stopped);
                            }
                            if !page.push(
                                height,
                                block.hash(),
                                &CompactBlock::from_block(block)?.to_vec(),
                            )? {
                                break;
                            }
                        }
                        page.finish()?
                    }
                    other => panic!("unexpected synchronization API method {other}"),
                };
                Ok(snapshot_reply(&request, Ok(result)))
            })())
        }
    }

    struct ReorgSource<'a> {
        source: SnapshotSource<'a>,
        rewind_next: u32,
    }

    impl Control for ReorgSource<'_> {
        async fn close(&mut self) -> Result<()> {
            self.source.close().await
        }

        async fn call(&mut self, line: &str) -> Result<String> {
            let request = snapshot_request(line);
            if matches!(request.method.as_str(), "block" | "compact_range") {
                self.source.expected_next = self.rewind_next;
            }
            self.source.call(line).await
        }
    }

    #[tokio::test]
    async fn missing_birthday_frontier_replays_from_genesis() {
        struct PrunedSource<'a>(SnapshotSource<'a>);

        impl Control for PrunedSource<'_> {
            async fn close(&mut self) -> Result<()> {
                self.0.close().await
            }

            async fn call(&mut self, line: &str) -> Result<String> {
                let request = snapshot_request(line);
                if request.method == "scan_checkpoint" {
                    assert_eq!(request.params, serde_json::json!({"height":1}));
                    assert_eq!(self.0.wallet.next_height()?, 2);
                    self.0.expected_next = 0;
                    let error = if self.0.light {
                        crate::api::ApiError::data_unavailable("frontier pruned")
                    } else {
                        crate::api::ApiError::not_found("frontier unavailable")
                    };
                    return Ok(snapshot_reply(&request, Err(error)));
                }
                self.0.call(line).await
            }
        }

        for light in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let first = genesis(&Network::Testnet.params());
            let wallet = Wallet::create_with_birthday(
                dir.path().join("wallet.redb"),
                &SpendingKey::from_bytes([42; 32]),
                first.hash(),
                b"wallet test password",
                2,
                &mut rand::rngs::OsRng,
            )
            .unwrap();
            let mut blocks = vec![first];
            extend_empty_blocks(&mut blocks, 2, 0);
            let mut source = PrunedSource(SnapshotSource {
                wallet: &wallet,
                blocks,
                light,
                expected_next: 2,
                requests: vec![],
                fail_at: None,
            });
            assert_eq!(sync_wallet(&mut source, &wallet, light).await.unwrap(), 2);
            assert_eq!(source.0.requests, vec![0, 1, 2]);
            assert_eq!(wallet.scan_start_height().unwrap(), 0);
            assert_eq!(
                wallet.scanned_hash(2).unwrap(),
                Some(source.0.blocks[2].hash())
            );
        }
    }

    #[tokio::test]
    async fn noncanonical_birthday_frontier_replays_from_genesis() {
        for light in [false, true] {
            for shorter in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let first = genesis(&Network::Testnet.params());
                let wallet = Wallet::create_with_birthday(
                    dir.path().join("wallet.redb"),
                    &SpendingKey::from_bytes([43; 32]),
                    first.hash(),
                    b"wallet test password",
                    2,
                    &mut rand::rngs::OsRng,
                )
                .unwrap();
                let mut old_tree = storage::tree::CommitmentTree::empty();
                let mut commitment = [0; 32];
                commitment[0] = 1;
                old_tree
                    .append(&crypto::commitment::NoteCommitment::from_bytes(&commitment).unwrap())
                    .unwrap();
                let old_base = protocol::block::empty_header(1, first.hash(), old_tree.root());
                wallet
                    .initialize_scan_checkpoint(&old_base, old_tree.frontier())
                    .unwrap();
                let old_tip = Block::new(
                    protocol::block::empty_header(2, old_base.hash(), old_tree.root()),
                    vec![],
                );
                if light {
                    wallet
                        .scan_compact(&CompactBlock::from_block(&old_tip).unwrap())
                        .unwrap();
                } else {
                    wallet.scan(&old_tip).unwrap();
                }
                assert_eq!(wallet.scan_base().unwrap(), Some((1, old_base.hash())));
                assert_eq!(wallet.tree_size().unwrap(), 1);

                let mut blocks = vec![first];
                if !shorter {
                    for height in 1..=2 {
                        let parent = blocks.last().unwrap();
                        blocks.push(Block::new(
                            protocol::block::empty_header(
                                height,
                                parent.hash(),
                                parent.header().commitment_root,
                            ),
                            vec![],
                        ));
                    }
                    assert_ne!(blocks[1].hash(), old_base.hash());
                }
                let tip = blocks.last().unwrap().header().height;
                let mut reorg = ReorgSource {
                    source: SnapshotSource {
                        wallet: &wallet,
                        blocks,
                        light,
                        expected_next: 3,
                        requests: vec![],
                        fail_at: None,
                    },
                    rewind_next: 0,
                };
                assert_eq!(sync_wallet(&mut reorg, &wallet, light).await.unwrap(), tip);
                let source = reorg.source;
                assert_eq!(source.requests, (0..=tip).collect::<Vec<_>>());
                assert_eq!(wallet.scan_base().unwrap(), None);
                assert_eq!(wallet.scan_start_height().unwrap(), 0);
                assert_eq!(wallet.tree_size().unwrap(), 0);
                assert_eq!(wallet.next_height().unwrap(), tip + 1);
                assert_eq!(
                    wallet.scanned_hash(tip).unwrap(),
                    Some(source.blocks[tip as usize].hash())
                );
            }
        }
    }

    fn extend_empty_blocks(blocks: &mut Vec<Block>, tip: u32, timestamp_offset: u64) {
        while let Some(parent) = blocks.last().filter(|block| block.header().height < tip) {
            let mut header = protocol::block::empty_header(
                parent.header().height.saturating_add(1),
                parent.hash(),
                parent.header().commitment_root,
            );
            header.timestamp = header.timestamp.saturating_add(timestamp_offset);
            blocks.push(Block::new(header, vec![]));
        }
    }

    #[tokio::test]
    async fn full_snapshot_rejects_a_transient_fork_before_scanning() {
        struct TransientFork<'a> {
            source: SnapshotSource<'a>,
            alternate: Option<Block>,
        }

        impl Control for TransientFork<'_> {
            async fn close(&mut self) -> Result<()> {
                self.source.close().await
            }

            async fn call(&mut self, line: &str) -> Result<String> {
                let request = snapshot_request(line);
                let response = self.source.call(line).await?;
                if request.method == "block" && request.params["height"] == 1 {
                    if let Some(block) = self.alternate.take() {
                        return Ok(snapshot_reply(
                            &request,
                            Ok(serde_json::json!({
                                "height":1,"hash":block.hash().to_string(),
                                "hex":to_hex(&block.to_vec()),"canonical":true,
                            })),
                        ));
                    }
                }
                Ok(response)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let first = genesis(&Network::Testnet.params());
        let wallet = Wallet::create(
            dir.path().join("wallet.redb"),
            &SpendingKey::from_bytes([47; 32]),
            first.hash(),
            b"wallet test password",
            &mut rand::rngs::OsRng,
        )
        .unwrap();
        let mut blocks = vec![first.clone()];
        extend_empty_blocks(&mut blocks, 3, 0);
        let mut fork = vec![first];
        extend_empty_blocks(&mut fork, 1, 1);
        assert_ne!(blocks[1].hash(), fork[1].hash());
        let mut source = TransientFork {
            source: SnapshotSource {
                wallet: &wallet,
                blocks,
                light: false,
                expected_next: 0,
                requests: vec![],
                fail_at: None,
            },
            alternate: fork.pop(),
        };

        assert!(matches!(sync_wallet(&mut source, &wallet, false).await,
            Err(Error::Argument(reason)) if reason == "chain changed during wallet snapshot download"));
        assert_eq!(wallet.next_height().unwrap(), 0);
        assert_eq!(wallet.scanned_hash(0).unwrap(), None);
        assert_eq!(sync_wallet(&mut source, &wallet, false).await.unwrap(), 3);
        for block in &source.source.blocks {
            assert_eq!(
                wallet.scanned_hash(block.header().height).unwrap(),
                Some(block.hash())
            );
        }
    }

    #[tokio::test]
    async fn full_snapshot_extends_the_saved_scan_or_birthday_parent() {
        struct TransientParent<'a> {
            source: SnapshotSource<'a>,
            parent: Block,
        }

        impl Control for TransientParent<'_> {
            async fn close(&mut self) -> Result<()> {
                self.source.close().await
            }

            async fn call(&mut self, line: &str) -> Result<String> {
                let request = snapshot_request(line);
                let response = self.source.call(line).await?;
                if request.method == "header" && request.params["height"] == 1 {
                    return Ok(snapshot_reply(
                        &request,
                        Ok(crate::api::header_json(self.parent.header())),
                    ));
                }
                Ok(response)
            }
        }

        for birthday in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (first, tree) = chain::genesis::genesis_with_tree(&Network::Testnet.params());
            let wallet = Wallet::create_with_birthday(
                dir.path().join("wallet.redb"),
                &SpendingKey::from_bytes([48; 32]),
                first.hash(),
                b"wallet test password",
                if birthday { 2 } else { 0 },
                &mut rand::rngs::OsRng,
            )
            .unwrap();
            let mut blocks = vec![first.clone()];
            extend_empty_blocks(&mut blocks, 3, 0);
            let mut fork = vec![first.clone()];
            extend_empty_blocks(&mut fork, 1, 1);
            let parent = fork.pop().unwrap();
            if birthday {
                wallet
                    .initialize_scan_checkpoint(parent.header(), tree.frontier())
                    .unwrap();
            } else {
                wallet.scan(&first).unwrap();
                wallet.scan(&parent).unwrap();
            }
            let mut source = TransientParent {
                source: SnapshotSource {
                    wallet: &wallet,
                    blocks,
                    light: false,
                    expected_next: 2,
                    requests: vec![],
                    fail_at: None,
                },
                parent,
            };

            assert!(
                matches!(sync_wallet(&mut source, &wallet, false).await,
                Err(Error::Argument(reason)) if reason == "chain changed during wallet snapshot download"),
                "birthday: {birthday}"
            );
            assert_eq!(wallet.next_height().unwrap(), 2);
            assert_eq!(wallet.scanned_hash(1).unwrap(), Some(source.parent.hash()));
            assert_eq!(wallet.scanned_hash(2).unwrap(), None);
        }
    }

    #[tokio::test]
    async fn reorg_during_snapshot_download_does_not_scan_mixed_blocks() {
        struct SwitchingSource<'a>(SnapshotSource<'a>);

        impl Control for SwitchingSource<'_> {
            async fn close(&mut self) -> Result<()> {
                self.0.close().await
            }

            async fn call(&mut self, line: &str) -> Result<String> {
                let mut request = snapshot_request(line);
                if (request.method == "block" && request.params["height"] == 2)
                    || (request.method == "compact_range" && request.params["start"] == 2)
                {
                    self.0.blocks.truncate(1);
                    extend_empty_blocks(&mut self.0.blocks, 3, 1);
                }
                if request.method == "compact_range" && request.params["start"] == 0 {
                    request.params["count"] = serde_json::json!(2);
                    return self
                        .0
                        .call(&format!("api {}", serde_json::to_string(&request).unwrap()))
                        .await;
                }
                self.0.call(line).await
            }
        }

        for light in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let first = genesis(&Network::Testnet.params());
            let wallet = Wallet::create(
                dir.path().join("wallet.redb"),
                &SpendingKey::from_bytes([42; 32]),
                first.hash(),
                b"wallet test password",
                &mut rand::rngs::OsRng,
            )
            .unwrap();
            let mut blocks = vec![first];
            extend_empty_blocks(&mut blocks, 3, 0);
            let mut source = SwitchingSource(SnapshotSource {
                wallet: &wallet,
                blocks,
                light,
                expected_next: 0,
                requests: vec![],
                fail_at: None,
            });
            let error = sync_wallet(&mut source, &wallet, light).await.unwrap_err();
            assert!(match error {
                Error::Argument(reason) =>
                    reason == "chain changed during wallet snapshot download",
                Error::Api(error) => error.code == "chain_changed",
                _ => false,
            });
            assert_eq!(wallet.next_height().unwrap(), 0);
            assert_eq!(sync_wallet(&mut source, &wallet, light).await.unwrap(), 3);
            assert_eq!(
                wallet.scanned_hash(1).unwrap(),
                Some(source.0.blocks[1].hash())
            );
        }
    }

    #[tokio::test]
    async fn sync_downloads_before_scanning_and_replays_reorganizations() {
        for light in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let first = genesis(&Network::Testnet.params());
            let wallet = Wallet::create(
                dir.path().join("wallet.redb"),
                &SpendingKey::from_bytes([42; 32]),
                first.hash(),
                b"wallet test password",
                &mut rand::rngs::OsRng,
            )
            .unwrap();
            let mut blocks = vec![first];
            extend_empty_blocks(&mut blocks, 5, 0);
            let mut source = SnapshotSource {
                wallet: &wallet,
                blocks,
                light,
                expected_next: 0,
                requests: vec![],
                fail_at: Some(1),
            };
            assert!(sync_wallet(&mut source, &wallet, light).await.is_err());
            assert_eq!(
                wallet.next_height().unwrap(),
                0,
                "failed download must not scan a prefix"
            );
            source.requests.clear();
            source.fail_at = None;
            assert_eq!(sync_wallet(&mut source, &wallet, light).await.unwrap(), 5);
            assert_eq!(source.requests, (0..=5).collect::<Vec<_>>());

            // The next batch touches the first. Both form a single history.
            extend_empty_blocks(&mut source.blocks, 10, 0);
            source.expected_next = 6;
            source.requests.clear();
            assert_eq!(sync_wallet(&mut source, &wallet, light).await.unwrap(), 10);
            assert_eq!(source.requests, (6..=10).collect::<Vec<_>>());
            for block in &source.blocks {
                assert_eq!(
                    wallet.scanned_hash(block.header().height).unwrap(),
                    Some(block.hash())
                );
            }
            source.expected_next = 11;
            source.requests.clear();
            assert_eq!(sync_wallet(&mut source, &wallet, light).await.unwrap(), 10);
            assert!(
                source.requests.is_empty(),
                "up-to-date wallets do not fetch blocks"
            );

            // Both tips are at 10. The fork at block 5 is inside the scanned
            // range; its common block 4 plus the six-block margin retains
            // genesis and replays starting at block 1.
            source.blocks.truncate(5);
            extend_empty_blocks(&mut source.blocks, 10, 1);
            let mut reorg = ReorgSource {
                source,
                rewind_next: 1,
            };
            assert_eq!(sync_wallet(&mut reorg, &wallet, light).await.unwrap(), 10);
            assert_eq!(reorg.source.requests, (1..=10).collect::<Vec<_>>());
            assert_eq!(wallet.next_height().unwrap(), 11);
            for block in &reorg.source.blocks {
                assert_eq!(
                    wallet.scanned_hash(block.header().height).unwrap(),
                    Some(block.hash())
                );
            }
        }
    }

    #[tokio::test]
    async fn light_sync_follows_compact_page_cursors_across_more_than_32_blocks() {
        struct PagedSource<'a> {
            source: SnapshotSource<'a>,
            limit: u32,
            pages: Vec<(u32, u32)>,
        }

        impl Control for PagedSource<'_> {
            async fn close(&mut self) -> Result<()> {
                self.source.close().await
            }

            async fn call(&mut self, line: &str) -> Result<String> {
                let mut request = snapshot_request(line);
                if request.method == "compact_range" {
                    let start = u32::try_from(request.params["start"].as_u64().unwrap()).unwrap();
                    let count = u32::try_from(request.params["count"].as_u64().unwrap()).unwrap();
                    self.pages.push((start, count));
                    // A range can end before the requested count, such as at its byte budget.
                    request.params["count"] = serde_json::json!(count.min(self.limit));
                    return self
                        .source
                        .call(&format!("api {}", serde_json::to_string(&request).unwrap()))
                        .await;
                }
                self.source.call(line).await
            }
        }

        for limit in [32, 7] {
            let dir = tempfile::tempdir().unwrap();
            let first = genesis(&Network::Testnet.params());
            let wallet = Wallet::create(
                dir.path().join("wallet.redb"),
                &SpendingKey::from_bytes([44; 32]),
                first.hash(),
                b"wallet test password",
                &mut rand::rngs::OsRng,
            )
            .unwrap();
            let mut blocks = vec![first];
            extend_empty_blocks(&mut blocks, 64, 0);
            let mut source = PagedSource {
                source: SnapshotSource {
                    wallet: &wallet,
                    blocks,
                    light: true,
                    expected_next: 0,
                    requests: vec![],
                    fail_at: None,
                },
                limit,
                pages: vec![],
            };
            assert_eq!(sync_wallet(&mut source, &wallet, true).await.unwrap(), 64);
            assert_eq!(source.source.requests, (0..=64).collect::<Vec<_>>());
            let expected_pages = (0..=64)
                .step_by(limit as usize)
                .map(|start| (start, (65 - start).min(32)))
                .collect::<Vec<_>>();
            assert_eq!(source.pages, expected_pages);
            assert_eq!(wallet.next_height().unwrap(), 65);
            assert_eq!(
                wallet.scanned_hash(64).unwrap(),
                Some(source.source.blocks[64].hash())
            );
        }
    }

    #[tokio::test]
    async fn structured_scan_queries_fall_back_only_for_missing_retained_data() {
        struct QueryFailure(&'static str);

        impl Control for QueryFailure {
            fn call(
                &mut self,
                line: &str,
            ) -> impl std::future::Future<Output = Result<String>> + Send {
                let request = snapshot_request(line);
                assert!(matches!(
                    request.method.as_str(),
                    "header" | "scan_checkpoint"
                ));
                assert_eq!(request.params, serde_json::json!({"height":7}));
                std::future::ready(Ok(snapshot_reply(
                    &request,
                    Err(crate::api::ApiError::new(self.0, "query failed", false)),
                )))
            }
        }

        for code in [
            "not_found",
            "data_unavailable",
            "busy",
            "timeout",
            "method_not_found",
        ] {
            let mut client = ApiClient::new(QueryFailure(code));
            let checkpoint = fetch_scan_checkpoint(&mut client, 7).await;
            if matches!(code, "not_found" | "data_unavailable") {
                assert!(checkpoint.unwrap().is_none());
            } else {
                assert!(matches!(checkpoint, Err(Error::Api(error)) if error.code == code));
            }
            let hash = fetch_hash(&mut client, 7).await;
            if code == "not_found" {
                assert!(hash.unwrap().is_none());
            } else {
                assert!(matches!(hash, Err(Error::Api(error)) if error.code == code));
            }
        }
    }

    #[tokio::test]
    async fn malformed_compact_pages_fail_before_any_private_scanning() {
        struct CorruptSource<'a> {
            source: SnapshotSource<'a>,
            corruption: &'static str,
        }

        impl Control for CorruptSource<'_> {
            async fn close(&mut self) -> Result<()> {
                self.source.close().await
            }

            async fn call(&mut self, line: &str) -> Result<String> {
                let request = snapshot_request(line);
                let response = self.source.call(line).await?;
                if request.method != "compact_range" {
                    return Ok(response);
                }
                let mut reply: crate::api::ApiReply = serde_json::from_str(&response).unwrap();
                let result = reply.result.as_mut().unwrap();
                match self.corruption {
                    "tip_height" => result["tip_height"] = serde_json::json!(4),
                    "byte_count" => result["bytes"] = serde_json::json!(0),
                    "cursor" => result["next_start"] = serde_json::json!(0),
                    "item_height" => result["blocks"][0]["height"] = serde_json::json!(1),
                    "item_hash" => result["blocks"][0]["hash"] = serde_json::json!("ff".repeat(32)),
                    _ => unreachable!(),
                }
                Ok(serde_json::to_string(&reply).unwrap())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let first = genesis(&Network::Testnet.params());
        let wallet = Wallet::create(
            dir.path().join("wallet.redb"),
            &SpendingKey::from_bytes([45; 32]),
            first.hash(),
            b"wallet test password",
            &mut rand::rngs::OsRng,
        )
        .unwrap();
        let mut blocks = vec![first];
        extend_empty_blocks(&mut blocks, 3, 0);
        for corruption in [
            "tip_height",
            "byte_count",
            "cursor",
            "item_height",
            "item_hash",
        ] {
            let mut source = CorruptSource {
                source: SnapshotSource {
                    wallet: &wallet,
                    blocks: blocks.clone(),
                    light: true,
                    expected_next: 0,
                    requests: vec![],
                    fail_at: None,
                },
                corruption,
            };
            assert!(
                sync_wallet(&mut source, &wallet, true).await.is_err(),
                "{corruption}"
            );
            assert_eq!(wallet.next_height().unwrap(), 0, "{corruption}");
        }
    }

    #[tokio::test]
    async fn final_canonical_tip_recheck_prevents_scanning_a_retired_snapshot() {
        struct RetiringSource<'a>(SnapshotSource<'a>);

        impl Control for RetiringSource<'_> {
            async fn close(&mut self) -> Result<()> {
                self.0.close().await
            }

            async fn call(&mut self, line: &str) -> Result<String> {
                let request = snapshot_request(line);
                if request.method == "header" && request.params["height"] == 3 {
                    self.0.blocks.truncate(1);
                    extend_empty_blocks(&mut self.0.blocks, 3, 1);
                }
                self.0.call(line).await
            }
        }

        for light in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let first = genesis(&Network::Testnet.params());
            let wallet = Wallet::create(
                dir.path().join("wallet.redb"),
                &SpendingKey::from_bytes([46; 32]),
                first.hash(),
                b"wallet test password",
                &mut rand::rngs::OsRng,
            )
            .unwrap();
            let mut blocks = vec![first];
            extend_empty_blocks(&mut blocks, 3, 0);
            let mut source = RetiringSource(SnapshotSource {
                wallet: &wallet,
                blocks,
                light,
                expected_next: 0,
                requests: vec![],
                fail_at: None,
            });
            assert!(matches!(sync_wallet(&mut source, &wallet, light).await,
                Err(Error::Argument(reason)) if reason == "chain changed during wallet snapshot download"));
            assert_eq!(source.0.requests, vec![0, 1, 2, 3]);
            assert_eq!(wallet.next_height().unwrap(), 0);
        }
    }

    #[test]
    fn nodes_use_the_default_or_given_datadir() {
        let dir = tempfile::tempdir().unwrap();
        let chain = dir.path().join("nested").join("chain");
        let resolved = node_datadir(Some(chain.clone()), Network::Testnet).unwrap();
        assert_eq!(resolved, chain.clone());
        assert!(chain.is_dir());
    }

    #[test]
    fn mining_requires_peers_and_has_no_bootstrap_option() {
        assert!(Cli::try_parse_from(["kryptos", "run", "--bootstrap-mining"]).is_err());
        let cli = Cli::try_parse_from(["kryptos", "run"]).unwrap();
        let Command::Run(RunArgs {
            mining_min_peers, ..
        }) = cli.command
        else {
            panic!("run command")
        };
        assert_eq!(mining_min_peers, 1);
    }

    #[test]
    fn embedded_tor_cli_has_no_daemon_or_direct_transport_options() {
        for flag in [
            "--advertise",
            "--proxy",
            "--listen",
            "--socks-port",
            "--tor-binary",
            "--tor-external",
        ] {
            assert!(Cli::try_parse_from(["kryptos", "run", flag, "127.0.0.1:9050"]).is_err());
        }
        let target = p2p::address::NetAddr::TorV3([9; 32]).endpoint(19000);
        let cli = Cli::try_parse_from([
            "kryptos",
            "run",
            "--addnode",
            &target,
            "--addnode",
            &target,
            "--no-seeds",
        ])
        .unwrap();
        let Command::Run(RunArgs {
            no_p2p,
            no_seeds,
            addnode,
            max_outbound,
            p2p_port,
            ..
        }) = cli.command
        else {
            panic!("run command")
        };
        assert!(!no_p2p);
        assert!(no_seeds);
        assert_eq!(addnode.len(), 2);
        assert_eq!(max_outbound, 8);
        assert_eq!(p2p_port, crate::config::DEFAULT_P2P_PORT);
        assert!(Cli::try_parse_from(["kryptos", "status"]).is_err());
    }

    #[test]
    fn tor_deadlines_and_circuit_settings_are_configurable() {
        let cli = Cli::try_parse_from([
            "kryptos",
            "run",
            "--connect-timeout",
            "45",
            "--handshake-timeout",
            "75",
            "--idle-timeout",
            "1200",
            "--message-timeout",
            "180",
            "--tor-bootstrap-timeout",
            "240",
            "--tor-circuit-request-timeout",
            "50",
            "--tor-intro-rendezvous-attempts",
            "2",
            "--retry-initial",
            "90",
            "--retry-max",
            "1800",
        ])
        .unwrap();
        let Command::Run(RunArgs {
            connect_timeout,
            handshake_timeout,
            idle_timeout,
            message_timeout,
            tor_bootstrap_timeout,
            tor_circuit_request_timeout,
            tor_intro_rendezvous_attempts,
            retry_initial,
            retry_max,
            ..
        }) = cli.command
        else {
            panic!("run command")
        };
        assert_eq!(
            (
                connect_timeout,
                handshake_timeout,
                idle_timeout,
                message_timeout
            ),
            (45, 75, 1200, 180)
        );
        assert_eq!(
            (
                tor_bootstrap_timeout,
                tor_circuit_request_timeout,
                tor_intro_rendezvous_attempts
            ),
            (240, 50, 2)
        );
        assert_eq!((retry_initial, retry_max), (90, 1800));
    }

    /// The network a parsed command is for, if it takes one.
    fn network_of_command(command: &Command) -> Option<Network> {
        match command {
            Command::Run(RunArgs { network, .. })
            | Command::WalletApi(crate::wallet_api::WalletApiOptions { network, .. })
            | Command::Keygen { network }
            | Command::Scan { network, .. }
            | Command::Create { network, .. }
            | Command::BackupWallet { network, .. }
            | Command::RestoreWallet { network, .. }
            | Command::Address { network, .. }
            | Command::SetReceiveRotation { network, .. } => Some(*network),
            _ => None,
        }
    }

    #[test]
    fn wallet_backup_and_restore_commands_preserve_state_without_overwrite() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("original.redb");
        let backup = directory.path().join("backup.json");
        let restored = directory.path().join("restored.redb");
        let genesis = genesis(&Network::Testnet.params()).hash();
        let mut rng = rand::rngs::OsRng;
        let wallet = Wallet::create(
            &original,
            &SpendingKey::random(&mut rng),
            genesis,
            b"wallet test password",
            &mut rng,
        )
        .unwrap();
        wallet.new_address("retained label").unwrap();
        let expected = wallet.backup_json().unwrap();
        drop(wallet);
        assert!(open_wallet_file(&original, genesis, b"wrong password").is_err());
        let wallet = open_wallet_file(&original, genesis, b"wallet test password").unwrap();
        write_wallet_backup(&wallet, &backup).unwrap();
        assert_eq!(std::fs::read(&backup).unwrap(), expected);
        assert!(write_wallet_backup(&wallet, &backup).is_err());
        assert_eq!(std::fs::read(&backup).unwrap(), expected);
        drop(wallet);
        assert!(
            restore_wallet_file(&backup, &restored, Network::Mainnet, b"restore password").is_err()
        );
        assert!(!restored.exists());
        restore_wallet_file(&backup, &restored, Network::Testnet, b"restore password").unwrap();
        assert!(open_wallet_file(&restored, genesis, b"wallet test password").is_err());
        let wallet = open_wallet_file(&restored, genesis, b"restore password").unwrap();
        assert_eq!(wallet.backup_json().unwrap(), expected);
        drop(wallet);
        assert!(
            restore_wallet_file(&backup, &restored, Network::Testnet, b"another password").is_err()
        );
        assert_eq!(
            Wallet::open(&restored, genesis, b"restore password")
                .unwrap()
                .backup_json()
                .unwrap(),
            expected
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(backup).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn run_flags_convert_directly_to_node_configuration() {
        use std::time::Duration;

        let directory = tempfile::tempdir().unwrap();
        let datadir = directory.path().join("node");
        let missing_wallet = directory.path().join("not-used.redb");
        let log_file = directory.path().join("node.log");
        let target = p2p::address::NetAddr::TorV3([11; 32]).endpoint(19001);
        let seed = p2p::address::NetAddr::TorV3([12; 32]).endpoint(19002);
        let extra = p2p::address::NetAddr::TorV3([13; 32]).endpoint(19003);
        let address = WalletKeys::from_spending_key(SpendingKey::from_bytes([95; 32]))
            .unwrap()
            .default_address()
            .unwrap();
        let payout = address.encode(Network::Testnet.address_network());
        let Command::Run(args) = Cli::try_parse_from([
            "kryptos",
            "run",
            "--network",
            "test",
            "--datadir",
            datadir.to_str().unwrap(),
            "--no-p2p",
            "--connect",
            &target,
            "--seed",
            &seed,
            "--addnode",
            &extra,
            "--no-seeds",
            "--max-outbound",
            "9",
            "--p2p-port",
            "19011",
            "--connect-timeout",
            "45",
            "--handshake-timeout",
            "75",
            "--idle-timeout",
            "1200",
            "--message-timeout",
            "180",
            "--sync-response-timeout",
            "90",
            "--tor-bootstrap-timeout",
            "240",
            "--tor-service-startup-timeout",
            "1300",
            "--tor-circuit-request-timeout",
            "50",
            "--tor-circuit-request-attempts",
            "4",
            "--tor-intro-rendezvous-attempts",
            "2",
            "--tor-max-circuit-dirtiness",
            "700",
            "--tor-disused-circuit-timeout",
            "3700",
            "--retry-initial",
            "90",
            "--retry-max",
            "1800",
            "--max-inbound",
            "14",
            "--mine",
            &payout,
            "--wallet",
            missing_wallet.to_str().unwrap(),
            "--mining-threads",
            "3",
            "--mining-min-peers",
            "2",
            "--mining-ready-secs",
            "11",
            "--rpc",
            "127.0.0.1:18555",
            "--rpc-token",
            "configuration-test-token",
            "--blocknotify",
            "echo %s",
            "--log-level",
            "debug",
            "--log-file",
            log_file.to_str().unwrap(),
        ])
        .unwrap()
        .command
        else {
            panic!("run command")
        };
        let config = Config::try_from(args).unwrap();
        assert_eq!(config.network, Network::Testnet);
        assert_eq!(config.datadir, datadir);
        assert!(config.datadir.is_dir());
        assert!(!config.cleanup_datadir);
        assert!(!config.offline);
        assert!(!config.p2p);
        assert_eq!(config.connect, vec![target, seed]);
        assert_eq!(config.addnode, vec![extra]);
        assert!(config.no_seeds);
        assert_eq!(config.max_outbound, 9);
        assert_eq!(config.max_inbound, 14);
        assert_eq!(config.tor.p2p_port, 19011);
        assert_eq!(
            config.tor.settings,
            crate::tor::TorSettings {
                connect_timeout: Duration::from_secs(45),
                handshake_timeout: Duration::from_secs(75),
                idle_timeout: Duration::from_secs(1200),
                message_timeout: Duration::from_secs(180),
                sync_response_timeout: Duration::from_secs(90),
                bootstrap_timeout: Duration::from_secs(240),
                service_startup_timeout: Duration::from_secs(1300),
                circuit_request_timeout: Duration::from_secs(50),
                circuit_request_attempts: 4,
                intro_rendezvous_attempts: 2,
                max_circuit_dirtiness: Duration::from_secs(700),
                disused_circuit_timeout: Duration::from_secs(3700),
                retry_initial: Duration::from_secs(90),
                retry_max: Duration::from_secs(1800),
            }
        );
        assert_eq!(config.mine_to, Some(address));
        assert_eq!(config.mining_threads, 3);
        assert_eq!(config.mining_min_peers, 2);
        assert_eq!(config.mining_ready_secs, 11);
        assert_eq!(config.rpc, Some("127.0.0.1:18555".parse().unwrap()));
        assert!(config
            .rpc_token
            .as_ref()
            .unwrap()
            .matches("configuration-test-token"));
        assert_eq!(config.block_notify.as_deref(), Some("echo %s"));
        assert!(
            !log_file.exists(),
            "configuration conversion does not initialize logging"
        );
        config.validate().unwrap();
    }

    #[test]
    fn wallet_api_command_retains_file_tokens_and_optional_client_directory() {
        let argv = [
            "kryptos",
            "wallet-api",
            "--wallet",
            "wallet.redb",
            "--token-file",
            "wallet.token",
            "--rpc",
            "node.onion:19000",
            "--rpc-token-file",
            "node.token",
        ];
        let Command::WalletApi(options) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("wallet API command")
        };
        assert_eq!(options.network, Network::Mainnet);
        assert_eq!(options.wallet, PathBuf::from("wallet.redb"));
        assert_eq!(options.token_file, PathBuf::from("wallet.token"));
        assert_eq!(options.rpc_token_file, PathBuf::from("node.token"));
        assert!(options.datadir.is_none());
        let Command::WalletApi(options) = Cli::try_parse_from(argv.into_iter().chain([
            "--network",
            "test",
            "--datadir",
            "client-state",
        ]))
        .unwrap()
        .command
        else {
            panic!("wallet API command")
        };
        assert_eq!(options.network, Network::Testnet);
        assert_eq!(options.datadir, Some(PathBuf::from("client-state")));
        assert!(Cli::try_parse_from(["kryptos", "wallet-api"]).is_err());
        assert!(
            Cli::try_parse_from(argv.into_iter().chain(["--rpc-token", "inline-token"])).is_err()
        );
    }

    #[test]
    fn sensitive_exports_are_private_and_never_overwrite_existing_files() {
        let directory = tempfile::tempdir().unwrap();
        for (name, prefix) in [
            ("view-key.json", ".kryptos-view-key-"),
            ("wallet.json", ".kryptos-wallet-backup-"),
        ] {
            let path = directory.path().join(name);
            write_sensitive_file(&path, b"original secret", prefix).unwrap();
            assert!(write_sensitive_file(&path, b"replacement secret", prefix).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), b"original secret");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn every_command_defaults_to_the_main_network() {
        for argv in [
            &["kryptos", "run"][..],
            &["kryptos", "keygen"],
            &["kryptos", "scan"],
            &["kryptos", "create", "--wallet", "w"],
            &["kryptos", "address", "--wallet", "w"],
            &[
                "kryptos",
                "backupwallet",
                "--wallet",
                "w",
                "--out",
                "backup.json",
            ],
            &[
                "kryptos",
                "restorewallet",
                "--backup",
                "backup.json",
                "--wallet",
                "w",
            ],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            assert_eq!(
                network_of_command(&cli.command),
                Some(Network::Mainnet),
                "{argv:?}"
            );
        }
        let explicit = Cli::try_parse_from(["kryptos", "keygen", "--network", "test"]).unwrap();
        assert_eq!(
            network_of_command(&explicit.command),
            Some(Network::Testnet)
        );
    }
}
