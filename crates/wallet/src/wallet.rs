//! The persistent wallet, stored in a password-encrypted redb database.
//!
//! Tables:
//!
//! | table | key | value |
//! |---|---|---|
//! | `meta` | name | spending key or full viewing key, fingerprint, genesis |
//! | `coins` | tree position | owned capsule (persistent table name) |
//! | `heights` | height | block hash, tree size before the block |
//! | `shards`, `cap`, `checkpoints` | see [`crate::tree`] | the witness tree |
//!
//! The witness tree and scanned heights are stored alongside wallet data.
//! Scanning a block is one write transaction
//! that appends the block's commitments to the witness tree and takes a
//! checkpoint at its height; a reorganization is handled by rolling back
//! to the last matching height, which truncates the tree to that
//! checkpoint.

mod backup;

use std::fs::{File, OpenOptions};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crypto::diversifier::DiversifierIndex;
use crypto::keys::{FullViewingKey, SpendingKey, FULL_VIEWING_KEY_LEN};
use crypto::merkle::{MerklePath, Node};
use incrementalmerkletree::frontier::Frontier;
use incrementalmerkletree::{Marking, Position, Retention};
use protocol::address::KryptosAddress;
use protocol::block::{Block, BlockHash, BlockHeader};
use protocol::bytes::Encodable;
use protocol::compact::CompactBlock;
use protocol::transaction::Anchor;
use protocol::tree_order::tree_transactions;
use rand_core::{CryptoRng, RngCore};
use redb::{
    Database, ReadOnlyTable, ReadTransaction, ReadableDatabase, ReadableTable, StorageBackend,
    Table, TableDefinition, WriteTransaction,
};

use crate::encrypted_file::EncryptedFile;
use crate::keys::{ScanKeys, WalletKeys, MAX_SCAN_ADDRESSES};
use crate::operations::{Operation, OperationStatus};
#[cfg(test)]
use crate::scan::scan_block;
use crate::scan::{scan_block_with_keys, scan_compact_block_with_keys, BlockScan, OwnedCapsule};
use crate::spend::Payment;
use crate::tree::{
    anchor_of, retention, to_merkle_path, witness_tree, WitnessTree, CAP, CHECKPOINTS, SHARDS,
};
use crate::{Error, Result};

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
// Preserve persistent names across the Rust Capsule API rename.
const CAPSULES: TableDefinition<u64, &[u8]> = TableDefinition::new("coins");
const CAPSULES_BY_NULLIFIER: TableDefinition<&[u8; 32], u64> =
    TableDefinition::new("coins_by_nullifier");
const HEIGHTS: TableDefinition<u32, &[u8]> = TableDefinition::new("heights");
/// Diversifier index to the sealed label of an address handed out.
const ADDRESSES: TableDefinition<u64, &[u8]> = TableDefinition::new("addresses");
/// Operation id to the sealed operation.
const OPERATIONS: TableDefinition<u64, &[u8]> = TableDefinition::new("operations");

const SPENDING_KEY: &str = "spending_key";
const FULL_VIEWING_KEY: &str = "full_viewing_key";
const FINGERPRINT: &str = "fingerprint";
const GENESIS: &str = "genesis";
/// The next diversifier index to allocate. Issued indices are never reused.
const NEXT_ADDRESS: &str = "next_address";
/// Active receiving index, or the sentinel when a fresh address is needed.
const CURRENT_RECEIVE_ADDRESS: &str = "current_receive_address";
const RECEIVE_PENDING: u64 = u64::MAX;
/// Whether receipts to the active address automatically allocate its successor.
const AUTO_ROTATE_RECEIVE: &str = "auto_rotate_receive";
const NEXT_OPERATION: &str = "next_operation";
/// Version of the wallet's address derivation metadata (not consensus).
const ADDRESS_KEY_SCHEME: &str = "address_key_scheme";
/// First address index using per-diversifier keys; must be zero.
const ADDRESS_KEY_START: &str = "address_key_start";
const CAPSULE_INDEX_VERSION: &str = "coin_nullifier_index_version";
/// Local discovery metadata; zero starts scanning at genesis.
const BIRTHDAY_HEIGHT: &str = "birthday_height";
const SCAN_START_HEIGHT: &str = "scan_start_height";
const SCAN_BASE_HEIGHT: &str = "scan_base_height";
const SCAN_BASE_HASH: &str = "scan_base_hash";
const ADDRESS_BIRTHDAY_PREFIX: &str = "address_birthday_";
/// Number of additional canonical blocks to replay after a reorganization.
const REORG_MARGIN: u32 = 6;
const BACKUP_FORMAT: &str = "kryptos-wallet-plaintext-backup";
const BACKUP_VERSION: u32 = 1;

/// Half-open range of per-diversifier ML-KEM keys the wallet scans.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressScanRange {
    /// First index using a separate key.
    pub start: u64,
    /// Next unallocated index; the scan range excludes this index.
    pub end: u64,
}

impl AddressScanRange {
    fn validate(self) -> Result<Self> {
        if self.end == 0 || self.start > self.end {
            return Err(Error::Corrupt("invalid address scan range"));
        }
        if self.start != self.end && self.end > MAX_SCAN_ADDRESSES {
            return Err(crypto::Error::InvalidDerivation(
                "address scan range exceeds the local limit of 4096 keys",
            )
            .into());
        }
        Ok(self)
    }
}

const TAG_SPENDING_KEY: u8 = 0;
const TAG_CAPSULE: u8 = 1;
const TAG_LABEL: u8 = 2;
const TAG_OPERATION: u8 = 3;
const TAG_FULL_VIEWING_KEY: u8 = 4;

/// Open the exact file redb will use, restricting access before any wallet
/// secrets are written or read. Unix wallets are owner-only from creation;
/// other platforms retain their inherited filesystem ACLs.
fn open_wallet_file(path: &Path, create: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Do not follow a replaced final path component to another file.
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "wallet path must be a regular file",
        )
        .into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // mode() only affects creation. Repair existing file permissions too,
        // using the handle so a path replacement cannot redirect this chmod.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

#[derive(Clone, Copy)]
struct FileKey;

impl FileKey {
    fn seal(&self, _tag: u8, _position: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok(plaintext.to_vec())
    }

    fn open(&self, _tag: u8, _position: u64, stored: &[u8]) -> Result<Vec<u8>> {
        Ok(stored.to_vec())
    }
}

/// A wallet database with its keys unlocked.
pub struct Wallet {
    db: Database,
    keys: WalletKeys,
    file_key: FileKey,
    scan_keys: Mutex<Option<(AddressScanRange, Vec<u32>, Arc<ScanKeys>)>>,
    // Serialize capsule selection, proving and durable send reservations. Never
    // hold this guard across a network await.
    pub(crate) payment_lock: Mutex<()>,
}

impl core::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Wallet(<unlocked>)")
    }
}

/// What one scanned block changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Capsules found for the wallet.
    pub found: usize,
    /// Wallet capsules the block spent.
    pub spent: usize,
}

/// The witness tree over a read transaction.
type ReadTree = WitnessTree<
    ReadOnlyTable<u64, &'static [u8]>,
    ReadOnlyTable<(), &'static [u8]>,
    ReadOnlyTable<u32, &'static [u8]>,
>;

/// The witness tree over a write transaction.
type WriteTree<'txn> = WitnessTree<
    Table<'txn, u64, &'static [u8]>,
    Table<'txn, (), &'static [u8]>,
    Table<'txn, u32, &'static [u8]>,
>;

fn read_tree(tx: &ReadTransaction) -> Result<ReadTree> {
    Ok(witness_tree(
        tx.open_table(SHARDS)?,
        tx.open_table(CAP)?,
        tx.open_table(CHECKPOINTS)?,
    ))
}

fn write_tree(tx: &WriteTransaction) -> Result<WriteTree<'_>> {
    Ok(witness_tree(
        tx.open_table(SHARDS)?,
        tx.open_table(CAP)?,
        tx.open_table(CHECKPOINTS)?,
    ))
}

/// Number of leaves in a tree: the greatest position plus one.
fn size_of<S, P, C>(tree: &WitnessTree<S, P, C>) -> Result<u64>
where
    S: crate::tree::Slot<u64>,
    P: crate::tree::Slot<()>,
    C: crate::tree::Slot<u32>,
{
    Ok(tree
        .max_leaf_position(None)?
        .map_or(0, |p| u64::from(p).saturating_add(1)))
}

impl Wallet {
    /// Exports a complete, versioned JSON backup of wallet state. Secret keys
    /// and owned capsules are included in plaintext, so the caller must protect
    /// the resulting file like the live wallet.
    ///
    /// # Errors
    /// Fails on a database or JSON value conversion error.
    pub fn backup_json(&self) -> Result<Vec<u8>> {
        if !self.keys.can_spend() {
            return Err(Error::WatchOnly);
        }
        let tx = self.db.begin_read()?;
        let meta = tx.open_table(META)?;
        let meta_rows = meta
            .iter()?
            .map(|row| {
                let (key, value) = row?;
                Ok(serde_json::json!({
                    "key": key.value(),
                    "value_hex": crypto::encoding::to_hex(value.value()),
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        macro_rules! rows {
            ($table:ident) => {{
                let table = tx.open_table($table)?;
                table
                    .iter()?
                    .map(|row| {
                        let (key, value) = row?;
                        Ok(serde_json::json!({
                            "key": key.value(),
                            "value_hex": crypto::encoding::to_hex(value.value()),
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?
            }};
        }
        let capsules = rows!(CAPSULES);
        let heights = rows!(HEIGHTS);
        let shards = rows!(SHARDS);
        let cap = rows!(CAP);
        let checkpoints = rows!(CHECKPOINTS);
        let addresses = rows!(ADDRESSES);
        let operations = rows!(OPERATIONS);
        let backup = serde_json::json!({
            "format": BACKUP_FORMAT,
            "version": BACKUP_VERSION,
            "encoding": "hex",
            "plaintext_secrets": true,
            "tables": {
                "meta": meta_rows,
                "coins": capsules,
                "heights": heights,
                "shards": shards,
                "cap": cap,
                "checkpoints": checkpoints,
                "addresses": addresses,
                "operations": operations,
            }
        });
        Ok(serde_json::to_vec_pretty(&backup)?)
    }

    /// Creates an encrypted wallet file for `sk`. Fails if the file is initialized.
    /// Unix files are created with owner-only access; symlinks are refused.
    ///
    /// # Errors
    /// Returns [`Error::WrongWallet`] if the file is already initialized,
    /// or a key derivation or database error.
    pub fn create(
        path: impl AsRef<Path>,
        sk: &SpendingKey,
        genesis: BlockHash,
        password: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        Self::create_with_birthday(path, sk, genesis, password, 0, rng)
    }

    /// Creates a wallet whose first possible payment is at `birthday_height`.
    /// Use zero when the creation height is unknown. A nonzero birthday needs
    /// the preceding block's commitment frontier before scanning can begin.
    ///
    /// # Errors
    /// Returns the same creation errors as [`Self::create`].
    pub fn create_with_birthday(
        path: impl AsRef<Path>,
        sk: &SpendingKey,
        genesis: BlockHash,
        password: &[u8],
        birthday_height: u32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        let keys = WalletKeys::from_spending_key(sk.clone())?;
        let wallet = Self::create_with(
            path,
            keys,
            genesis,
            password,
            AddressScanRange { start: 0, end: 1 },
            Some(0),
            rng,
        )?;
        wallet.set_initial_birthday(birthday_height)?;
        Ok(wallet)
    }

    /// Creates a fresh recovery wallet scanning every new address from zero
    /// through `last_address_index` inclusive.
    /// The caller must supply a bound covering all previously issued addresses.
    /// A larger bound later requires a fresh wallet and a historical rescan.
    ///
    /// # Errors
    /// Rejects overflow or more than [`MAX_SCAN_ADDRESSES`] new keys before
    /// opening a file, and propagates creation errors.
    pub fn restore(
        path: impl AsRef<Path>,
        sk: &SpendingKey,
        genesis: BlockHash,
        password: &[u8],
        last_address_index: u64,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        Self::restore_with_birthday(path, sk, genesis, password, last_address_index, 0, rng)
    }

    /// Restores a seed with an explicitly known earliest payment height.
    /// A seed does not encode this height; [`Self::restore`] uses genesis.
    ///
    /// # Errors
    /// Returns the same range and creation errors as [`Self::restore`].
    pub fn restore_with_birthday(
        path: impl AsRef<Path>,
        sk: &SpendingKey,
        genesis: BlockHash,
        password: &[u8],
        last_address_index: u64,
        birthday_height: u32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        let end = last_address_index
            .checked_add(1)
            .ok_or(crypto::Error::InvalidDerivation(
                "recovery address index overflow",
            ))?;
        let range = AddressScanRange { start: 0, end }.validate()?;
        let keys = WalletKeys::from_spending_key(sk.clone())?;
        let wallet = Self::create_with(path, keys, genesis, password, range, None, rng)?;
        wallet.set_initial_birthday(birthday_height)?;
        Ok(wallet)
    }

    /// Creates an encrypted wallet that can scan and derive addresses but
    /// cannot authorize spends.
    ///
    /// The imported viewing key scans every allocated address from genesis so
    /// no separate chain checkpoint is needed. `address_end` is exclusive.
    ///
    /// # Errors
    /// Rejects an empty or oversized address range, an existing destination,
    /// or invalid key/database state.
    pub fn create_view_only(
        path: impl AsRef<Path>,
        fvk: FullViewingKey,
        genesis: BlockHash,
        password: &[u8],
        address_end: u64,
        current_receive_index: Option<u64>,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        let range = AddressScanRange {
            start: 0,
            end: address_end,
        }
        .validate()?;
        if range.end == 0 || current_receive_index.is_some_and(|index| index >= range.end) {
            return Err(crypto::Error::InvalidDerivation("view-key address range").into());
        }
        let keys = WalletKeys::from_full_viewing_key(fvk)?;
        let wallet = Self::create_with(
            path,
            keys,
            genesis,
            password,
            range,
            current_receive_index,
            rng,
        )?;
        wallet.set_initial_birthday(0)?;
        Ok(wallet)
    }

    fn set_initial_birthday(&self, height: u32) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut meta = tx.open_table(META)?;
            meta.insert(BIRTHDAY_HEIGHT, height.to_le_bytes().as_slice())?;
            meta.insert(SCAN_START_HEIGHT, height.to_le_bytes().as_slice())?;
            let range = read_address_range(&meta)?;
            for index in range.start..range.end {
                meta.insert(
                    format!("{ADDRESS_BIRTHDAY_PREFIX}{index}").as_str(),
                    height.to_le_bytes().as_slice(),
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn create_with(
        path: impl AsRef<Path>,
        keys: WalletKeys,
        genesis: BlockHash,
        password: &[u8],
        range: AddressScanRange,
        receive_index: Option<u64>,
        _rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        let file = open_wallet_file(path.as_ref(), true)?;
        let backend = EncryptedFile::create(file, password)?;
        let db = Database::builder().create_with_backend(backend)?;
        Self::init(db, keys, genesis, FileKey, range, receive_index)
    }

    /// Opens an existing encrypted wallet file, restricting its permissions to
    /// owner-only on Unix before reading keys. Unix symlinks are refused.
    ///
    /// # Errors
    /// Returns [`Error::WrongWallet`] if the file is for another network
    /// or is not a wallet, or a database error.
    pub fn open(path: impl AsRef<Path>, genesis: BlockHash, password: &[u8]) -> Result<Self> {
        let file = open_wallet_file(path.as_ref(), false)?;
        let backend = EncryptedFile::open(file, password)?;
        if backend.len()? == 0 {
            return Err(Error::WrongWallet);
        }
        let db = Database::builder().create_with_backend(backend)?;
        Self::open_database(db, genesis)
    }

    fn open_database(db: Database, genesis: BlockHash) -> Result<Self> {
        let (stored_sk, stored_fvk, stored_fingerprint, stored_genesis) = {
            let tx = db.begin_read()?;
            let meta = tx.open_table(META)?;
            let stored_sk = meta.get(SPENDING_KEY)?.map(|v| v.value().to_vec());
            let stored_fvk = meta.get(FULL_VIEWING_KEY)?.map(|v| v.value().to_vec());
            let stored_fingerprint = meta.get(FINGERPRINT)?.map(|v| v.value().to_vec());
            let stored = meta
                .get(GENESIS)?
                .map(|v| v.value().to_vec())
                .ok_or(Error::WrongWallet)?;
            (stored_sk, stored_fvk, stored_fingerprint, stored)
        };
        if stored_genesis != genesis.as_bytes() {
            return Err(Error::WrongWallet);
        }
        {
            let tx = db.begin_read()?;
            read_auto_rotate_receive(&tx.open_table(META)?)?;
        }
        let keys = match (stored_sk, stored_fvk) {
            (Some(stored), None) => {
                let sk_bytes: [u8; 32] = stored
                    .try_into()
                    .map_err(|_| Error::Corrupt("spending key"))?;
                WalletKeys::from_spending_key(SpendingKey::from_bytes(sk_bytes))?
            }
            (None, Some(stored)) => {
                let stored = FileKey.open(TAG_FULL_VIEWING_KEY, 0, &stored)?;
                let fvk_bytes: [u8; FULL_VIEWING_KEY_LEN] = stored
                    .try_into()
                    .map_err(|_| Error::Corrupt("full viewing key"))?;
                WalletKeys::from_full_viewing_key(FullViewingKey::from_bytes(&fvk_bytes)?)?
            }
            _ => return Err(Error::Corrupt("wallet key capability")),
        };
        let stored_fingerprint = stored_fingerprint.ok_or(Error::Corrupt("wallet fingerprint"))?;
        if stored_fingerprint != keys.fingerprint() {
            return Err(Error::Corrupt("wallet key fingerprint"));
        }
        Self::validate_metadata(&db)?;
        let file_key = FileKey;
        Ok(Self {
            db,
            keys,
            file_key,
            scan_keys: Mutex::new(None),
            payment_lock: Mutex::new(()),
        })
    }

    fn init(
        db: Database,
        keys: WalletKeys,
        genesis: BlockHash,
        file_key: FileKey,
        range: AddressScanRange,
        receive_index: Option<u64>,
    ) -> Result<Self> {
        let sealed_spending_key = keys
            .spending_key()
            .map(|key| file_key.seal(TAG_SPENDING_KEY, 0, &key.to_bytes()))
            .transpose()?;
        let sealed_viewing_key = if keys.can_spend() {
            None
        } else {
            Some(file_key.seal(TAG_FULL_VIEWING_KEY, 0, &keys.full_viewing_key().to_bytes())?)
        };
        let tx = db.begin_write()?;
        {
            let mut meta = tx.open_table(META)?;
            tx.open_table(CAPSULES)?;
            tx.open_table(CAPSULES_BY_NULLIFIER)?;
            tx.open_table(HEIGHTS)?;
            tx.open_table(SHARDS)?;
            tx.open_table(CAP)?;
            tx.open_table(CHECKPOINTS)?;
            tx.open_table(ADDRESSES)?;
            tx.open_table(OPERATIONS)?;
            if meta.get(GENESIS)?.is_some() {
                return Err(Error::WrongWallet);
            }
            if let Some(sealed) = sealed_spending_key.as_ref() {
                meta.insert(SPENDING_KEY, sealed.as_slice())?;
            }
            if let Some(sealed) = sealed_viewing_key.as_ref() {
                meta.insert(FULL_VIEWING_KEY, sealed.as_slice())?;
            }
            meta.insert(FINGERPRINT, keys.fingerprint().as_slice())?;
            meta.insert(GENESIS, genesis.as_bytes().as_slice())?;
            meta.insert(ADDRESS_KEY_SCHEME, [1u8].as_slice())?;
            meta.insert(ADDRESS_KEY_START, range.start.to_le_bytes().as_slice())?;
            meta.insert(NEXT_ADDRESS, range.end.to_le_bytes().as_slice())?;
            meta.insert(
                CURRENT_RECEIVE_ADDRESS,
                receive_index
                    .unwrap_or(RECEIVE_PENDING)
                    .to_le_bytes()
                    .as_slice(),
            )?;
            meta.insert(AUTO_ROTATE_RECEIVE, [1u8].as_slice())?;
            meta.insert(CAPSULE_INDEX_VERSION, [1u8].as_slice())?;
        }
        tx.commit()?;
        Ok(Self {
            db,
            keys,
            file_key,
            scan_keys: Mutex::new(None),
            payment_lock: Mutex::new(()),
        })
    }

    /// Current wallets must already contain their complete schema. Opening
    /// never repairs or upgrades metadata from an older wallet format.
    fn validate_metadata(db: &Database) -> Result<()> {
        let tx = db.begin_read()?;
        let meta = tx.open_table(META)?;
        match (
            meta.get(ADDRESS_KEY_SCHEME)?.as_ref().map(|v| v.value()),
            meta.get(ADDRESS_KEY_START)?.as_ref().map(|v| v.value()),
        ) {
            (Some([1]), Some(start)) if decode_u64(start)? == 0 => {}
            _ => return Err(Error::Corrupt("unsupported address key scheme")),
        }
        if meta.get(NEXT_ADDRESS)?.is_none() {
            return Err(Error::Corrupt("missing address allocation counter"));
        }
        let range = read_address_range(&meta)?;
        read_receive_index(&meta, range)?;
        read_auto_rotate_receive(&meta)?;
        read_meta_height(&meta, BIRTHDAY_HEIGHT)?
            .ok_or(Error::Corrupt("missing wallet birthday"))?;
        read_meta_height(&meta, SCAN_START_HEIGHT)?
            .ok_or(Error::Corrupt("missing wallet scan start"))?;
        if tx
            .open_table(ADDRESSES)?
            .last()?
            .is_some_and(|(index, _)| index.value() >= range.end)
        {
            return Err(Error::Corrupt("issued address exceeds allocation counter"));
        }
        match meta.get(CAPSULE_INDEX_VERSION)?.as_ref().map(|v| v.value()) {
            Some([1]) => {}
            _ => return Err(Error::Corrupt("capsule nullifier index version")),
        }
        tx.open_table(CAPSULES_BY_NULLIFIER)?;
        Ok(())
    }

    /// The explicit per-diversifier ML-KEM address range covered by scans.
    /// Shared-key legacy addresses are not scanned.
    pub fn address_scan_range(&self) -> Result<AddressScanRange> {
        let tx = self.db.begin_read()?;
        let meta = tx.open_table(META)?;
        read_address_range(&meta)
    }

    /// The earliest block height that may contain a payment to this wallet.
    /// Zero starts at genesis when the creation height is unknown.
    pub fn birthday_height(&self) -> Result<u32> {
        let tx = self.db.begin_read()?;
        Ok(read_meta_height(&tx.open_table(META)?, BIRTHDAY_HEIGHT)?.unwrap_or(0))
    }

    /// The first height of the wallet's scan history, excluding an imported base.
    pub fn scan_start_height(&self) -> Result<u32> {
        let tx = self.db.begin_read()?;
        let meta = tx.open_table(META)?;
        Ok(read_meta_height(&meta, SCAN_START_HEIGHT)?.unwrap_or(0))
    }

    /// The imported canonical base height, if this wallet started from a
    /// retained commitment frontier instead of scanning from genesis.
    pub fn scan_base(&self) -> Result<Option<(u32, BlockHash)>> {
        let tx = self.db.begin_read()?;
        let meta = tx.open_table(META)?;
        let Some(height) = read_meta_height(&meta, SCAN_BASE_HEIGHT)? else {
            return Ok(None);
        };
        let hash: [u8; 32] = meta
            .get(SCAN_BASE_HASH)?
            .ok_or(Error::Corrupt("scan base hash missing"))?
            .value()
            .try_into()
            .map_err(|_| Error::Corrupt("scan base hash"))?;
        Ok(Some((height, BlockHash::from_bytes(hash))))
    }

    #[cfg(test)]
    fn scanning_keys(&self) -> Result<Arc<ScanKeys>> {
        let tx = self.db.begin_read()?;
        let meta = tx.open_table(META)?;
        let range = read_address_range(&meta)?;
        self.scanning_keys_for(range, read_address_birthdays(&meta, range)?)
    }

    fn scanning_keys_for(
        &self,
        range: AddressScanRange,
        birthdays: Vec<u32>,
    ) -> Result<Arc<ScanKeys>> {
        let mut cached = self
            .scan_keys
            .lock()
            .map_err(|_| Error::Corrupt("scan key cache poisoned"))?;
        if let Some((previous, previous_birthdays, keys)) = cached.as_ref() {
            if *previous == range && *previous_birthdays == birthdays {
                return Ok(Arc::clone(keys));
            }
        }
        let mut keys = ScanKeys::new(&self.keys, range.start, range.end)?;
        keys.set_birthdays(&birthdays);
        let keys = Arc::new(keys);
        *cached = Some((range, birthdays, Arc::clone(&keys)));
        Ok(keys)
    }

    /// Initializes a birthday scan from a node-provided commitment frontier.
    /// The caller must first authenticate that `header` is canonical.
    pub fn initialize_scan_checkpoint(
        &self,
        header: &BlockHeader,
        frontier: Frontier<Node, 48>,
    ) -> Result<()> {
        let birthday = self.birthday_height()?;
        let base = birthday
            .checked_sub(1)
            .ok_or(Error::Corrupt("genesis birthday has no scan base"))?;
        if header.height != base
            || Anchor::from_base(*frontier.root().inner()) != header.commitment_root
        {
            return Err(Error::Corrupt("wallet scan checkpoint mismatch"));
        }

        let tx = self.db.begin_write()?;
        {
            let mut meta = tx.open_table(META)?;
            let stored_base = read_meta_height(&meta, SCAN_BASE_HEIGHT)?;
            if stored_base.is_some() {
                let stored_hash: [u8; 32] = meta
                    .get(SCAN_BASE_HASH)?
                    .ok_or(Error::Corrupt("scan base hash missing"))?
                    .value()
                    .try_into()
                    .map_err(|_| Error::Corrupt("scan base hash"))?;
                if stored_base == Some(header.height)
                    && BlockHash::from_bytes(stored_hash) == header.hash()
                {
                    return Ok(());
                }
                return Err(Error::Corrupt("wallet scan checkpoint already initialized"));
            }
            if tx.open_table(HEIGHTS)?.last()?.is_some()
                || tx.open_table(SHARDS)?.last()?.is_some()
                || tx.open_table(CAP)?.get(())?.is_some()
                || tx.open_table(CHECKPOINTS)?.last()?.is_some()
            {
                return Err(Error::Corrupt("wallet already has scan history"));
            }
            let size = frontier.tree_size();
            let mut tree = write_tree(&tx)?;
            tree.insert_frontier(
                frontier,
                Retention::Checkpoint {
                    id: base,
                    marking: Marking::Reference,
                },
            )?;
            tx.open_table(HEIGHTS)?
                .insert(base, encode_height(header.hash(), size).as_slice())?;
            meta.insert(SCAN_BASE_HEIGHT, base.to_le_bytes().as_slice())?;
            meta.insert(SCAN_BASE_HASH, header.hash().as_bytes().as_slice())?;
            meta.insert(SCAN_START_HEIGHT, birthday.to_le_bytes().as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Discards chain-derived state and reverts to a genesis scan after a
    /// reorganization invalidates the imported birthday checkpoint.
    pub fn reset_scan_to_genesis(&self) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(HEIGHTS)?.retain(|_, _| false)?;
        tx.open_table(CAPSULES)?.retain(|_, _| false)?;
        tx.open_table(CAPSULES_BY_NULLIFIER)?.retain(|_, _| false)?;
        tx.open_table(SHARDS)?.retain(|_, _| false)?;
        tx.open_table(CAP)?.retain(|_, _| false)?;
        tx.open_table(CHECKPOINTS)?.retain(|_, _| false)?;
        self.reopen_confirmations(&tx, None)?;
        {
            let mut meta = tx.open_table(META)?;
            meta.remove(SCAN_BASE_HEIGHT)?;
            meta.remove(SCAN_BASE_HASH)?;
            meta.insert(BIRTHDAY_HEIGHT, 0u32.to_le_bytes().as_slice())?;
            meta.insert(SCAN_START_HEIGHT, 0u32.to_le_bytes().as_slice())?;
            meta.retain(|name, _| !name.starts_with(ADDRESS_BIRTHDAY_PREFIX))?;
            meta.insert(
                format!("{ADDRESS_BIRTHDAY_PREFIX}0").as_str(),
                0u32.to_le_bytes().as_slice(),
            )?;
        }
        tx.commit()?;
        self.scan_keys
            .lock()
            .map_err(|_| Error::Corrupt("scan key cache poisoned"))?
            .take();
        Ok(())
    }

    /// The unlocked keys.
    pub fn keys(&self) -> &WalletKeys {
        &self.keys
    }

    /// Whether this wallet can authorize transactions that spend funds.
    pub fn can_spend(&self) -> bool {
        self.keys.can_spend()
    }

    /// Height of the next block to scan.
    ///
    /// # Errors
    /// Fails on a database error.
    pub fn next_height(&self) -> Result<u32> {
        let tx = self.db.begin_read()?;
        let heights = tx.open_table(HEIGHTS)?;
        let next = match heights.last()? {
            Some((height, _)) => height.value().saturating_add(1),
            None => read_meta_height(&tx.open_table(META)?, SCAN_START_HEIGHT)?.unwrap_or(0),
        };
        Ok(next)
    }

    /// Number of leaves in the witness tree.
    ///
    /// # Errors
    /// Fails on a database error.
    pub fn tree_size(&self) -> Result<u64> {
        let tx = self.db.begin_read()?;
        size_of(&read_tree(&tx)?)
    }

    /// The hash of the block scanned at `height`, if any.
    ///
    /// # Errors
    /// Fails on a database error or corrupt row.
    pub fn scanned_hash(&self, height: u32) -> Result<Option<BlockHash>> {
        let tx = self.db.begin_read()?;
        let heights = tx.open_table(HEIGHTS)?;
        let hash = heights
            .get(height)?
            .map(|row| decode_height(row.value()).map(|(hash, _)| hash))
            .transpose();
        hash
    }

    /// Oldest height to which the witness tree can roll back.
    ///
    /// # Errors
    /// Fails on a database error or corrupt checkpoint.
    pub fn oldest_checkpoint(&self) -> Result<Option<u32>> {
        let tx = self.db.begin_read()?;
        let tree = read_tree(&tx)?;
        tree.store().oldest_checkpoint_id()
    }

    /// Rewinds from the last hash confirmed on the canonical chain. The
    /// imported base, if still canonical, is the earliest usable frontier.
    ///
    /// # Errors
    /// Fails if the wallet cannot roll back or clear its scan state.
    pub fn rewind_after_reorg(&self, last_canonical: Option<u32>) -> Result<()> {
        let base = self.scan_base()?.map_or(0, |(height, _)| height);
        if let (Some(common), Some(oldest)) = (last_canonical, self.oldest_checkpoint()?) {
            let rewind = common.saturating_sub(REORG_MARGIN).max(base);
            if common >= base && rewind >= oldest {
                return self.rollback_to(rewind);
            }
        }
        self.reset_scan_to_genesis()
    }

    /// Scans the next full block: appends its commitments to the witness
    /// tree, marking the ones it owns, takes a checkpoint at the block's
    /// height, records owned capsules marks capsules it
    /// spent. All or nothing.
    ///
    /// Commitments enter in the block's transaction order.
    ///
    /// # Errors
    /// Returns [`Error::OutOfOrder`] if `block` is not the next height, or a
    /// protocol error if the block is malformed.
    pub fn scan(&self, block: &Block) -> Result<ScanReport> {
        let height = block.header().height;
        let tree = tree_transactions(block)?;
        self.apply(height, block.hash(), |keys, first_position| {
            scan_block_with_keys(&self.keys, keys, block, &tree, first_position)
        })
    }

    /// Scans the next block from its compact form, as a light client does.
    /// It maintains the same witness tree and finds the same capsules.
    ///
    /// # Errors
    /// Returns [`Error::OutOfOrder`] if `block` is not the next height.
    pub fn scan_compact(&self, block: &CompactBlock) -> Result<ScanReport> {
        self.apply(block.height, block.hash, |keys, first_position| {
            scan_compact_block_with_keys(&self.keys, keys, block, first_position)
        })
    }

    /// Applies one scanned block in a single write transaction: appends
    /// leaves, checkpoints, records found capsules and marks spends. Shared
    /// by the full and compact scanners. Replay also goes in height order:
    /// no found note becomes visible until its witness checkpoint commits.
    fn apply(
        &self,
        height: u32,
        hash: BlockHash,
        build: impl FnOnce(&ScanKeys, u64) -> Result<BlockScan>,
    ) -> Result<ScanReport> {
        let tx = self.db.begin_write()?;
        // Read the allocation range only after acquiring the writer. A concurrent
        // address allocation cannot commit between selecting keys and this scan.
        let meta = tx.open_table(META)?;
        if read_meta_height(&meta, BIRTHDAY_HEIGHT)?.unwrap_or(0) > 0
            && read_meta_height(&meta, SCAN_BASE_HEIGHT)?.is_none()
        {
            return Err(Error::Corrupt("birthday scan checkpoint missing"));
        }
        let expected = tx
            .open_table(HEIGHTS)?
            .last()?
            .map_or(0, |(height, _)| height.value().saturating_add(1));
        if height != expected {
            return Err(Error::OutOfOrder {
                expected,
                got: height,
            });
        }
        let range = read_address_range(&meta)?;
        let keys = self.scanning_keys_for(range, read_address_birthdays(&meta, range)?)?;
        drop(meta);
        let mut report = ScanReport::default();
        {
            let mut tree = write_tree(&tx)?;
            let first_position = size_of(&tree)?;
            let scan = build(&keys, first_position)?;
            self.retire_received_address(&tx, &scan.found)?;
            report.found = scan.found.len();
            let owned: Vec<u64> = scan.found.iter().map(|n| n.position).collect();
            let leaves = scan.leaves.iter().enumerate().map(|(i, leaf)| {
                let position = first_position.saturating_add(u64::try_from(i).unwrap_or(u64::MAX));
                (Node::new(*leaf), retention(owned.contains(&position)))
            });
            tree.batch_insert(Position::from(first_position), leaves)?;
            if !tree.checkpoint(height)? {
                return Err(Error::Corrupt("checkpoint out of order"));
            }
            let mut capsules = tx.open_table(CAPSULES)?;
            let mut capsule_index = tx.open_table(CAPSULES_BY_NULLIFIER)?;
            for capsule in &scan.found {
                capsules.insert(capsule.position, self.seal_capsule(capsule)?.as_slice())?;
                if capsule_index
                    .insert(&capsule.nullifier.to_bytes(), capsule.position)?
                    .is_some()
                {
                    return Err(Error::Corrupt("duplicate wallet nullifier"));
                }
            }
            for (nullifier, spent_by) in &scan.spent {
                let Some(position) = capsule_index
                    .get(&nullifier.to_bytes())?
                    .map(|value| value.value())
                else {
                    continue;
                };
                let plaintext = {
                    let value = capsules
                        .get(position)?
                        .ok_or(Error::Corrupt("nullifier index points to missing capsule"))?;
                    self.file_key.open(TAG_CAPSULE, position, value.value())?
                };
                let mut capsule = OwnedCapsule::from_slice(&plaintext)?;
                if capsule.nullifier != *nullifier {
                    return Err(Error::Corrupt("nullifier index mismatch"));
                }
                if capsule.spent_at.is_none() {
                    capsule.spent_at = Some(height);
                    capsule.spent_by = *spent_by;
                    capsules.insert(capsule.position, self.seal_capsule(&capsule)?.as_slice())?;
                    // The mark is removed as of this checkpoint, so a
                    // rollback below it restores the witness.
                    tree.remove_mark(Position::from(capsule.position), Some(&height))?;
                    report.spent = report.spent.saturating_add(1);
                }
            }
            let mut heights = tx.open_table(HEIGHTS)?;
            heights.insert(height, encode_height(hash, first_position).as_slice())?;
        }
        tx.commit()?;
        Ok(report)
    }

    /// Forgets every block above `height`: tree leaves, capsules created
    /// after it, and spends recorded after it. Reopens removed confirmations
    /// and reserves their inputs in the same database transaction.
    ///
    /// # Errors
    /// Returns [`Error::RollbackTooDeep`] if the checkpoint at `height`
    /// was pruned, or a database error.
    pub fn rollback_to(&self, height: u32) -> Result<()> {
        if self.next_height()? <= height.saturating_add(1) {
            return Ok(());
        }
        let tx = self.db.begin_write()?;
        {
            let mut tree = write_tree(&tx)?;
            if !tree.truncate_to_checkpoint(&height)? {
                return Err(Error::RollbackTooDeep(height));
            }
            let mut heights = tx.open_table(HEIGHTS)?;
            heights.retain(|h, _| h <= height)?;
            let mut capsules = tx.open_table(CAPSULES)?;
            let mut capsule_index = tx.open_table(CAPSULES_BY_NULLIFIER)?;
            let owned = self.decrypt_all(&capsules)?;
            for mut capsule in owned {
                if capsule.height > height {
                    capsules.remove(capsule.position)?;
                    capsule_index.remove(&capsule.nullifier.to_bytes())?;
                } else if capsule.spent_at.is_some_and(|h| h > height) {
                    capsule.spent_at = None;
                    capsule.spent_by = None;
                    capsules.insert(capsule.position, self.seal_capsule(&capsule)?.as_slice())?;
                }
            }
            {
                // Addresses remain shared after their original chain history is
                // removed. They can receive at an earlier replacement height,
                // so their scan bounds must move back with the retained tip.
                // A retained imported checkpoint already bounds this height by
                // the wallet birthday; rolling below it fails above.
                let next_height = height.saturating_add(1);
                let mut meta = tx.open_table(META)?;
                let range = read_address_range(&meta)?;
                for index in range.start..range.end {
                    let name = format!("{ADDRESS_BIRTHDAY_PREFIX}{index}");
                    if read_meta_height(&meta, &name)?.is_some_and(|at| at > next_height) {
                        meta.insert(name.as_str(), next_height.to_le_bytes().as_slice())?;
                    }
                }
            }
            self.reopen_confirmations(&tx, Some(height))?;
        }
        tx.commit()?;
        Ok(())
    }

    fn reopen_confirmations(&self, tx: &WriteTransaction, retained: Option<u32>) -> Result<()> {
        let mut operations = tx.open_table(OPERATIONS)?;
        for mut op in self.decrypt_operations(&operations)? {
            if let OperationStatus::Confirmed { txid, height } = op.status {
                if retained.is_none_or(|last| height > last) {
                    // The build height was no later than the confirmation.
                    // Using this upper bound delays expiry conservatively.
                    op.status = OperationStatus::Submitted {
                        txid,
                        built_at: height,
                    };
                    operations.insert(op.id, self.seal_operation(&op)?.as_slice())?;
                }
            }
        }
        Ok(())
    }

    fn seal_capsule(&self, capsule: &OwnedCapsule) -> Result<Vec<u8>> {
        self.file_key
            .seal(TAG_CAPSULE, capsule.position, &capsule.to_vec())
    }

    fn decrypt_all(
        &self,
        capsules: &impl ReadableTable<u64, &'static [u8]>,
    ) -> Result<Vec<OwnedCapsule>> {
        capsules
            .iter()?
            .map(|row| {
                let (position, value) = row?;
                let plain = self
                    .file_key
                    .open(TAG_CAPSULE, position.value(), value.value())?;
                Ok(OwnedCapsule::from_slice(&plain)?)
            })
            .collect()
    }

    /// Every owned capsule, spent or not, by position.
    ///
    /// # Errors
    /// Fails on a database error or corrupt row.
    pub fn capsules(&self) -> Result<Vec<OwnedCapsule>> {
        let tx = self.db.begin_read()?;
        let capsules = tx.open_table(CAPSULES)?;
        self.decrypt_all(&capsules)
    }

    /// Capsules not yet seen spent on chain.
    ///
    /// # Errors
    /// See [`Self::capsules`].
    pub fn unspent(&self) -> Result<Vec<OwnedCapsule>> {
        Ok(self
            .capsules()?
            .into_iter()
            .filter(|n| n.spent_at.is_none())
            .collect())
    }

    /// Unspent value.
    ///
    /// # Errors
    /// See [`Self::capsules`].
    pub fn balance(&self) -> Result<u64> {
        Ok(self
            .unspent()?
            .iter()
            .map(|n| n.capsule.value().raw())
            .sum())
    }

    /// The height of the last scanned block, which is the checkpoint
    /// witnesses are taken at.
    fn tip_height(&self) -> Result<u32> {
        self.next_height()?
            .checked_sub(1)
            .ok_or(Error::Corrupt("no block scanned"))
    }

    /// The tree root after the last scanned block.
    ///
    /// # Errors
    /// Fails before any block is scanned or on a database error.
    pub fn anchor(&self) -> Result<Anchor> {
        let tip = self.tip_height()?;
        let tx = self.db.begin_read()?;
        let root = read_tree(&tx)?
            .root_at_checkpoint_id(&tip)?
            .ok_or(Error::Corrupt("missing tip checkpoint"))?;
        Ok(anchor_of(&root))
    }

    /// Witnesses for owned capsule positions, all against the anchor after
    /// the last scanned block, in the order given.
    ///
    /// # Errors
    /// Returns [`Error::NoWitness`] for a position that is not an unspent
    /// owned capsule.
    pub fn witnesses(&self, positions: &[u64]) -> Result<(Vec<MerklePath>, Anchor)> {
        let tip = self.tip_height()?;
        let tx = self.db.begin_read()?;
        let tree = read_tree(&tx)?;
        let root = tree
            .root_at_checkpoint_id(&tip)?
            .ok_or(Error::Corrupt("missing tip checkpoint"))?;
        let paths = positions
            .iter()
            .map(|&position| {
                let path = tree
                    .witness_at_checkpoint_id(Position::from(position), &tip)
                    .ok()
                    .flatten()
                    .ok_or(Error::NoWitness(position))?;
                to_merkle_path(&path)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((paths, anchor_of(&root)))
    }

    /// The witness for one capsule position and the anchor it is valid for.
    ///
    /// # Errors
    /// See [`Self::witnesses`].
    pub fn witness(&self, position: u64) -> Result<(MerklePath, Anchor)> {
        let (mut paths, anchor) = self.witnesses(&[position])?;
        let path = paths.pop().ok_or(Error::NoWitness(position))?;
        Ok((path, anchor))
    }

    /// The height of the last scanned block, or `None` before any.
    ///
    /// # Errors
    /// Fails on a database error.
    pub fn scanned_height(&self) -> Result<Option<u32>> {
        let tx = self.db.begin_read()?;
        Ok(tx
            .open_table(HEIGHTS)?
            .last()?
            .map(|(height, _)| height.value()))
    }

    /// Returns the persisted active receiving address. Receipt scanning rotates
    /// it atomically when enabled; a send may retire it for allocation here. Returns `None` if
    /// the local address limit is exhausted; historical funds remain scannable.
    ///
    /// # Errors
    /// Fails on invalid metadata, key derivation or database errors.
    pub fn current_receive_address(&self) -> Result<Option<(u64, KryptosAddress)>> {
        {
            let tx = self.db.begin_read()?;
            let meta = tx.open_table(META)?;
            let range = read_address_range(&meta)?;
            if let Some(index) = read_receive_index(&meta, range)? {
                return Ok(Some((index, self.keys.address(index.into())?)));
            }
            if range.end >= MAX_SCAN_ADDRESSES {
                return Ok(None);
            }
        }
        let tx = self.db.begin_write()?;
        let current = {
            let meta = tx.open_table(META)?;
            read_receive_index(&meta, read_address_range(&meta)?)?
        };
        let result = if let Some(index) = current {
            Some((index, self.keys.address(index.into())?))
        } else if read_address_range(&tx.open_table(META)?)?.end >= MAX_SCAN_ADDRESSES {
            None
        } else {
            let (index, address) = self.allocate_address(&tx, "receive")?;
            tx.open_table(META)?
                .insert(CURRENT_RECEIVE_ADDRESS, index.to_le_bytes().as_slice())?;
            Some((index, address))
        };
        tx.commit()?;
        Ok(result)
    }

    /// Whether scanning a payment to the current receiving address allocates
    /// and selects its successor. Enabled by default in new wallets.
    ///
    /// # Errors
    /// Fails on an invalid setting or database error.
    pub fn auto_rotate_receive(&self) -> Result<bool> {
        let tx = self.db.begin_read()?;
        let meta = tx.open_table(META)?;
        read_auto_rotate_receive(&meta)
    }

    /// Enables or disables automatic receive-address rotation for this wallet.
    /// Explicit address issuance and send/change behavior are unchanged.
    ///
    /// # Errors
    /// Fails on a database write error.
    pub fn set_auto_rotate_receive(&self, enabled: bool) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(META)?
            .insert(AUTO_ROTATE_RECEIVE, [u8::from(enabled)].as_slice())?;
        tx.commit()?;
        Ok(())
    }

    /// Hands out a fresh diversified address under `label` and selects it as
    /// the active receiving address. Previous addresses remain valid.
    ///
    /// # Errors
    /// Fails on a database error or an exhausted index space.
    pub fn new_address(&self, label: &str) -> Result<(u64, KryptosAddress)> {
        let tx = self.db.begin_write()?;
        let result = self.allocate_address(&tx, label)?;
        tx.open_table(META)?
            .insert(CURRENT_RECEIVE_ADDRESS, result.0.to_le_bytes().as_slice())?;
        tx.commit()?;
        Ok(result)
    }

    fn allocate_address(
        &self,
        tx: &WriteTransaction,
        label: &str,
    ) -> Result<(u64, KryptosAddress)> {
        let next_scan_height = {
            let heights = tx.open_table(HEIGHTS)?;
            let last = heights.last()?;
            match last {
                Some((height, _)) => height.value().saturating_add(1),
                None => tx
                    .open_table(META)?
                    .get(SCAN_START_HEIGHT)?
                    .map(|height| decode_meta_height(height.value()))
                    .transpose()?
                    .unwrap_or(0),
            }
        };
        let mut meta = tx.open_table(META)?;
        let range = read_address_range(&meta)?;
        let index = range.end;
        if index >= MAX_SCAN_ADDRESSES {
            return Err(crypto::Error::InvalidDerivation(
                "new address index exceeds 4095; use another account or wallet",
            )
            .into());
        }
        let next = index
            .checked_add(1)
            .ok_or(Error::Corrupt("address index exhausted"))?;
        AddressScanRange {
            start: range.start,
            end: next,
        }
        .validate()?;
        let address = self.keys.address(index.into())?;
        let sealed = self.file_key.seal(TAG_LABEL, index, label.as_bytes())?;
        tx.open_table(ADDRESSES)?.insert(index, sealed.as_slice())?;
        meta.insert(NEXT_ADDRESS, next.to_le_bytes().as_slice())?;
        let birthday = read_meta_height(&meta, BIRTHDAY_HEIGHT)?
            .unwrap_or(0)
            .max(next_scan_height);
        meta.insert(
            format!("{ADDRESS_BIRTHDAY_PREFIX}{index}").as_str(),
            birthday.to_le_bytes().as_slice(),
        )?;
        Ok((index, address))
    }

    /// Reserves a distinct change address when needed and retires the active
    /// receive address before proving a new transaction. Allocation survives
    /// proof failure or cancellation; rebroadcasts reuse their recorded bytes.
    ///
    /// # Errors
    /// Fails if change needs an unavailable address or on a database error.
    pub(crate) fn reserve_send_address(
        &self,
        needs_change: bool,
    ) -> Result<Option<KryptosAddress>> {
        let tx = self.db.begin_write()?;
        let change = if needs_change {
            Some(self.allocate_address(&tx, "change")?.1)
        } else {
            None
        };
        tx.open_table(META)?.insert(
            CURRENT_RECEIVE_ADDRESS,
            RECEIVE_PENDING.to_le_bytes().as_slice(),
        )?;
        tx.commit()?;
        Ok(change)
    }

    fn retire_received_address(&self, tx: &WriteTransaction, found: &[OwnedCapsule]) -> Result<()> {
        if found.is_empty() {
            return Ok(());
        }
        let (index, range, auto_rotate) = {
            let meta = tx.open_table(META)?;
            let range = read_address_range(&meta)?;
            let auto_rotate = read_auto_rotate_receive(&meta)?;
            (read_receive_index(&meta, range)?, range, auto_rotate)
        };
        let Some(index) = index.filter(|_| auto_rotate) else {
            return Ok(());
        };
        let current = self.keys.address(index.into())?;
        if found.iter().any(|capsule| {
            !capsule.legacy_address && capsule.capsule.diversifier() == current.diversifier()
        }) {
            // Rotate in the same write transaction that records the payment.
            // A payment to an older address remains valid but does not consume
            // another receiving index.
            let next = if range.end < MAX_SCAN_ADDRESSES {
                Some(self.allocate_address(tx, "receive")?.0)
            } else {
                None
            };
            tx.open_table(META)?.insert(
                CURRENT_RECEIVE_ADDRESS,
                next.unwrap_or(RECEIVE_PENDING).to_le_bytes().as_slice(),
            )?;
        }
        Ok(())
    }

    /// Every address handed out, with its index and label, plus the
    /// default address at index zero.
    ///
    /// # Errors
    /// Fails on a database error or a label that does not decrypt.
    pub fn addresses(&self) -> Result<Vec<(u64, KryptosAddress, String)>> {
        let tx = self.db.begin_read()?;
        let addresses = tx.open_table(ADDRESSES)?;
        let mut out = vec![(0, self.keys.default_address()?, String::new())];
        for row in addresses.iter()? {
            let (index, sealed) = row?;
            let index = index.value();
            let label = self.file_key.open(TAG_LABEL, index, sealed.value())?;
            out.push((
                index,
                self.keys.address(DiversifierIndex::from(index))?,
                String::from_utf8(label).map_err(|_| Error::Corrupt("label"))?,
            ));
        }
        Ok(out)
    }

    /// The index of one of our addresses, if it is ours and fits the
    /// wallet's `u64` index space.
    pub fn address_index_of(&self, address: &KryptosAddress) -> Option<u64> {
        let index = self.keys.index_of(address)?;
        let bytes = index.as_bytes();
        let (low, high) = bytes.split_at(8);
        high.iter()
            .all(|b| *b == 0)
            .then(|| u64::from_le_bytes(low.try_into().unwrap_or([0; 8])))
    }

    /// Whether the configured scan keys currently cover this address.
    /// Ownership alone does not imply that an arbitrary new index is scanned.
    pub fn scans_address(&self, address: &KryptosAddress) -> Result<bool> {
        let Some(index) = self.address_index_of(address) else {
            return Ok(false);
        };
        let range = self.address_scan_range()?;
        Ok((range.start..range.end).contains(&index))
    }

    /// Records a new queued operation and returns it with its id.
    ///
    /// # Errors
    /// Fails on a database error.
    pub fn add_operation(
        &self,
        payment: Option<Payment>,
        min_confirmations: u32,
        created_at: u64,
    ) -> Result<Operation> {
        let tx = self.db.begin_write()?;
        let operation;
        {
            let mut meta = tx.open_table(META)?;
            let id = meta
                .get(NEXT_OPERATION)?
                .map(|v| decode_u64(v.value()))
                .transpose()?
                .unwrap_or(1);
            operation = Operation::new(id, created_at, payment, min_confirmations);
            tx.open_table(OPERATIONS)?
                .insert(id, self.seal_operation(&operation)?.as_slice())?;
            meta.insert(
                NEXT_OPERATION,
                id.checked_add(1)
                    .ok_or(Error::Corrupt("operation id exhausted"))?
                    .to_le_bytes()
                    .as_slice(),
            )?;
        }
        tx.commit()?;
        Ok(operation)
    }

    /// Stores the current state of an operation.
    ///
    /// # Errors
    /// Fails on a database error.
    pub fn put_operation(&self, operation: &Operation) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut operations = tx.open_table(OPERATIONS)?;
            operations.insert(operation.id, self.seal_operation(operation)?.as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Replaces an operation only if its persisted state still equals `previous`.
    /// Returns false if another writer changed it, so a cancellation or rollback
    /// cannot be overwritten by a worker holding an older snapshot.
    ///
    /// # Errors
    /// Fails on a database/decoding error or if the ids differ.
    pub fn compare_and_swap_operation(
        &self,
        previous: &Operation,
        operation: &Operation,
    ) -> Result<bool> {
        if previous.id != operation.id {
            return Err(Error::Corrupt("operation ids differ"));
        }
        let tx = self.db.begin_write()?;
        {
            let mut operations = tx.open_table(OPERATIONS)?;
            let Some(sealed) = operations.get(previous.id)? else {
                return Ok(false);
            };
            let current = self.open_operation(previous.id, sealed.value())?;
            if current != *previous {
                return Ok(false);
            }
            drop(sealed);
            operations.insert(operation.id, self.seal_operation(operation)?.as_slice())?;
        }
        tx.commit()?;
        Ok(true)
    }

    fn open_operation(&self, id: u64, sealed: &[u8]) -> Result<Operation> {
        let plain = self.file_key.open(TAG_OPERATION, id, sealed)?;
        Ok(Operation::from_slice(&plain)?)
    }

    fn decrypt_operations(
        &self,
        operations: &impl ReadableTable<u64, &'static [u8]>,
    ) -> Result<Vec<Operation>> {
        operations
            .iter()?
            .map(|row| {
                let (id, sealed) = row?;
                self.open_operation(id.value(), sealed.value())
            })
            .collect()
    }

    /// Every operation, oldest first.
    ///
    /// # Errors
    /// Fails on a database error or a record that does not decrypt.
    pub fn operations(&self) -> Result<Vec<Operation>> {
        let tx = self.db.begin_read()?;
        let operations = tx.open_table(OPERATIONS)?;
        self.decrypt_operations(&operations)
    }

    /// One operation by id.
    ///
    /// # Errors
    /// Returns [`Error::NoOperation`] if there is none.
    pub fn operation(&self, id: u64) -> Result<Operation> {
        self.operations()?
            .into_iter()
            .find(|op| op.id == id)
            .ok_or(Error::NoOperation(id))
    }

    /// Positions of capsules set aside by pending operations, which a new
    /// send must not touch.
    ///
    /// # Errors
    /// See [`Self::operations`].
    pub fn locked_positions(&self) -> Result<Vec<u64>> {
        Ok(self
            .operations()?
            .iter()
            .filter(|op| op.status.is_pending())
            .flat_map(|op| op.locked.iter().copied())
            .collect())
    }

    fn seal_operation(&self, operation: &Operation) -> Result<Vec<u8>> {
        self.file_key
            .seal(TAG_OPERATION, operation.id, &operation.to_vec())
    }
}

fn read_address_range(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<AddressScanRange> {
    let read = |name| -> Result<u64> {
        decode_u64(
            meta.get(name)?
                .ok_or(Error::Corrupt("missing address range"))?
                .value(),
        )
    };
    AddressScanRange {
        start: read(ADDRESS_KEY_START)?,
        end: read(NEXT_ADDRESS)?,
    }
    .validate()
}

fn read_auto_rotate_receive(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<bool> {
    match meta.get(AUTO_ROTATE_RECEIVE)? {
        None => Err(Error::Corrupt("missing automatic receive rotation setting")),
        Some(value) => match value.value() {
            [1] => Ok(true),
            [0] => Ok(false),
            _ => Err(Error::Corrupt("automatic receive rotation setting")),
        },
    }
}

fn read_receive_index(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
    range: AddressScanRange,
) -> Result<Option<u64>> {
    let index = decode_u64(
        meta.get(CURRENT_RECEIVE_ADDRESS)?
            .ok_or(Error::Corrupt("missing receive address"))?
            .value(),
    )?;
    if index == RECEIVE_PENDING {
        return Ok(None);
    }
    if !(range.start..range.end).contains(&index) {
        return Err(Error::Corrupt(
            "receive address exceeds allocated key range",
        ));
    }
    Ok(Some(index))
}

/// A little-endian `u64` meta value.
fn decode_u64(bytes: &[u8]) -> Result<u64> {
    bytes
        .try_into()
        .map(u64::from_le_bytes)
        .map_err(|_| Error::Corrupt("u64 meta value"))
}

fn decode_meta_height(bytes: &[u8]) -> Result<u32> {
    bytes
        .try_into()
        .map(u32::from_le_bytes)
        .map_err(|_| Error::Corrupt("wallet height metadata"))
}

fn read_meta_height(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<Option<u32>> {
    meta.get(key)?
        .map(|value| decode_meta_height(value.value()))
        .transpose()
}

fn read_address_birthdays(
    meta: &impl ReadableTable<&'static str, &'static [u8]>,
    range: AddressScanRange,
) -> Result<Vec<u32>> {
    let default = read_meta_height(meta, BIRTHDAY_HEIGHT)?.unwrap_or(0);
    (range.start..range.end)
        .map(|index| {
            let name = format!("{ADDRESS_BIRTHDAY_PREFIX}{index}");
            Ok(meta
                .get(name.as_str())?
                .map(|value| decode_meta_height(value.value()))
                .transpose()?
                .unwrap_or(default))
        })
        .collect()
}

/// A height row: `hash || first position`.
fn encode_height(hash: BlockHash, first_position: u64) -> Vec<u8> {
    let mut out = hash.as_bytes().to_vec();
    out.extend_from_slice(&first_position.to_le_bytes());
    out
}

fn decode_height(bytes: &[u8]) -> Result<(BlockHash, u64)> {
    let hash: [u8; 32] = bytes
        .get(..32)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Corrupt("height row"))?;
    let first: [u8; 8] = bytes
        .get(32..40)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Corrupt("height row"))?;
    Ok((BlockHash::from_bytes(hash), u64::from_le_bytes(first)))
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use circuit::proof::ProvingKey;
    use crypto::pallas;
    use protocol::amount::RawCoin;
    use protocol::block::{empty_header, BlockHeader};
    use protocol::builder::{Builder, OutputInfo, SpendInfo};
    use protocol::consensus::BranchId;
    use protocol::transaction::Transaction;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    static PK: OnceLock<ProvingKey> = OnceLock::new();

    /// The branch every test transaction is signed for.
    const BRANCH: BranchId = BranchId::new(1);

    fn pk() -> &'static ProvingKey {
        PK.get_or_init(|| ProvingKey::build().unwrap())
    }

    fn sk(seed: u64) -> SpendingKey {
        SpendingKey::random(&mut ChaCha20Rng::seed_from_u64(seed))
    }

    fn temp_wallet(
        spending_key: &SpendingKey,
        genesis: BlockHash,
        rng: &mut ChaCha20Rng,
    ) -> (tempfile::TempDir, Wallet) {
        let dir = tempfile::tempdir().unwrap();
        let wallet = Wallet::create(
            dir.path().join("wallet.redb"),
            spending_key,
            genesis,
            b"wallet test password",
            rng,
        )
        .unwrap();
        (dir, wallet)
    }

    #[test]
    fn imported_view_key_opens_a_read_only_wallet() {
        let dir = tempfile::tempdir().unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(7309);
        let source_path = dir.path().join("source.redb");
        let source = Wallet::create(
            &source_path,
            &sk(7309),
            BlockHash::ZERO,
            b"wallet test password",
            &mut rng,
        )
        .unwrap();
        let fvk = source.keys().full_viewing_key().clone();
        let expected_address = source.keys().address(1.into()).unwrap();
        let view_path = dir.path().join("watch.redb");
        let watch = Wallet::create_view_only(
            &view_path,
            fvk.clone(),
            BlockHash::ZERO,
            b"wallet test password",
            2,
            Some(1),
            &mut rng,
        )
        .unwrap();
        assert!(!watch.can_spend());
        assert_eq!(watch.keys().full_viewing_key().to_bytes(), fvk.to_bytes());
        assert_eq!(
            watch.current_receive_address().unwrap().unwrap().1,
            expected_address
        );
        assert!(matches!(watch.backup_json(), Err(Error::WatchOnly)));
        let payment = Payment {
            recipient: expected_address,
            amount: RawCoin::from_raw(1).unwrap(),
        };
        assert!(matches!(
            crate::spend::prepare_payment_operation(&watch, payment, false, 0, |_| {
                panic!("watch-only wallet must reject before building")
            }),
            Err(Error::WatchOnly)
        ));
        drop(watch);
        let reopened = Wallet::open(&view_path, BlockHash::ZERO, b"wallet test password").unwrap();
        assert!(!reopened.can_spend());
        assert_eq!(
            reopened.keys().full_viewing_key().to_bytes(),
            fvk.to_bytes()
        );
    }

    /// The stored capsule record at `position`.
    fn raw_capsule(wallet: &Wallet, position: u64) -> Vec<u8> {
        let tx = wallet.db.begin_read().unwrap();
        let capsules = tx.open_table(CAPSULES).unwrap();
        capsules.get(position).unwrap().unwrap().value().to_vec()
    }

    fn indexed_position(
        wallet: &Wallet,
        nullifier: &protocol::nullifier::Nullifier,
    ) -> Option<u64> {
        let tx = wallet.db.begin_read().unwrap();
        let index = tx.open_table(CAPSULES_BY_NULLIFIER).unwrap();
        index
            .get(&nullifier.to_bytes())
            .unwrap()
            .map(|value| value.value())
    }

    /// A block at `height` paying `value` to `keys` through a coinbase.
    fn coinbase_block(
        rng: &mut ChaCha20Rng,
        keys: &WalletKeys,
        prev: BlockHash,
        height: u32,
        value: u64,
    ) -> Block {
        let mut b = Builder::new(Anchor::from_base(pallas::Base::from(0u64)));
        let credit = RawCoin::from_raw(value).unwrap();
        b.add_output(OutputInfo::new(keys.default_address().unwrap(), credit))
            .unwrap();
        let tx = b.build_coinbase(pk(), credit, BRANCH, rng).unwrap();
        let mut header: BlockHeader = empty_header(
            height,
            prev,
            Anchor::from_base(pallas::Base::from(u64::from(height))),
        );
        header.tx_root = protocol::block::tx_root([tx.txid()]);
        Block::new(header, vec![tx])
    }

    #[test]
    fn wallet_files_match_their_network_and_do_not_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.redb");
        let genesis = BlockHash::from_bytes([1; 32]);
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let created =
            Wallet::create(&path, &sk(1), genesis, b"wallet test password", &mut rng).unwrap();
        let address = created.keys().default_address().unwrap();
        drop(created);
        assert!(Wallet::open(&path, genesis, b"wallet test password").is_ok());
        assert!(matches!(
            Wallet::open(&path, BlockHash::ZERO, b"wallet test password"),
            Err(Error::WrongWallet)
        ));
        let opened = Wallet::open(&path, genesis, b"wallet test password").unwrap();
        assert_eq!(opened.keys().default_address().unwrap(), address);
        let debug = format!("{opened:?}");
        drop(opened);
        assert!(
            matches!(
                Wallet::create(&path, &sk(2), genesis, b"wallet test password", &mut rng),
                Err(Error::WrongWallet)
            ),
            "no overwrite"
        );
        assert_eq!(debug, "Wallet(<unlocked>)");
    }

    #[test]
    fn wallet_requires_password_and_never_converts_plaintext_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        let mut rng = ChaCha20Rng::seed_from_u64(7100);
        let key = sk(7100);
        assert!(matches!(
            Wallet::create(&path, &key, BlockHash::ZERO, b"", &mut rng),
            Err(Error::WeakPassword)
        ));
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        let wallet = Wallet::create(&path, &key, BlockHash::ZERO, b"password", &mut rng).unwrap();
        wallet.new_address("private address label").unwrap();
        drop(wallet);
        let stored = std::fs::read(&path).unwrap();
        for secret in [
            key.to_bytes().as_slice(),
            b"private address label",
            b"spending_key",
        ] {
            assert!(!stored.windows(secret.len()).any(|window| window == secret));
        }
        assert!(matches!(
            Wallet::open(&path, BlockHash::ZERO, b"wrong password"),
            Err(Error::WrongPassword)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), stored);
        let old = dir.path().join("plaintext.redb");
        drop(Database::create(&old).unwrap());
        let before = std::fs::read(&old).unwrap();
        assert!(matches!(
            Wallet::open(&old, BlockHash::ZERO, b"password"),
            Err(Error::UnsupportedWalletEncryption)
        ));
        assert!(matches!(
            Wallet::create(&old, &key, BlockHash::ZERO, b"password", &mut rng),
            Err(Error::WrongWallet)
        ));
        assert_eq!(std::fs::read(old).unwrap(), before);
    }

    #[test]
    fn wallet_rejects_missing_index_metadata_without_upgrading_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        let mut rng = ChaCha20Rng::seed_from_u64(7105);
        let wallet =
            Wallet::create(&path, &sk(7105), BlockHash::ZERO, b"password", &mut rng).unwrap();
        let tx = wallet.db.begin_write().unwrap();
        tx.open_table(META)
            .unwrap()
            .remove(CAPSULE_INDEX_VERSION)
            .unwrap();
        tx.commit().unwrap();
        drop(wallet);
        assert!(matches!(
            Wallet::open(&path, BlockHash::ZERO, b"password"),
            Err(Error::Corrupt("capsule nullifier index version"))
        ));
        let backend =
            EncryptedFile::open(open_wallet_file(&path, false).unwrap(), b"password").unwrap();
        let db = Database::builder().create_with_backend(backend).unwrap();
        let tx = db.begin_read().unwrap();
        assert!(tx
            .open_table(META)
            .unwrap()
            .get(CAPSULE_INDEX_VERSION)
            .unwrap()
            .is_none());
    }

    #[cfg(unix)]
    #[test]
    fn wallet_permissions_are_private_even_with_a_permissive_umask() {
        use std::os::unix::fs::PermissionsExt;

        const CHILD: &str = "KRYPTOS_WALLET_PERMISSION_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // Change umask in an isolated child, never in the multithreaded
            // test process. Use positional arguments rather than shell text.
            let result = std::process::Command::new("sh")
                .args(["-c", "umask 000; exec \"$@\"", "wallet-permission-test"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wallet::tests::wallet_permissions_are_private_even_with_a_permissive_umask",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "child failed: {}\n{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        // Verify the handle is private before redb or a key ever reaches it.
        let file = open_wallet_file(&path, true).unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(file.metadata().unwrap().len(), 0);
        drop(file);
        let mut rng = ChaCha20Rng::seed_from_u64(7101);
        let key = sk(7101);
        let wallet = Wallet::create(
            &path,
            &key,
            BlockHash::ZERO,
            b"wallet test password",
            &mut rng,
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            wallet.keys().spending_key().unwrap().to_bytes(),
            key.to_bytes()
        );
        drop(wallet);

        // Also exercise creation without an already-existing empty file.
        let new_path = dir.path().join("new.redb");
        let wallet = Wallet::create(
            &new_path,
            &key,
            BlockHash::ZERO,
            b"wallet test password",
            &mut rng,
        )
        .unwrap();
        assert_eq!(
            std::fs::metadata(&new_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(wallet);
    }

    #[cfg(unix)]
    #[test]
    fn opening_an_existing_wallet_repairs_broad_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        let mut rng = ChaCha20Rng::seed_from_u64(7102);
        let key = sk(7102);
        drop(
            Wallet::create(
                &path,
                &key,
                BlockHash::ZERO,
                b"wallet test password",
                &mut rng,
            )
            .unwrap(),
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let wallet = Wallet::open(&path, BlockHash::ZERO, b"wallet test password").unwrap();
        assert_eq!(
            wallet.keys().spending_key().unwrap().to_bytes(),
            key.to_bytes()
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(wallet);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            Wallet::create(
                &path,
                &sk(7103),
                BlockHash::ZERO,
                b"wallet test password",
                &mut rng
            ),
            Err(Error::WrongWallet)
        ));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let wallet = Wallet::open(&path, BlockHash::ZERO, b"wallet test password").unwrap();
        assert_eq!(
            wallet.keys().spending_key().unwrap().to_bytes(),
            key.to_bytes()
        );
    }

    #[cfg(unix)]
    #[test]
    fn wallet_paths_refuse_symlinks_without_changing_the_target() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"not a wallet").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("wallet.redb");
        symlink(&target, &link).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(7104);
        assert!(Wallet::create(
            &link,
            &sk(7104),
            BlockHash::ZERO,
            b"wallet test password",
            &mut rng
        )
        .is_err());
        assert!(Wallet::open(&link, BlockHash::ZERO, b"wallet test password").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"not a wallet");
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn opening_a_missing_wallet_does_not_create_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        assert!(matches!(
            Wallet::open(&path, BlockHash::ZERO, b"wallet test password"),
            Err(Error::Io(_))
        ));
        assert!(!path.exists());
    }

    #[test]
    fn opening_an_uninitialized_encrypted_file_does_not_initialize_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        drop(EncryptedFile::create(open_wallet_file(&path, true).unwrap(), b"password").unwrap());
        let before = std::fs::read(&path).unwrap();
        assert!(matches!(
            Wallet::open(&path, BlockHash::ZERO, b"password"),
            Err(Error::WrongWallet)
        ));
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[test]
    // One persisted chain exercises scanning, spending, rollback, and reopening.
    #[allow(clippy::too_many_lines)]
    fn scanning_finds_capsules_persists_records_and_detects_spends() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let other_keys = WalletKeys::from_spending_key(sk(4)).unwrap();
        let genesis = BlockHash::from_bytes([2; 32]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.redb");

        let owner = WalletKeys::from_spending_key(sk(3)).unwrap();
        let b0 = coinbase_block(&mut rng, &other_keys, BlockHash::ZERO, 0, 5);
        let b1 = coinbase_block(&mut rng, &owner, b0.hash(), 1, 1_000_000_000);
        {
            let wallet =
                Wallet::create(&path, &sk(3), genesis, b"wallet test password", &mut rng).unwrap();
            assert_eq!(wallet.scan(&b0).unwrap(), ScanReport { found: 0, spent: 0 });
            assert!(matches!(
                wallet.scan(&b0),
                Err(Error::OutOfOrder {
                    expected: 1,
                    got: 0
                })
            ));
            assert_eq!(wallet.scan(&b1).unwrap(), ScanReport { found: 1, spent: 0 });
            assert_eq!(wallet.balance().unwrap(), 1_000_000_000);
            assert_eq!(wallet.tree_size().unwrap(), 4);
            let position = wallet.unspent().unwrap()[0].position;
            let nullifier = wallet.unspent().unwrap()[0].nullifier;
            assert_eq!(indexed_position(&wallet, &nullifier), Some(position));
        }
        let wallet = Wallet::open(&path, genesis, b"wallet test password").unwrap();
        assert_eq!(wallet.next_height().unwrap(), 2);
        assert_eq!(wallet.scanned_hash(1).unwrap(), Some(b1.hash()));
        let capsule = &wallet.unspent().unwrap()[0];
        let original_nullifier = capsule.nullifier;
        assert_eq!(
            indexed_position(&wallet, &original_nullifier),
            Some(capsule.position)
        );

        let (path_to_capsule, anchor) = wallet.witness(capsule.position).unwrap();
        let mut b = Builder::new(anchor);
        b.add_spend(SpendInfo::new(
            sk(3),
            capsule.capsule.clone(),
            path_to_capsule,
        ))
        .unwrap();
        b.add_output(OutputInfo::new(
            other_keys.default_address().unwrap(),
            RawCoin::from_raw(1_000).unwrap(),
        ))
        .unwrap();
        let fee = Transaction::default_fee_for_actions(2).unwrap();
        let change = 1_000_000_000 - 1_000 - fee.raw();
        b.add_output(OutputInfo::new(
            owner.default_address().unwrap(),
            RawCoin::from_raw(change).unwrap(),
        ))
        .unwrap();
        let spend = b.build_with_fee(fee, pk(), BRANCH, &mut rng).unwrap();
        let mut operation = wallet.add_operation(None, 1, 0).unwrap();
        operation.status = OperationStatus::Confirmed {
            txid: spend.txid(),
            height: 2,
        };
        operation.locked = vec![capsule.position];
        operation.transaction = Some(spend.to_vec());
        wallet.put_operation(&operation).unwrap();
        let mut retained = wallet.add_operation(None, 1, 0).unwrap();
        retained.status = OperationStatus::Confirmed {
            txid: b1.transactions()[0].txid(),
            height: 1,
        };
        wallet.put_operation(&retained).unwrap();
        let mut header = empty_header(2, b1.hash(), anchor);
        header.tx_root = protocol::block::tx_root([spend.txid()]);
        let b2 = Block::new(header, vec![spend]);
        let position = capsule.position;
        let unspent_record = raw_capsule(&wallet, position);
        assert_eq!(wallet.scan(&b2).unwrap(), ScanReport { found: 1, spent: 1 });
        assert_eq!(wallet.balance().unwrap(), change);
        let capsules_after_spend = wallet.capsules().unwrap();
        assert_eq!(capsules_after_spend.len(), 2);
        let change_capsule = capsules_after_spend
            .iter()
            .find(|capsule| capsule.position != position)
            .unwrap();
        let change_nullifier = change_capsule.nullifier;
        assert_eq!(
            indexed_position(&wallet, &change_nullifier),
            Some(change_capsule.position)
        );
        assert_eq!(
            indexed_position(&wallet, &original_nullifier),
            Some(position)
        );
        let spent_record = raw_capsule(&wallet, position);

        wallet.rollback_to(1).unwrap();
        let pending = wallet.operation(operation.id).unwrap();
        assert_eq!(
            pending.status,
            OperationStatus::Submitted {
                txid: operation.status.txid().unwrap(),
                built_at: 2,
            }
        );
        assert_eq!(pending.transaction, operation.transaction);
        assert_eq!(wallet.locked_positions().unwrap(), vec![position]);
        assert_eq!(wallet.operation(retained.id).unwrap(), retained);
        let restored_record = raw_capsule(&wallet, position);
        assert!(!unspent_record.is_empty());
        assert!(!spent_record.is_empty());
        assert!(!restored_record.is_empty());
        assert_eq!(wallet.balance().unwrap(), 1_000_000_000);
        assert_eq!(wallet.tree_size().unwrap(), 4);
        assert_eq!(wallet.capsules().unwrap().len(), 1);
        assert_eq!(
            indexed_position(&wallet, &original_nullifier),
            Some(position)
        );
        assert_eq!(indexed_position(&wallet, &change_nullifier), None);
        wallet.rollback_to(5).unwrap();
        assert_eq!(
            wallet.next_height().unwrap(),
            2,
            "rollback above the tip is a no-op"
        );
        drop(wallet);
        let reopened = Wallet::open(&path, genesis, b"wallet test password").unwrap();
        assert_eq!(reopened.operation(operation.id).unwrap(), pending);
        assert_eq!(reopened.locked_positions().unwrap(), vec![position]);
    }

    #[test]
    fn spending_the_last_capsule_keeps_scan_progress_and_rollback_restores_the_capsule() {
        let mut rng = ChaCha20Rng::seed_from_u64(7401);
        let key = sk(7401);
        let owner = WalletKeys::from_spending_key(key.clone()).unwrap();
        let recipient = WalletKeys::from_spending_key(sk(7402)).unwrap();
        let funding = coinbase_block(&mut rng, &owner, BlockHash::ZERO, 0, 1_000_000_000);
        let (_full_dir, full) = temp_wallet(&key, funding.hash(), &mut rng);
        let (_compact_dir, compact) = temp_wallet(&key, funding.hash(), &mut rng);
        full.scan(&funding).unwrap();
        compact
            .scan_compact(&CompactBlock::from_block(&funding).unwrap())
            .unwrap();

        let funded = full.unspent().unwrap().pop().unwrap();
        let (path, anchor) = full.witness(funded.position).unwrap();
        let mut builder = Builder::new(anchor);
        builder
            .add_spend(SpendInfo::new(key, funded.capsule.clone(), path.clone()))
            .unwrap();
        let fee = Transaction::default_fee_for_actions(2).unwrap();
        builder
            .add_output(OutputInfo::new(
                recipient.default_address().unwrap(),
                RawCoin::from_raw(funded.capsule.value().raw() - fee.raw()).unwrap(),
            ))
            .unwrap();
        let spend = builder.build_with_fee(fee, pk(), BRANCH, &mut rng).unwrap();
        let mut header = empty_header(1, funding.hash(), anchor);
        header.tx_root = protocol::block::tx_root([spend.txid()]);
        let spending = Block::new(header, vec![spend]);
        let empty = Block::new(empty_header(2, spending.hash(), anchor), vec![]);
        let orphaned = coinbase_block(&mut rng, &owner, empty.hash(), 3, 9);

        for (wallet, light) in [(&full, false), (&compact, true)] {
            let scan = |block: &Block| {
                if light {
                    wallet.scan_compact(&CompactBlock::from_block(block).unwrap())
                } else {
                    wallet.scan(block)
                }
                .unwrap()
            };
            assert_eq!(scan(&spending), ScanReport { found: 0, spent: 1 });
            assert_eq!(wallet.balance().unwrap(), 0);
            assert_eq!(wallet.next_height().unwrap(), 2);
            assert_eq!(wallet.capsules().unwrap()[0].spent_at, Some(1));
            assert_eq!(wallet.scanned_hash(1).unwrap(), Some(spending.hash()));
            assert_eq!(scan(&empty), ScanReport::default());
            assert_eq!(wallet.next_height().unwrap(), 3);
            assert_eq!(wallet.scanned_hash(2).unwrap(), Some(empty.hash()));

            assert_eq!(scan(&orphaned), ScanReport { found: 1, spent: 0 });
            let orphaned_capsule = wallet.unspent().unwrap().pop().unwrap();
            assert_eq!(
                indexed_position(wallet, &orphaned_capsule.nullifier),
                Some(orphaned_capsule.position)
            );
            wallet.rollback_to(0).unwrap();
            assert_eq!(wallet.next_height().unwrap(), 1);
            assert_eq!(wallet.scanned_hash(1).unwrap(), None);
            assert_eq!(wallet.capsules().unwrap().len(), 1);
            assert_eq!(indexed_position(wallet, &orphaned_capsule.nullifier), None);
            let unspent = wallet.unspent().unwrap().pop().unwrap();
            assert_eq!(unspent.nullifier, funded.nullifier);
            assert_eq!(unspent.spent_by, None);
            assert_eq!(
                indexed_position(wallet, &funded.nullifier),
                Some(funded.position)
            );
            assert_eq!(
                wallet.witness(unspent.position).unwrap(),
                (path.clone(), anchor)
            );

            let replacement = Block::new(empty_header(1, funding.hash(), anchor), vec![]);
            assert_eq!(scan(&replacement), ScanReport::default());
            assert_eq!(wallet.scanned_hash(1).unwrap(), Some(replacement.hash()));
            assert_eq!(wallet.balance().unwrap(), funded.capsule.value().raw());
        }
    }

    #[test]
    fn compact_scanning_finds_the_same_capsules_and_tree_as_full_scanning() {
        use protocol::compact::CompactBlock;

        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let owner = WalletKeys::from_spending_key(sk(11)).unwrap();
        let other = WalletKeys::from_spending_key(sk(12)).unwrap();
        let b0 = coinbase_block(&mut rng, &other, BlockHash::ZERO, 0, 5);
        let b1 = coinbase_block(&mut rng, &owner, b0.hash(), 1, 1_000_000_000);

        let (_full_dir, full) = temp_wallet(&sk(11), BlockHash::ZERO, &mut rng);
        full.scan(&b0).unwrap();
        full.scan(&b1).unwrap();

        let (_light_dir, light) = temp_wallet(&sk(11), BlockHash::ZERO, &mut rng);
        assert_eq!(
            light
                .scan_compact(&CompactBlock::from_block(&b0).unwrap())
                .unwrap(),
            ScanReport { found: 0, spent: 0 }
        );
        assert_eq!(
            light
                .scan_compact(&CompactBlock::from_block(&b1).unwrap())
                .unwrap(),
            ScanReport { found: 1, spent: 0 }
        );

        assert_eq!(light.balance().unwrap(), full.balance().unwrap());
        assert_eq!(light.tree_size().unwrap(), full.tree_size().unwrap());
        let (lp, la) = light.witness(light.unspent().unwrap()[0].position).unwrap();
        let (fp, fa) = full.witness(full.unspent().unwrap()[0].position).unwrap();
        assert_eq!(la, fa, "same anchor");
        assert_eq!(lp, fp, "same witness");

        light
            .scan_compact(&CompactBlock::from_block(&b1).unwrap())
            .unwrap_err();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn birthday_frontier_bootstrap_preserves_later_capsule_witnesses_and_backup() {
        let mut rng = ChaCha20Rng::seed_from_u64(7201);
        let owner_key = sk(7201);
        let owner = WalletKeys::from_spending_key(owner_key.clone()).unwrap();
        let mut imported = Frontier::<Node, 48>::empty();
        let mut naive = crypto::merkle::MerkleTree::new();
        for value in [11u64, 12, 13] {
            let leaf = pallas::Base::from(value);
            assert!(imported.append(Node::new(leaf)));
            naive.append(leaf).unwrap();
        }
        let empty_root = Anchor::from_base(crypto::merkle::MerkleTree::new().root());
        let genesis = Block::new(empty_header(0, BlockHash::ZERO, empty_root), vec![]);
        let checkpoint_header = empty_header(
            1,
            genesis.hash(),
            Anchor::from_base(*imported.root().inner()),
        );
        let block = coinbase_block(&mut rng, &owner, checkpoint_header.hash(), 2, 50);
        let mut replay_tree = crypto::merkle::MerkleTree::new();
        for action in &CompactBlock::from_block(&block).unwrap().actions {
            naive.append(*action.cmx.inner()).unwrap();
            replay_tree.append(*action.cmx.inner()).unwrap();
        }
        let alternate_base = Block::new(empty_header(1, genesis.hash(), empty_root), vec![]);
        let mut header = empty_header(
            2,
            alternate_base.hash(),
            Anchor::from_base(replay_tree.root()),
        );
        header.tx_root = block.tx_root();
        let replacement = Block::new(header, block.transactions().to_vec());

        for light in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let wallet = Wallet::create_with_birthday(
                dir.path().join("wallet.redb"),
                &owner_key,
                genesis.hash(),
                b"wallet test password",
                2,
                &mut rng,
            )
            .unwrap();
            let scan = |wallet: &Wallet, block: &Block| {
                if light {
                    wallet.scan_compact(&CompactBlock::from_block(block).unwrap())
                } else {
                    wallet.scan(block)
                }
            };
            assert_eq!(wallet.birthday_height().unwrap(), 2);
            assert_eq!(wallet.next_height().unwrap(), 2);
            assert_eq!(wallet.scanned_height().unwrap(), None);
            assert!(scan(&wallet, &block).is_err());
            assert!(wallet.capsules().unwrap().is_empty());

            wallet
                .initialize_scan_checkpoint(&checkpoint_header, imported.clone())
                .unwrap();
            let scan_base = Some((1, checkpoint_header.hash()));
            assert_eq!(wallet.scan_base().unwrap(), scan_base);
            assert_eq!(wallet.scanned_height().unwrap(), Some(1));
            assert_eq!(wallet.tree_size().unwrap(), imported.tree_size());
            scan(&wallet, &block).unwrap();
            let capsule = wallet.unspent().unwrap().pop().unwrap();
            let (path, anchor) = wallet.witness(capsule.position).unwrap();
            assert_eq!(anchor, Anchor::from_base(naive.root()));
            assert_eq!(
                path.root(capsule.capsule.cmx().unwrap().inner()),
                naive.root()
            );

            let backup = wallet.backup_json().unwrap();
            let restored_path = dir.path().join("restored.redb");
            Wallet::restore_backup_json(
                &restored_path,
                &backup,
                genesis.hash(),
                b"wallet test password",
            )
            .unwrap();
            let restored =
                Wallet::open(&restored_path, genesis.hash(), b"wallet test password").unwrap();
            assert_eq!(restored.next_height().unwrap(), 3);
            assert_eq!(restored.scan_base().unwrap(), scan_base);
            assert_eq!(restored.balance().unwrap(), wallet.balance().unwrap());
            assert_eq!(
                restored.witness(capsule.position).unwrap(),
                (path.clone(), anchor)
            );

            restored.rollback_to(1).unwrap();
            assert_eq!(restored.next_height().unwrap(), 2);
            assert_eq!(restored.scan_base().unwrap(), scan_base);
            assert!(restored.capsules().unwrap().is_empty());
            assert!(restored.witness(capsule.position).is_err());
            scan(&restored, &block).unwrap();
            assert_eq!(restored.witness(capsule.position).unwrap(), (path, anchor));

            let mut op = restored.add_operation(None, 2, 1_000).unwrap();
            let txid = block.transactions()[0].txid();
            op.status = OperationStatus::Confirmed { txid, height: 2 };
            restored.put_operation(&op).unwrap();

            let receiving = restored.current_receive_address().unwrap();
            restored.reset_scan_to_genesis().unwrap();
            assert_eq!(restored.next_height().unwrap(), 0);
            assert_eq!(restored.scan_base().unwrap(), None);
            assert_eq!(restored.scanned_height().unwrap(), None);
            assert_eq!(restored.tree_size().unwrap(), 0);
            assert_eq!(restored.balance().unwrap(), 0);
            assert!(restored.witness(capsule.position).is_err());
            assert_eq!(indexed_position(&restored, &capsule.nullifier), None);
            assert_eq!(restored.current_receive_address().unwrap(), receiving);
            assert_eq!(
                restored.operation(op.id).unwrap().status,
                OperationStatus::Submitted { txid, built_at: 2 }
            );

            for block in [&genesis, &alternate_base, &replacement] {
                scan(&restored, block).unwrap();
            }
            let replayed = restored.unspent().unwrap().pop().unwrap();
            assert_eq!(replayed.nullifier, capsule.nullifier);
            assert_ne!(replayed.position, capsule.position);
            assert!(restored.witness(capsule.position).is_err());
            let (path, replayed_anchor) = restored.witness(replayed.position).unwrap();
            assert_ne!(replayed_anchor, anchor);
            assert_eq!(replayed_anchor, replacement.header().commitment_root);
            assert_eq!(
                path.root(replayed.capsule.cmx().unwrap().inner()),
                replay_tree.root()
            );
        }
    }

    #[test]
    fn file_wallet_witnesses_match_the_naive_tree() {
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let (_dir, wallet) = temp_wallet(&sk(5), BlockHash::ZERO, &mut rng);
        let owner = WalletKeys::from_spending_key(sk(5)).unwrap();
        let other = WalletKeys::from_spending_key(sk(6)).unwrap();
        assert!(matches!(wallet.anchor(), Err(Error::Corrupt(_))));
        let b0 = coinbase_block(&mut rng, &owner, BlockHash::ZERO, 0, 7);
        let b1 = coinbase_block(&mut rng, &other, b0.hash(), 1, 8);
        let b2 = coinbase_block(&mut rng, &owner, b1.hash(), 2, 9);
        let mut naive = crypto::merkle::MerkleTree::new();
        for block in [&b0, &b1, &b2] {
            wallet.scan(block).unwrap();
            for leaf in scan_block(&owner, block, &tree_transactions(block).unwrap(), 0)
                .unwrap()
                .leaves
            {
                naive.append(leaf).unwrap();
            }
        }
        let capsules = wallet.unspent().unwrap();
        assert_eq!(capsules.len(), 2);
        let positions: Vec<u64> = capsules.iter().map(|n| n.position).collect();
        let (paths, anchor) = wallet.witnesses(&positions).unwrap();
        assert_eq!(anchor, Anchor::from_base(naive.root()));
        assert_eq!(anchor, wallet.anchor().unwrap());
        for (capsule, path) in capsules.iter().zip(&paths) {
            assert_eq!(
                path.root(capsule.capsule.cmx().unwrap().inner()),
                naive.root()
            );
            assert_eq!(*path, naive.path(capsule.position).unwrap());
        }
        assert!(matches!(wallet.witness(99), Err(Error::NoWitness(99))));
        assert_eq!(wallet.tree_size().unwrap(), 6);

        // Rolling back keeps the older witness valid against the older root.
        wallet.rollback_to(0).unwrap();
        let mut short = crypto::merkle::MerkleTree::new();
        for leaf in scan_block(&owner, &b0, &tree_transactions(&b0).unwrap(), 0)
            .unwrap()
            .leaves
        {
            short.append(leaf).unwrap();
        }
        let (path, anchor) = wallet.witness(positions[0]).unwrap();
        assert_eq!(anchor, Anchor::from_base(short.root()));
        assert_eq!(path, short.path(positions[0]).unwrap());
        assert_eq!(wallet.tree_size().unwrap(), 2);
    }

    #[test]
    fn rotation_receipts_match_full_compact_and_survive_reorg_and_reopen() {
        let mut rng = ChaCha20Rng::seed_from_u64(7300);
        let key = sk(7300);
        let (dir, full) = temp_wallet(&key, BlockHash::ZERO, &mut rng);
        let (_compact_dir, compact) = temp_wallet(&key, BlockHash::ZERO, &mut rng);
        let initial = full.current_receive_address().unwrap().unwrap();
        let empty = Block::new(
            empty_header(0, BlockHash::ZERO, Anchor::from_base(pallas::Base::from(0))),
            vec![],
        );
        let paid = coinbase_block(&mut rng, full.keys(), empty.hash(), 1, 100);
        let old_paid_again = coinbase_block(&mut rng, full.keys(), paid.hash(), 2, 50);
        for (wallet, light) in [(&full, false), (&compact, true)] {
            for block in [&empty, &paid] {
                if light {
                    wallet
                        .scan_compact(&CompactBlock::from_block(block).unwrap())
                        .unwrap();
                } else {
                    wallet.scan(block).unwrap();
                }
            }
            // Receipt scanning already committed the next address, without a
            // receive-address RPC/getter allocating it as a side effect.
            {
                let tx = wallet.db.begin_read().unwrap();
                let meta = tx.open_table(META).unwrap();
                let range = read_address_range(&meta).unwrap();
                assert_eq!(range.end, 2);
                assert_eq!(read_receive_index(&meta, range).unwrap(), Some(1));
            }
            let current = wallet.current_receive_address().unwrap().unwrap();
            assert_eq!(current.0, 1);
            assert_ne!(current.1, initial.1);
            assert_ne!(current.1.kem_key(), initial.1.kem_key());
            if light {
                wallet
                    .scan_compact(&CompactBlock::from_block(&old_paid_again).unwrap())
                    .unwrap();
            } else {
                wallet.scan(&old_paid_again).unwrap();
            }
            assert_eq!(wallet.balance().unwrap(), 150);
            assert_eq!(
                wallet.current_receive_address().unwrap(),
                Some(current.clone())
            );
            wallet.rollback_to(0).unwrap();
            if light {
                wallet
                    .scan_compact(&CompactBlock::from_block(&paid).unwrap())
                    .unwrap();
            } else {
                wallet.scan(&paid).unwrap();
            }
            assert_eq!(wallet.current_receive_address().unwrap(), Some(current));
            assert_eq!(wallet.address_scan_range().unwrap().end, 2);
        }
        let current = full.current_receive_address().unwrap();
        drop(full);
        let reopened = Wallet::open(
            dir.path().join("wallet.redb"),
            BlockHash::ZERO,
            b"wallet test password",
        )
        .unwrap();
        assert_eq!(reopened.current_receive_address().unwrap(), current);
        assert_eq!(reopened.balance().unwrap(), 100);
    }

    #[test]
    fn address_birthdays_follow_rollback_for_full_and_compact_scans() {
        let mut rng = ChaCha20Rng::seed_from_u64(7301);
        let key = sk(7301);
        let frontier = Frontier::<Node, 48>::empty();
        let anchor = Anchor::from_base(*frontier.root().inner());
        let base = empty_header(0, BlockHash::ZERO, anchor);
        let first = Block::new(empty_header(1, base.hash(), anchor), vec![]);
        let second = Block::new(empty_header(2, first.hash(), anchor), vec![]);
        let third = Block::new(empty_header(3, second.hash(), anchor), vec![]);
        let birthdays = |wallet: &Wallet| {
            let tx = wallet.db.begin_read().unwrap();
            let meta = tx.open_table(META).unwrap();
            read_address_birthdays(&meta, AddressScanRange { start: 0, end: 2 }).unwrap()
        };
        let recipient = WalletKeys::from_spending_key(key.clone())
            .unwrap()
            .address(DiversifierIndex::from(1))
            .unwrap();
        let receiving = (1, recipient.clone());
        let credit = RawCoin::from_raw(50).unwrap();
        let mut builder = Builder::new(anchor);
        builder
            .add_output(OutputInfo::new(recipient, credit))
            .unwrap();
        let payment = builder
            .build_coinbase(pk(), credit, BRANCH, &mut rng)
            .unwrap();
        let mut header = empty_header(1, base.hash(), anchor);
        header.tx_root = protocol::block::tx_root([payment.txid()]);
        let replacement = Block::new(header, vec![payment]);

        for light in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("wallet.redb");
            let wallet = Wallet::create_with_birthday(
                &path,
                &key,
                BlockHash::ZERO,
                b"wallet test password",
                1,
                &mut rng,
            )
            .unwrap();
            wallet
                .initialize_scan_checkpoint(&base, frontier.clone())
                .unwrap();
            let scan = |block: &Block| {
                if light {
                    wallet.scan_compact(&CompactBlock::from_block(block).unwrap())
                } else {
                    wallet.scan(block)
                }
                .unwrap()
            };
            for block in [&first, &second, &third] {
                scan(block);
            }
            assert_eq!(
                wallet.new_address("shared before reorg").unwrap(),
                receiving
            );
            assert_eq!(birthdays(&wallet), [1, 4]);
            // Scan keys must reflect the lowered birthdays even when the
            // allocated key range stays the same.
            wallet.scanning_keys().unwrap();
            wallet.rollback_to(2).unwrap();
            assert_eq!(wallet.next_height().unwrap(), 3);
            assert_eq!(birthdays(&wallet), [1, 3]);
            wallet.rollback_to(0).unwrap();
            assert_eq!(wallet.next_height().unwrap(), 1);
            assert_eq!(birthdays(&wallet), [1, 1]);
            assert_eq!(wallet.scan_base().unwrap(), Some((0, base.hash())));
            assert_eq!(wallet.birthday_height().unwrap(), 1);
            assert_eq!(
                wallet.current_receive_address().unwrap(),
                Some(receiving.clone())
            );
            assert_eq!(scan(&replacement).found, 1);
            drop(wallet);
            let wallet = Wallet::open(&path, BlockHash::ZERO, b"wallet test password").unwrap();
            assert_eq!(wallet.balance().unwrap(), 50);
            assert_eq!(birthdays(&wallet), [1, 1]);
        }
    }

    #[test]
    fn receive_rotation_can_be_disabled_persisted_and_reenabled() {
        let mut rng = ChaCha20Rng::seed_from_u64(7310);
        let key = sk(7310);
        let (dir, wallet) = temp_wallet(&key, BlockHash::ZERO, &mut rng);
        let current = wallet.current_receive_address().unwrap().unwrap();
        assert!(wallet.auto_rotate_receive().unwrap());
        let empty = Block::new(
            empty_header(0, BlockHash::ZERO, Anchor::from_base(pallas::Base::from(0))),
            vec![],
        );
        wallet.scan(&empty).unwrap();

        wallet.set_auto_rotate_receive(false).unwrap();
        let paid = coinbase_block(&mut rng, wallet.keys(), empty.hash(), 1, 100);
        wallet.scan(&paid).unwrap();
        assert_eq!(
            wallet.current_receive_address().unwrap(),
            Some(current.clone())
        );
        assert_eq!(wallet.address_scan_range().unwrap().end, 1);
        let paid_again = coinbase_block(&mut rng, wallet.keys(), paid.hash(), 2, 50);
        wallet.scan(&paid_again).unwrap();
        assert_eq!(
            wallet.current_receive_address().unwrap(),
            Some(current.clone())
        );
        assert_eq!(wallet.address_scan_range().unwrap().end, 1);
        assert_eq!(wallet.balance().unwrap(), 150);
        drop(wallet);

        let wallet = Wallet::open(
            dir.path().join("wallet.redb"),
            BlockHash::ZERO,
            b"wallet test password",
        )
        .unwrap();
        assert!(!wallet.auto_rotate_receive().unwrap());
        assert_eq!(
            wallet.current_receive_address().unwrap(),
            Some(current.clone())
        );
        wallet.set_auto_rotate_receive(true).unwrap();
        let parent = wallet.scanned_hash(2).unwrap().unwrap();
        let block = coinbase_block(&mut rng, wallet.keys(), parent, 3, 25);
        wallet.scan(&block).unwrap();
        let rotated = wallet.current_receive_address().unwrap().unwrap();
        assert_eq!(rotated.0, 1);
        assert_ne!(rotated.1, current.1);
        assert_eq!(wallet.address_scan_range().unwrap().end, 2);
        assert_eq!(wallet.balance().unwrap(), 175);
    }

    #[test]
    fn rotation_send_builds_use_distinct_change_and_keep_all_keys_scannable() {
        let mut rng = ChaCha20Rng::seed_from_u64(7301);
        let (_dir, wallet) = temp_wallet(&sk(7301), BlockHash::ZERO, &mut rng);
        let funding = coinbase_block(&mut rng, wallet.keys(), BlockHash::ZERO, 0, 1_000_000_000);
        wallet.scan(&funding).unwrap();
        let before = wallet.current_receive_address().unwrap().unwrap();
        let recipient = WalletKeys::from_spending_key(sk(8301))
            .unwrap()
            .default_address()
            .unwrap();
        let payment = Payment {
            recipient,
            amount: RawCoin::from_raw(10_000).unwrap(),
        };
        let mut changes = Vec::new();
        let mut built = Vec::new();
        for _ in 0..2 {
            let transaction =
                crate::spend::build_payment(&wallet, payment.clone(), pk(), BRANCH, &mut rng)
                    .unwrap();
            let block = Block::new(
                empty_header(1, funding.hash(), Anchor::from_base(pallas::Base::from(1))),
                vec![transaction],
            );
            let scan = scan_block_with_keys(
                wallet.keys(),
                &wallet.scanning_keys().unwrap(),
                &block,
                &tree_transactions(&block).unwrap(),
                wallet.tree_size().unwrap(),
            )
            .unwrap();
            assert_eq!(scan.found.len(), 1);
            let owned = scan.found.first().unwrap();
            let change = wallet
                .keys
                .address_for_capsule(&owned.capsule, owned.legacy_address)
                .unwrap();
            let current = wallet.current_receive_address().unwrap().unwrap();
            assert_ne!(change, before.1);
            assert_ne!(change, current.1);
            assert_ne!(change, wallet.keys.default_address().unwrap());
            assert!(wallet.scans_address(&change).unwrap());
            changes.push(change);
            built.push(block);
        }
        assert_ne!(changes.first(), changes.get(1));
        let current = wallet.current_receive_address().unwrap();
        wallet.scan(built.first().unwrap()).unwrap();
        assert_eq!(
            wallet.current_receive_address().unwrap(),
            current,
            "confirming change must not rotate again"
        );
    }

    #[test]
    fn rotation_restore_chooses_a_fresh_address_and_missing_metadata_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        let mut rng = ChaCha20Rng::seed_from_u64(7302);
        let wallet = Wallet::restore(
            &path,
            &sk(7302),
            BlockHash::ZERO,
            b"wallet test password",
            42,
            &mut rng,
        )
        .unwrap();
        assert_eq!(wallet.current_receive_address().unwrap().unwrap().0, 43);
        let tx = wallet.db.begin_write().unwrap();
        tx.open_table(META)
            .unwrap()
            .remove(CURRENT_RECEIVE_ADDRESS)
            .unwrap();
        tx.commit().unwrap();
        drop(wallet);
        assert!(matches!(
            Wallet::open(&path, BlockHash::ZERO, b"wallet test password"),
            Err(Error::Corrupt("missing receive address"))
        ));
    }

    #[test]
    fn rotation_parallel_readers_reserve_only_one_current_address() {
        let mut rng = ChaCha20Rng::seed_from_u64(7303);
        let (_dir, wallet) = temp_wallet(&sk(7303), BlockHash::ZERO, &mut rng);
        wallet.reserve_send_address(false).unwrap();
        let results = std::thread::scope(|scope| {
            (0..8)
                .map(|_| scope.spawn(|| wallet.current_receive_address().unwrap().unwrap()))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(results.iter().all(|result| Some(result) == results.first()));
        assert_eq!(wallet.address_scan_range().unwrap().end, 2);
    }

    #[test]
    fn rotation_exhaustion_does_not_block_receipts_or_partially_reserve_change() {
        let mut rng = ChaCha20Rng::seed_from_u64(7304);
        let (_dir, wallet) = temp_wallet(&sk(7304), BlockHash::ZERO, &mut rng);
        let last = MAX_SCAN_ADDRESSES.checked_sub(1).unwrap();
        // Keep this fixture's scan range to one key at the allocation boundary.
        let tx = wallet.db.begin_write().unwrap();
        {
            let mut meta = tx.open_table(META).unwrap();
            meta.insert(ADDRESS_KEY_START, last.to_le_bytes().as_slice())
                .unwrap();
            meta.insert(NEXT_ADDRESS, MAX_SCAN_ADDRESSES.to_le_bytes().as_slice())
                .unwrap();
            meta.insert(CURRENT_RECEIVE_ADDRESS, last.to_le_bytes().as_slice())
                .unwrap();
        }
        tx.commit().unwrap();
        let current = wallet.current_receive_address().unwrap().unwrap();
        assert!(wallet.reserve_send_address(true).is_err());
        assert_eq!(
            wallet.current_receive_address().unwrap(),
            Some(current.clone())
        );
        let mut builder = Builder::new(Anchor::from_base(pallas::Base::from(0)));
        builder
            .add_output(OutputInfo::new(current.1, RawCoin::from_raw(100).unwrap()))
            .unwrap();
        let payment = builder
            .build_coinbase(pk(), RawCoin::from_raw(100).unwrap(), BRANCH, &mut rng)
            .unwrap();
        let block = Block::new(
            empty_header(0, BlockHash::ZERO, Anchor::from_base(pallas::Base::from(0))),
            vec![payment],
        );
        assert_eq!(
            wallet
                .scan_compact(&CompactBlock::from_block(&block).unwrap())
                .unwrap()
                .found,
            1
        );
        assert_eq!(wallet.balance().unwrap(), 100);
        assert_eq!(wallet.current_receive_address().unwrap(), None);
        assert_eq!(wallet.address_scan_range().unwrap().end, MAX_SCAN_ADDRESSES);
    }

    #[test]
    fn rotation_scan_failure_rolls_back_retirement_and_rejects_corrupt_current() {
        let mut rng = ChaCha20Rng::seed_from_u64(7305);
        let (dir, wallet) = temp_wallet(&sk(7305), BlockHash::ZERO, &mut rng);
        let current = wallet.current_receive_address().unwrap();
        let before = wallet.backup_json().unwrap();
        let block = coinbase_block(&mut rng, wallet.keys(), BlockHash::ZERO, 0, 100);
        let tree = tree_transactions(&block).unwrap();
        assert!(wallet
            .apply(0, block.hash(), |keys, position| {
                let mut scan = scan_block_with_keys(wallet.keys(), keys, &block, &tree, position)?;
                scan.found.push(scan.found.first().unwrap().clone());
                Ok(scan)
            })
            .is_err());
        assert_eq!(
            wallet.backup_json().unwrap(),
            before,
            "a failed scan must roll back the new address reservation too"
        );
        assert_eq!(wallet.current_receive_address().unwrap(), current);
        assert_eq!(wallet.balance().unwrap(), 0);
        assert_eq!(wallet.next_height().unwrap(), 0);
        let tx = wallet.db.begin_write().unwrap();
        tx.open_table(META)
            .unwrap()
            .insert(CURRENT_RECEIVE_ADDRESS, 1u64.to_le_bytes().as_slice())
            .unwrap();
        tx.commit().unwrap();
        drop(wallet);
        assert!(matches!(
            Wallet::open(
                dir.path().join("wallet.redb"),
                BlockHash::ZERO,
                b"wallet test password"
            ),
            Err(Error::Corrupt(
                "receive address exceeds allocated key range"
            ))
        ));
    }

    #[test]
    fn addresses_are_handed_out_with_labels_and_map_back() {
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let (_dir, wallet) = temp_wallet(&sk(11), BlockHash::ZERO, &mut rng);
        let (first, a) = wallet.new_address("alice").unwrap();
        let (second, b) = wallet.new_address("bob").unwrap();
        assert_eq!((first, second), (1, 2));
        assert_ne!(a, b);
        assert_ne!(a.kem_key(), b.kem_key());
        let listed = wallet.addresses().unwrap();
        assert_eq!(listed.len(), 3, "default plus two");
        assert_eq!(listed[0].0, 0);
        assert_eq!(listed[1], (1, a, "alice".to_string()));
        assert_eq!(listed[2], (2, b.clone(), "bob".to_string()));
        assert_eq!(wallet.address_index_of(&b), Some(2));
        assert_eq!(
            wallet.address_index_of(&wallet.keys().default_address().unwrap()),
            Some(0)
        );
        let other = WalletKeys::from_spending_key(sk(12)).unwrap();
        assert_eq!(
            wallet.address_index_of(&other.default_address().unwrap()),
            None
        );
    }

    #[test]
    fn recovery_range_is_persistent_and_reserved_before_issuing_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("restore.redb");
        let mut rng = ChaCha20Rng::seed_from_u64(7201);
        let wallet = Wallet::restore(
            &path,
            &sk(7201),
            BlockHash::ZERO,
            b"wallet test password",
            42,
            &mut rng,
        )
        .unwrap();
        assert_eq!(
            wallet.address_scan_range().unwrap(),
            AddressScanRange { start: 0, end: 43 }
        );
        drop(wallet);
        let wallet = Wallet::open(&path, BlockHash::ZERO, b"wallet test password").unwrap();
        assert_eq!(wallet.new_address("after recovery").unwrap().0, 43);
        assert_eq!(wallet.address_scan_range().unwrap().end, 44);
    }

    #[test]
    fn unsupported_scheme_and_unrecoverable_ranges_fail_explicitly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad-restore.redb");
        let mut rng = ChaCha20Rng::seed_from_u64(7202);
        for last in [MAX_SCAN_ADDRESSES, u64::MAX] {
            assert!(Wallet::restore(
                &path,
                &sk(7202),
                BlockHash::ZERO,
                b"wallet test password",
                last,
                &mut rng
            )
            .is_err());
            assert!(
                !path.exists(),
                "range validation must precede file creation"
            );
        }
        let wallet = Wallet::restore(
            &path,
            &sk(7202),
            BlockHash::ZERO,
            b"wallet test password",
            MAX_SCAN_ADDRESSES - 1,
            &mut rng,
        )
        .unwrap();
        assert!(wallet.new_address("over limit").is_err());
        assert_eq!(wallet.address_scan_range().unwrap().end, MAX_SCAN_ADDRESSES);
        let tx = wallet.db.begin_write().unwrap();
        tx.open_table(META)
            .unwrap()
            .insert(ADDRESS_KEY_SCHEME, [99u8].as_slice())
            .unwrap();
        tx.commit().unwrap();
        drop(wallet);
        assert!(matches!(
            Wallet::open(&path, BlockHash::ZERO, b"wallet test password"),
            Err(Error::Corrupt("unsupported address key scheme"))
        ));
    }

    #[test]
    fn ek_only_wallet_is_refused_before_capsule_rows_are_interpreted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ek-only.redb");
        let mut rng = ChaCha20Rng::seed_from_u64(7204);
        let wallet = Wallet::create(
            &path,
            &sk(7204),
            BlockHash::ZERO,
            b"wallet test password",
            &mut rng,
        )
        .unwrap();
        let incompatible_row = [0xff; 17];
        let tx = wallet.db.begin_write().unwrap();
        {
            let mut meta = tx.open_table(META).unwrap();
            meta.insert(ADDRESS_KEY_SCHEME, [3u8].as_slice()).unwrap();
            meta.remove(CAPSULE_INDEX_VERSION).unwrap();
            tx.open_table(CAPSULES)
                .unwrap()
                .insert(0, incompatible_row.as_slice())
                .unwrap();
        }
        tx.commit().unwrap();
        drop(wallet);

        assert!(matches!(
            Wallet::open(&path, BlockHash::ZERO, b"wallet test password"),
            Err(Error::Corrupt("unsupported address key scheme"))
        ));
        let backend = EncryptedFile::open(
            open_wallet_file(&path, false).unwrap(),
            b"wallet test password",
        )
        .unwrap();
        let db = Database::builder().create_with_backend(backend).unwrap();
        let tx = db.begin_read().unwrap();
        let meta = tx.open_table(META).unwrap();
        assert_eq!(meta.get(ADDRESS_KEY_SCHEME).unwrap().unwrap().value(), [3]);
        assert!(meta.get(CAPSULE_INDEX_VERSION).unwrap().is_none());
        assert_eq!(
            tx.open_table(CAPSULES)
                .unwrap()
                .get(0)
                .unwrap()
                .unwrap()
                .value(),
            incompatible_row
        );
    }

    #[test]
    fn versioned_wallet_does_not_guess_a_missing_allocation_counter() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("restore.redb");
        let mut rng = ChaCha20Rng::seed_from_u64(7203);
        let wallet = Wallet::restore(
            &path,
            &sk(7203),
            BlockHash::ZERO,
            b"wallet test password",
            42,
            &mut rng,
        )
        .unwrap();
        let tx = wallet.db.begin_write().unwrap();
        tx.open_table(META).unwrap().remove(NEXT_ADDRESS).unwrap();
        tx.commit().unwrap();
        drop(wallet);
        assert!(matches!(
            Wallet::open(&path, BlockHash::ZERO, b"wallet test password"),
            Err(Error::Corrupt("missing address allocation counter"))
        ));
    }

    #[test]
    fn operations_persist_and_lock_capsules_while_pending() {
        let mut rng = ChaCha20Rng::seed_from_u64(13);
        let (_dir, wallet) = temp_wallet(&sk(13), BlockHash::ZERO, &mut rng);
        let payment = Payment {
            recipient: wallet.keys().default_address().unwrap(),
            amount: RawCoin::from_raw(5).unwrap(),
        };
        let mut op = wallet
            .add_operation(Some(payment.clone()), 3, 1_000)
            .unwrap();
        assert_eq!(op.id, 1);
        assert_eq!(wallet.add_operation(Some(payment), 3, 1_001).unwrap().id, 2);
        op.locked = vec![4, 9];
        op.status = crate::operations::OperationStatus::Proving;
        wallet.put_operation(&op).unwrap();
        assert_eq!(wallet.operation(1).unwrap(), op);
        assert_eq!(wallet.operations().unwrap().len(), 2);
        assert_eq!(wallet.locked_positions().unwrap(), vec![4, 9]);
        op.status = crate::operations::OperationStatus::Cancelled;
        wallet.put_operation(&op).unwrap();
        assert_eq!(wallet.locked_positions().unwrap().len(), 0);
        assert!(matches!(wallet.operation(7), Err(Error::NoOperation(7))));
    }

    #[test]
    fn operation_updates_cannot_overwrite_a_cancellation_or_a_prover_claim() {
        let mut rng = ChaCha20Rng::seed_from_u64(16);
        let (_dir, wallet) = temp_wallet(&sk(16), BlockHash::ZERO, &mut rng);
        let queued = wallet.add_operation(None, 1, 0).unwrap();
        let mut cancelled = queued.clone();
        cancelled.status = OperationStatus::Cancelled;
        let mut building = queued.clone();
        building.status = OperationStatus::Building;
        assert!(wallet
            .compare_and_swap_operation(&queued, &cancelled)
            .unwrap());
        assert!(!wallet
            .compare_and_swap_operation(&queued, &building)
            .unwrap());
        assert_eq!(wallet.operation(queued.id).unwrap(), cancelled);

        wallet.put_operation(&queued).unwrap();
        assert!(wallet
            .compare_and_swap_operation(&queued, &building)
            .unwrap());
        assert!(!wallet
            .compare_and_swap_operation(&queued, &cancelled)
            .unwrap());
        assert_eq!(wallet.operation(queued.id).unwrap(), building);
        cancelled.id = 999;
        assert!(wallet
            .compare_and_swap_operation(&building, &cancelled)
            .is_err());
        assert!(!wallet
            .compare_and_swap_operation(&cancelled, &cancelled)
            .unwrap());
    }

    #[test]
    fn a_mined_reward_is_found_in_its_block() {
        let mut rng = ChaCha20Rng::seed_from_u64(61);
        let owner = WalletKeys::from_spending_key(sk(61)).unwrap();
        let (_dir, wallet) = temp_wallet(&sk(61), BlockHash::ZERO, &mut rng);
        let b0 = coinbase_block(&mut rng, &owner, BlockHash::ZERO, 0, 7);
        let b1 = coinbase_block(&mut rng, &owner, b0.hash(), 1, 8);
        // Genesis has no coinbase; subsequent rewards enter immediately.
        wallet.scan(&b0).unwrap();
        let size_before = wallet.tree_size().unwrap();
        wallet.scan(&b1).unwrap();
        assert_eq!(wallet.balance().unwrap(), 7 + 8, "genesis has no coinbase");
        let reward = wallet
            .unspent()
            .unwrap()
            .into_iter()
            .find(|n| n.capsule.value().raw() == 8)
            .unwrap();
        let leaves = size_before..size_before + b1.transactions()[0].actions().len() as u64;
        assert!(
            leaves.contains(&reward.position),
            "one of the leaves block 1 added"
        );
        assert_eq!(
            (reward.height, reward.txid),
            (1, Some(b1.transactions()[0].txid()))
        );

        wallet.rollback_to(0).unwrap();
        assert_eq!(wallet.balance().unwrap(), 7, "a rollback removes block 1");
    }
}
