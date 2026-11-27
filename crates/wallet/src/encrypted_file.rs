//! Password-encrypted storage backend for the complete redb wallet database.
//!
//! The redb logical byte stream is split into 4,048-byte pages. Each page is stored
//! as two alternating XChaCha20-Poly1305 records with fresh nonces and
//! page-index, slot and generation AAD. A durable copy is retained while its
//! replacement is written, including when redb updates only part of a page. A
//! small cleartext header contains only the format/KDF profile, salt, password
//! verifier, and two authenticated logical-length slots.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{File, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::{Bound, Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use redb::{BackendError, StorageBackend};
use zeroize::Zeroizing;

use crate::{Error, Result};

const MAGIC: &[u8; 8] = b"KRYWAL01";
const FORMAT_VERSION: u32 = 1;
#[cfg(not(test))]
const KDF_PROFILE_ARGON2ID_V1: u32 = 1;
#[cfg(test)]
const KDF_PROFILE_ARGON2ID_V1: u32 = 0x8000_0001;
const HEADER_LEN: u64 = 3 * 4096;
const PAGE_SIZE: usize = 4096 - 8 - NONCE_LEN - TAG_LEN;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const RECORD_LEN: u64 = (8 + NONCE_LEN + PAGE_SIZE + TAG_LEN) as u64;
const PAGE_RECORDS_LEN: u64 = 2 * RECORD_LEN;
const LENGTH_SLOT_START: usize = 4096;
const LENGTH_SLOT_STRIDE: usize = 4096;
const LENGTH_SLOT_LEN: usize = 56;
const PASSWORD_CHECK: &[u8; 16] = b"kw-wallet-key-v1";

#[cfg(not(test))]
const ARGON_MEMORY_KIB: u32 = 64 * 1024;
#[cfg(not(test))]
const ARGON_TIME_COST: u32 = 3;
#[cfg(not(test))]
const ARGON_LANES: u32 = 4;

// Keep unit tests quick. These files are test-only and are never accepted by a
// non-test build: their distinct KDF profile is deliberately unsupported there.
#[cfg(test)]
const ARGON_MEMORY_KIB: u32 = 8 * 1024;
#[cfg(test)]
const ARGON_TIME_COST: u32 = 1;
#[cfg(test)]
const ARGON_LANES: u32 = 1;

/// Authenticated storage for one redb database.
pub(crate) struct EncryptedFile {
    file: Mutex<FileState>,
    cipher: XChaCha20Poly1305,
    header_prefix: [u8; 32],
    locked: AtomicBool,
}

struct FileState {
    file: File,
    // A page may reuse its previous slot only after its current slot is durable.
    unsynced_pages: BTreeSet<u64>,
}

impl FileState {
    fn new(file: File) -> Self {
        Self {
            file,
            unsynced_pages: BTreeSet::new(),
        }
    }

    fn sync(&mut self) -> io::Result<()> {
        self.file.sync_data()?;
        self.unsynced_pages.clear();
        Ok(())
    }
}

impl Deref for FileState {
    type Target = File;

    fn deref(&self) -> &Self::Target {
        &self.file
    }
}

impl DerefMut for FileState {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.file
    }
}

impl fmt::Debug for EncryptedFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EncryptedFile(<wallet data>)")
    }
}

impl EncryptedFile {
    /// Initializes a new encrypted redb file in an already-private empty file.
    pub(crate) fn create(file: File, password: &[u8]) -> Result<Self> {
        if password.is_empty() {
            return Err(Error::WeakPassword);
        }
        lock_file(&file)?;
        if file.metadata()?.len() != 0 {
            return Err(Error::WrongWallet);
        }

        let mut header = [0u8; HEADER_LEN as usize];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&KDF_PROFILE_ARGON2ID_V1.to_le_bytes());
        OsRng
            .try_fill_bytes(&mut header[16..32])
            .map_err(|_| Error::Entropy)?;
        let mut header_prefix = [0u8; 32];
        header_prefix.copy_from_slice(&header[..32]);

        let key = derive_key(password, &header[16..32])?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| Error::Corrupt("wallet encryption key"))?;
        let mut verifier_nonce = [0u8; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut verifier_nonce)
            .map_err(|_| Error::Entropy)?;
        let verifier_aad = password_aad(&header_prefix);
        let verifier = cipher
            .encrypt(
                XNonce::from_slice(&verifier_nonce),
                Payload {
                    msg: PASSWORD_CHECK,
                    aad: &verifier_aad,
                },
            )
            .map_err(|_| Error::Corrupt("wallet password verifier"))?;
        header[32..56].copy_from_slice(&verifier_nonce);
        header[56..88].copy_from_slice(&verifier);

        let file = Self {
            file: Mutex::new(FileState::new(file)),
            cipher,
            header_prefix,
            locked: AtomicBool::new(true),
        };
        file.file
            .lock()
            .map_err(|_| Error::Corrupt("wallet file lock"))?
            .set_len(HEADER_LEN)?;
        file.write_header(&header)?;
        file.write_length_slot(0, 0, 0)?;
        file.file
            .lock()
            .map_err(|_| Error::Corrupt("wallet file lock"))?
            .sync_all()?;
        Ok(file)
    }

    /// Opens and authenticates an existing encrypted redb file.
    pub(crate) fn open(mut file: File, password: &[u8]) -> Result<Self> {
        if password.is_empty() {
            return Err(Error::WrongPassword);
        }
        lock_file(&file)?;
        let mut header = [0u8; HEADER_LEN as usize];
        file.seek(SeekFrom::Start(0))?;
        if file.metadata()?.len() < HEADER_LEN {
            return Err(Error::UnsupportedWalletEncryption);
        }
        file.read_exact(&mut header)?;
        if &header[..8] != MAGIC {
            return Err(Error::UnsupportedWalletEncryption);
        }
        if u32::from_le_bytes(header[8..12].try_into().map_err(|_| Error::WrongWallet)?)
            != FORMAT_VERSION
            || u32::from_le_bytes(header[12..16].try_into().map_err(|_| Error::WrongWallet)?)
                != KDF_PROFILE_ARGON2ID_V1
            || header[88..LENGTH_SLOT_START].iter().any(|byte| *byte != 0)
            || header[LENGTH_SLOT_START + LENGTH_SLOT_LEN..LENGTH_SLOT_START + LENGTH_SLOT_STRIDE]
                .iter()
                .any(|byte| *byte != 0)
            || header[LENGTH_SLOT_START + LENGTH_SLOT_STRIDE + LENGTH_SLOT_LEN..]
                .iter()
                .any(|byte| *byte != 0)
        {
            return Err(Error::UnsupportedWalletEncryption);
        }
        let mut header_prefix = [0u8; 32];
        header_prefix.copy_from_slice(&header[..32]);
        let key = derive_key(password, &header[16..32])?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| Error::Corrupt("wallet encryption key"))?;
        let verifier_aad = password_aad(&header_prefix);
        let verifier = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&header[32..56]),
                    Payload {
                        msg: &header[56..88],
                        aad: &verifier_aad,
                    },
                )
                .map_err(|_| Error::WrongPassword)?,
        );
        if verifier.as_slice() != PASSWORD_CHECK {
            return Err(Error::WrongPassword);
        }

        let result = Self {
            file: Mutex::new(FileState::new(file)),
            cipher,
            header_prefix,
            locked: AtomicBool::new(true),
        };
        result.logical_len()?;
        Ok(result)
    }

    fn write_header(&self, header: &[u8; HEADER_LEN as usize]) -> Result<()> {
        let mut file = self
            .file
            .lock()
            .map_err(|_| Error::Corrupt("wallet file lock"))?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(header)?;
        Ok(())
    }

    fn logical_len(&self) -> io::Result<u64> {
        let mut file = self.file.lock().map_err(lock_poisoned)?;
        self.read_logical_len(&mut file)
    }

    fn read_logical_len(&self, file: &mut FileState) -> io::Result<u64> {
        let mut valid: Option<(u64, u64)> = None;
        for slot in 0..2 {
            if let Some((generation, length)) = self.read_length_slot(file, slot)? {
                if valid.is_none_or(|(previous, _)| generation > previous) {
                    valid = Some((generation, length));
                }
            }
        }
        let length = valid
            .map(|(_, length)| length)
            .ok_or_else(|| invalid_data("wallet length metadata is damaged"))?;
        if file.metadata()?.len() < Self::physical_len(Self::page_count(length))? {
            return Err(invalid_data("wallet database is truncated"));
        }
        Ok(length)
    }

    fn read_length_slot(
        &self,
        file: &mut FileState,
        slot: usize,
    ) -> io::Result<Option<(u64, u64)>> {
        let mut record = [0u8; LENGTH_SLOT_LEN];
        let offset = LENGTH_SLOT_START + slot * LENGTH_SLOT_STRIDE;
        file.seek(SeekFrom::Start(offset as u64))?;
        file.read_exact(&mut record)?;
        let generation = u64::from_le_bytes(
            record[..8]
                .try_into()
                .map_err(|_| invalid_data("wallet length metadata"))?,
        );
        if record.iter().all(|byte| *byte == 0) {
            return Ok(None);
        }
        let aad = length_aad(&self.header_prefix, slot, generation);
        let plaintext = match self.cipher.decrypt(
            XNonce::from_slice(&record[8..32]),
            Payload {
                msg: &record[32..],
                aad: &aad,
            },
        ) {
            Ok(plaintext) => Zeroizing::new(plaintext),
            Err(_) => return Ok(None),
        };
        if plaintext.len() != 8 {
            return Ok(None);
        }
        let length = u64::from_le_bytes(
            plaintext
                .as_slice()
                .try_into()
                .map_err(|_| invalid_data("wallet length metadata"))?,
        );
        Ok(Some((generation, length)))
    }

    fn write_length_slot(&self, slot: usize, generation: u64, length: u64) -> Result<()> {
        let mut nonce = [0u8; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Entropy)?;
        let aad = length_aad(&self.header_prefix, slot, generation);
        let ciphertext = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &length.to_le_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Corrupt("wallet length metadata"))?;
        let mut record = [0u8; LENGTH_SLOT_LEN];
        record[..8].copy_from_slice(&generation.to_le_bytes());
        record[8..32].copy_from_slice(&nonce);
        record[32..].copy_from_slice(&ciphertext);
        let mut file = self
            .file
            .lock()
            .map_err(|_| Error::Corrupt("wallet file lock"))?;
        file.seek(SeekFrom::Start(
            (LENGTH_SLOT_START + slot * LENGTH_SLOT_STRIDE) as u64,
        ))?;
        file.write_all(&record)?;
        Ok(())
    }

    fn page_count(length: u64) -> u64 {
        length / PAGE_SIZE as u64 + u64::from(length % PAGE_SIZE as u64 != 0)
    }

    fn physical_len(pages: u64) -> io::Result<u64> {
        pages
            .checked_mul(PAGE_RECORDS_LEN)
            .and_then(|records| HEADER_LEN.checked_add(records))
            .ok_or_else(|| invalid_data("wallet database is too large"))
    }

    fn page_offset(index: u64) -> io::Result<u64> {
        index
            .checked_mul(PAGE_RECORDS_LEN)
            .and_then(|offset| HEADER_LEN.checked_add(offset))
            .ok_or_else(|| invalid_data("wallet page offset overflow"))
    }

    fn page_aad(&self, index: u64, slot: usize, generation: u64) -> [u8; 49] {
        let mut aad = [0u8; 49];
        aad[..32].copy_from_slice(&self.header_prefix);
        aad[32..40].copy_from_slice(&index.to_le_bytes());
        aad[40] = slot as u8;
        aad[41..].copy_from_slice(&generation.to_le_bytes());
        aad
    }

    fn read_page_record(
        &self,
        file: &mut FileState,
        index: u64,
    ) -> io::Result<(u64, usize, Zeroizing<[u8; PAGE_SIZE]>)> {
        let mut valid = None;
        for slot in 0..2 {
            let mut record = vec![0u8; RECORD_LEN as usize];
            file.seek(SeekFrom::Start(
                Self::page_offset(index)? + slot as u64 * RECORD_LEN,
            ))?;
            if let Err(error) = file.read_exact(&mut record) {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    continue;
                }
                return Err(error);
            }
            let generation = u64::from_le_bytes(
                record[..8]
                    .try_into()
                    .map_err(|_| invalid_data("wallet page generation"))?,
            );
            let aad = self.page_aad(index, slot, generation);
            let plaintext = match self.cipher.decrypt(
                XNonce::from_slice(&record[8..8 + NONCE_LEN]),
                Payload {
                    msg: &record[8 + NONCE_LEN..],
                    aad: &aad,
                },
            ) {
                Ok(plaintext) => Zeroizing::new(plaintext),
                Err(_) => continue,
            };
            let mut page = Zeroizing::new([0u8; PAGE_SIZE]);
            if plaintext.len() != PAGE_SIZE {
                return Err(invalid_data("invalid wallet page size"));
            }
            page.copy_from_slice(&plaintext);
            match valid {
                Some((previous, _, _)) if generation == previous => {
                    return Err(invalid_data("conflicting wallet page generations"));
                }
                Some((previous, _, _)) if generation < previous => {}
                _ => valid = Some((generation, slot, page)),
            }
        }
        valid.ok_or_else(|| invalid_data("wallet page authentication failed"))
    }

    fn read_page(
        &self,
        file: &mut FileState,
        index: u64,
    ) -> io::Result<Zeroizing<[u8; PAGE_SIZE]>> {
        self.read_page_record(file, index).map(|(_, _, page)| page)
    }

    fn write_page_slot(
        &self,
        file: &mut FileState,
        index: u64,
        slot: usize,
        generation: u64,
        page: &[u8; PAGE_SIZE],
    ) -> io::Result<()> {
        let mut nonce = [0u8; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| io::Error::other("system randomness unavailable"))?;
        let aad = self.page_aad(index, slot, generation);
        let ciphertext = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: page,
                    aad: &aad,
                },
            )
            .map_err(|_| invalid_data("wallet page encryption failed"))?;
        file.unsynced_pages.insert(index);
        file.seek(SeekFrom::Start(
            Self::page_offset(index)? + slot as u64 * RECORD_LEN,
        ))?;
        file.write_all(&generation.to_le_bytes())?;
        file.write_all(&nonce)?;
        file.write_all(&ciphertext)?;
        Ok(())
    }

    fn write_page(
        &self,
        file: &mut FileState,
        index: u64,
        page: &[u8; PAGE_SIZE],
    ) -> io::Result<()> {
        // Without this barrier, two writes before redb's next sync could destroy
        // both copies of a previously committed page during a power failure.
        if file.unsynced_pages.contains(&index) {
            file.sync()?;
        }
        let (previous, slot, _) = self.read_page_record(file, index)?;
        let generation = previous
            .checked_add(1)
            .ok_or_else(|| invalid_data("wallet page generation overflow"))?;
        self.write_page_slot(file, index, 1 - slot, generation, page)
    }
}

impl StorageBackend for EncryptedFile {
    fn len(&self) -> io::Result<u64> {
        self.logical_len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let mut file = self.file.lock().map_err(lock_poisoned)?;
        let length = self.read_logical_len(&mut file)?;
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| invalid_data("wallet read range overflow"))?;
        if end > length {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "wallet read beyond end of database",
            ));
        }
        let mut copied = 0usize;
        while copied < out.len() {
            let current = offset + copied as u64;
            let page_index = current / PAGE_SIZE as u64;
            let page_offset = (current % PAGE_SIZE as u64) as usize;
            let count = (PAGE_SIZE - page_offset).min(out.len() - copied);
            let page = self.read_page(&mut file, page_index)?;
            out[copied..copied + count].copy_from_slice(&page[page_offset..page_offset + count]);
            copied += count;
        }
        Ok(())
    }

    fn set_len(&self, length: u64) -> io::Result<()> {
        let mut file = self.file.lock().map_err(lock_poisoned)?;
        let current = self.read_logical_len(&mut file)?;
        if current == length {
            return Ok(());
        }
        let old_pages = Self::page_count(current);
        let new_pages = Self::page_count(length);
        let physical_len = Self::physical_len(new_pages)?;
        if length > current {
            file.set_len(physical_len)?;
            for index in old_pages..new_pages {
                // Discard both records left by an interrupted earlier resize.
                file.seek(SeekFrom::Start(Self::page_offset(index)?))?;
                file.write_all(&[0u8; PAGE_RECORDS_LEN as usize])?;
                self.write_page_slot(&mut file, index, 0, 0, &[0u8; PAGE_SIZE])?;
            }
            let tail_offset = (current % PAGE_SIZE as u64) as usize;
            if tail_offset != 0 {
                let index = current / PAGE_SIZE as u64;
                let mut page = self.read_page(&mut file, index)?;
                let zero_end = (length - index * PAGE_SIZE as u64).min(PAGE_SIZE as u64) as usize;
                page[tail_offset..zero_end].fill(0);
                self.write_page(&mut file, index, &page)?;
            }
            // Publish a length only after every page it refers to is durable.
            file.sync()?;
            self.publish_length(&mut file, length)?;
        } else {
            // A durable shorter length must precede truncation, so recovery
            // never selects an old length referring to already removed pages.
            self.publish_length(&mut file, length)?;
            file.set_len(physical_len)?;
        }
        Ok(())
    }

    fn sync_data(&self) -> io::Result<()> {
        self.file.lock().map_err(lock_poisoned)?.sync()
    }

    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut file = self.file.lock().map_err(lock_poisoned)?;
        let length = self.read_logical_len(&mut file)?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| invalid_data("wallet write range overflow"))?;
        if end > length {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "wallet write beyond end of database",
            ));
        }
        let mut written = 0usize;
        while written < data.len() {
            let current = offset + written as u64;
            let page_index = current / PAGE_SIZE as u64;
            let within_page = (current % PAGE_SIZE as u64) as usize;
            let count = (PAGE_SIZE - within_page).min(data.len() - written);
            let mut page = if within_page == 0 && count == PAGE_SIZE {
                Zeroizing::new([0u8; PAGE_SIZE])
            } else {
                self.read_page(&mut file, page_index)?
            };
            page[within_page..within_page + count].copy_from_slice(&data[written..written + count]);
            self.write_page(&mut file, page_index, &page)?;
            written += count;
        }
        Ok(())
    }

    fn try_lock_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> core::result::Result<bool, BackendError> {
        if !full_range(start, end) {
            return Err(BackendError::Unsupported);
        }
        let file = self
            .file
            .lock()
            .map_err(|error| BackendError::from(lock_poisoned(error)))?;
        if self.locked.load(Ordering::Acquire) {
            return Ok(true);
        }
        match file.try_lock() {
            Ok(()) => {
                self.locked.store(true, Ordering::Release);
                Ok(true)
            }
            Err(TryLockError::WouldBlock) => Ok(false),
            Err(TryLockError::Error(error)) => Err(BackendError::from(error)),
        }
    }

    fn try_lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> core::result::Result<bool, BackendError> {
        // This backend authenticates and locks the file before handing it to
        // redb. It conservatively keeps that exclusive whole-file lock even
        // when the caller only requests a shared lock.
        self.try_lock_range(start, end)
    }

    fn unlock_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> core::result::Result<(), BackendError> {
        if !full_range(start, end) {
            return Err(BackendError::Unsupported);
        }
        let file = self
            .file
            .lock()
            .map_err(|error| BackendError::from(lock_poisoned(error)))?;
        if self.locked.load(Ordering::Acquire) {
            file.unlock().map_err(BackendError::from)?;
            self.locked.store(false, Ordering::Release);
        }
        Ok(())
    }

    fn close(&self) -> io::Result<()> {
        self.unlock_range(Bound::Unbounded, Bound::Unbounded)
            .map_err(io::Error::from)
    }
}

impl EncryptedFile {
    fn publish_length(&self, file: &mut FileState, length: u64) -> io::Result<()> {
        let mut valid: Option<(u64, usize)> = None;
        for slot in 0..2 {
            if let Some((generation, _)) = self.read_length_slot(file, slot)? {
                if valid.is_none_or(|(previous, _)| generation > previous) {
                    valid = Some((generation, slot));
                }
            }
        }
        let (previous_generation, previous_slot) =
            valid.ok_or_else(|| invalid_data("wallet length metadata is damaged"))?;
        let generation = previous_generation
            .checked_add(1)
            .ok_or_else(|| invalid_data("wallet length generation overflow"))?;
        let target_slot = 1 - previous_slot;
        let mut nonce = [0u8; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| io::Error::other("system randomness unavailable"))?;
        let aad = length_aad(&self.header_prefix, target_slot, generation);
        let ciphertext = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &length.to_le_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| invalid_data("wallet length metadata encryption failed"))?;
        let mut record = [0u8; LENGTH_SLOT_LEN];
        record[..8].copy_from_slice(&generation.to_le_bytes());
        record[8..32].copy_from_slice(&nonce);
        record[32..].copy_from_slice(&ciphertext);
        file.seek(SeekFrom::Start(
            (LENGTH_SLOT_START + target_slot * LENGTH_SLOT_STRIDE) as u64,
        ))?;
        file.write_all(&record)?;
        file.sync()
    }
}

fn lock_file(file: &File) -> io::Result<()> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "wallet file is already open",
        )),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

fn derive_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(ARGON_MEMORY_KIB, ARGON_TIME_COST, ARGON_LANES, Some(32))
        .map_err(|_| Error::Corrupt("wallet Argon2 parameters"))?;
    let mut memory = Zeroizing::new(vec![argon2::Block::new(); params.block_count()]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into_with_memory(password, salt, key.as_mut(), memory.as_mut_slice())
        .map_err(|_| Error::Corrupt("wallet key derivation"))?;
    Ok(key)
}

fn password_aad(header_prefix: &[u8; 32]) -> [u8; 67] {
    let mut aad = [0u8; 67];
    aad[..32].copy_from_slice(header_prefix);
    aad[32..].copy_from_slice(b"Kryptos wallet password verifier v1");
    aad
}

fn length_aad(header_prefix: &[u8; 32], slot: usize, generation: u64) -> [u8; 49] {
    let mut aad = [0u8; 49];
    aad[..32].copy_from_slice(header_prefix);
    aad[32..40].copy_from_slice(b"lengthv1");
    aad[40] = slot as u8;
    aad[41..49].copy_from_slice(&generation.to_le_bytes());
    aad
}

fn full_range(start: Bound<u64>, end: Bound<u64>) -> bool {
    matches!(start, Bound::Unbounded | Bound::Included(0)) && end == Bound::Unbounded
}

fn lock_poisoned<T>(_: std::sync::PoisonError<T>) -> io::Error {
    io::Error::other("wallet file lock is poisoned")
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::{ReadableDatabase, TableDefinition};
    use std::io::{Read, Seek, SeekFrom, Write};

    const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("encrypted_test");
    const PASSWORD: &[u8] = b"wallet test password";
    const SECRET: &[u8] = b"wallet plaintext must never appear in the database file";

    #[test]
    fn redb_pages_are_encrypted_and_password_is_required() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let path = temporary.path().to_owned();
        {
            let backend = EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).unwrap();
            let database = redb::Database::builder()
                .create_with_backend(backend)
                .unwrap();
            let transaction = database.begin_write().unwrap();
            {
                let mut table = transaction.open_table(TABLE).unwrap();
                table.insert("secret", SECRET).unwrap();
            }
            transaction.commit().unwrap();
        }

        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(MAGIC));
        assert!(!bytes.windows(SECRET.len()).any(|window| window == SECRET));
        assert!(!bytes
            .windows(b"secret".len())
            .any(|window| window == b"secret"));

        assert!(matches!(
            EncryptedFile::open(temporary.reopen().unwrap(), b"wrong password"),
            Err(Error::WrongPassword)
        ));

        let backend = EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD).unwrap();
        let database = redb::Database::builder()
            .create_with_backend(backend)
            .unwrap();
        let transaction = database.begin_read().unwrap();
        let table = transaction.open_table(TABLE).unwrap();
        assert_eq!(table.get("secret").unwrap().unwrap().value(), SECRET);
    }

    #[test]
    fn page_authentication_rejects_modified_ciphertext() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let backend = EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).unwrap();
        backend.set_len(PAGE_SIZE as u64).unwrap();
        backend.write(0, SECRET).unwrap();
        backend.sync_data().unwrap();
        drop(backend);

        // Both copies are independently authenticated. With neither intact,
        // no unauthenticated bytes are returned to redb.
        for slot in 0..2 {
            damage_record(
                temporary.path(),
                HEADER_LEN + slot * RECORD_LEN + 8 + NONCE_LEN as u64,
            );
        }
        let backend = EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD).unwrap();
        let mut output = [0u8; 1];
        assert!(backend.read(0, &mut output).is_err());
    }

    fn damage_record(path: &std::path::Path, offset: u64) {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut byte = [0u8; 1];
        file.read_exact(&mut byte).unwrap();
        byte[0] ^= 1;
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&byte).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn torn_newest_page_record_preserves_the_previous_durable_copy() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let backend = EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).unwrap();
        backend.set_len(PAGE_SIZE as u64).unwrap();
        backend.write(0, SECRET).unwrap();
        backend.sync_data().unwrap();
        // A second partial-page write targets slot 0, leaving slot 1 intact.
        backend.write(0, b"interrupted update").unwrap();
        drop(backend);
        damage_record(temporary.path(), HEADER_LEN + 8 + NONCE_LEN as u64);

        let backend = EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD).unwrap();
        let mut output = vec![0u8; SECRET.len()];
        backend.read(0, &mut output).unwrap();
        assert_eq!(output, SECRET);
    }

    #[test]
    fn repeated_partial_page_writes_keep_storage_bounded() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let backend = EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).unwrap();
        backend.set_len(PAGE_SIZE as u64).unwrap();
        for value in 0..20u8 {
            backend.write(7, &[value]).unwrap();
        }
        backend.sync_data().unwrap();
        drop(backend);
        assert_eq!(
            temporary.as_file().metadata().unwrap().len(),
            HEADER_LEN + PAGE_RECORDS_LEN
        );
        let backend = EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD).unwrap();
        let mut output = [0u8; 1];
        backend.read(7, &mut output).unwrap();
        assert_eq!(output, [19]);
    }

    #[test]
    fn resize_zeroes_new_bytes_after_partial_and_whole_page_truncation() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let backend = EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).unwrap();
        backend.set_len(3 * PAGE_SIZE as u64).unwrap();
        backend.write(0, &vec![0x73; 3 * PAGE_SIZE]).unwrap();
        let retained = PAGE_SIZE + 13;
        backend.set_len(retained as u64).unwrap();
        backend.set_len(3 * PAGE_SIZE as u64).unwrap();
        let mut output = vec![0u8; 3 * PAGE_SIZE];
        backend.read(0, &mut output).unwrap();
        assert!(output[..retained].iter().all(|value| *value == 0x73));
        assert!(output[retained..].iter().all(|value| *value == 0));
        backend.set_len(0).unwrap();
        backend.set_len(27).unwrap();
        let mut output = [1u8; 27];
        backend.read(0, &mut output).unwrap();
        assert_eq!(output, [0u8; 27]);
    }

    #[test]
    fn page_index_and_slot_are_authenticated() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let backend = EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).unwrap();
        backend.set_len(2 * PAGE_SIZE as u64).unwrap();
        backend.write(0, SECRET).unwrap();
        backend.sync_data().unwrap();
        drop(backend);
        let mut file = temporary.reopen().unwrap();
        let mut records = vec![0u8; PAGE_RECORDS_LEN as usize];
        file.seek(SeekFrom::Start(HEADER_LEN)).unwrap();
        file.read_exact(&mut records).unwrap();
        file.seek(SeekFrom::Start(HEADER_LEN + PAGE_RECORDS_LEN))
            .unwrap();
        file.write_all(&records).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let backend = EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD).unwrap();
        assert!(backend.read(PAGE_SIZE as u64, &mut [0u8; 1]).is_err());
    }

    #[test]
    fn damaged_latest_length_slot_falls_back_after_growth() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let backend = EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).unwrap();
        backend.set_len(PAGE_SIZE as u64).unwrap();
        backend.write(0, SECRET).unwrap();
        backend.set_len(2 * PAGE_SIZE as u64).unwrap();
        drop(backend);
        damage_record(temporary.path(), LENGTH_SLOT_START as u64 + 32);
        let backend = EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD).unwrap();
        assert_eq!(backend.len().unwrap(), PAGE_SIZE as u64);
        let mut output = vec![0u8; SECRET.len()];
        backend.read(0, &mut output).unwrap();
        assert_eq!(output, SECRET);
    }

    #[test]
    fn file_lock_precedes_header_initialization_and_prevents_concurrent_open() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let held = temporary.reopen().unwrap();
        held.try_lock().unwrap();
        assert!(EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).is_err());
        assert_eq!(held.metadata().unwrap().len(), 0);
        drop(held);
        let backend = EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).unwrap();
        let original = std::fs::read(temporary.path()).unwrap();
        assert!(EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).is_err());
        assert!(EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD).is_err());
        assert_eq!(std::fs::read(temporary.path()).unwrap(), original);
        drop(backend);
        assert!(EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD).is_ok());
    }

    #[test]
    fn truncated_physical_database_and_unsupported_profiles_are_rejected() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        let backend = EncryptedFile::create(temporary.reopen().unwrap(), PASSWORD).unwrap();
        backend.set_len(PAGE_SIZE as u64).unwrap();
        drop(backend);
        temporary
            .as_file()
            .set_len(HEADER_LEN + PAGE_RECORDS_LEN - 1)
            .unwrap();
        assert!(EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD).is_err());
        let mut file = temporary.reopen().unwrap();
        file.seek(SeekFrom::Start(12)).unwrap();
        file.write_all(&1234u32.to_le_bytes()).unwrap();
        drop(file);
        assert!(matches!(
            EncryptedFile::open(temporary.reopen().unwrap(), PASSWORD),
            Err(Error::UnsupportedWalletEncryption)
        ));
    }
}
