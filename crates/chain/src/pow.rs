//! RandomX proof-of-work verification and nonce search.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use protocol::block::{BlockHeader, PowSolution};
use rand_core::{CryptoRng, RngCore};
use randomx_bindings::{RandomxCache, RandomxDataset, RandomxFlags, RandomxVm};

use crate::target::Target;
use crate::{Error, Result};

static MEMORY: OnceLock<Mutex<HashMap<Vec<u8>, Weak<KeyMemory>>>> = OnceLock::new();

// Entries contain weak references only. Active verifiers/miners own the cache;
// active miners/worker VMs own the immutable dataset. No large allocation leaks.
struct KeyMemory {
    key: Vec<u8>,
    flags: RandomxFlags,
    cache: RandomxCache,
    dataset: Mutex<Weak<RandomxDataset>>,
}

fn prefer_large_pages<T, E>(
    flags: RandomxFlags,
    mut allocate: impl FnMut(RandomxFlags) -> core::result::Result<T, E>,
) -> core::result::Result<T, E> {
    allocate(flags | RandomxFlags::LARGEPAGES)
        .or_else(|_| allocate(flags & !RandomxFlags::LARGEPAGES))
}

impl KeyMemory {
    fn get(key: &[u8]) -> Result<Arc<Self>> {
        let mut memory = MEMORY
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .map_err(|_| Error::InvalidHeader("RandomX memory registry lock poisoned"))?;
        if let Some(shared) = memory.get(key).and_then(Weak::upgrade) {
            return Ok(shared);
        }
        // The wrapper calls randomx_get_flags(): keep detected JIT, AES and
        // Argon2 SIMD flags. Large-page fallback removes only LARGEPAGES.
        let flags = RandomxFlags::default();
        let cache = prefer_large_pages(flags, |flags| RandomxCache::new(flags, key))?;
        let shared = Arc::new(Self {
            key: key.to_vec(),
            flags,
            cache,
            dataset: Mutex::new(Weak::new()),
        });
        memory.retain(|_, entry| entry.strong_count() > 0);
        memory.insert(key.to_vec(), Arc::downgrade(&shared));
        Ok(shared)
    }

    fn dataset(&self, init_threads: usize) -> Result<Arc<RandomxDataset>> {
        let mut dataset = self
            .dataset
            .lock()
            .map_err(|_| Error::InvalidHeader("RandomX dataset lock poisoned"))?;
        if let Some(shared) = dataset.upgrade() {
            return Ok(shared);
        }
        let available = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        let threads = u8::try_from(init_threads.max(1).min(available)).unwrap_or(u8::MAX);
        // Construction joins all disjoint initialization ranges before this
        // Arc is published to workers or to another same-key miner.
        let shared = Arc::new(prefer_large_pages(
            self.flags | RandomxFlags::FULLMEM,
            |flags| RandomxDataset::from_cache(flags, &self.cache, threads),
        )?);
        *dataset = Arc::downgrade(&shared);
        Ok(shared)
    }
}

/// Immutable Fast Mode memory shared by all active miners for the same key.
/// Each worker calls [`Self::fork`] on its own thread to create a private VM.
#[derive(Clone)]
pub struct RandomXMining {
    memory: Arc<KeyMemory>,
    dataset: Arc<RandomxDataset>,
}

impl RandomXMining {
    /// Obtains the process-wide cache and full dataset for `key`.
    ///
    /// Concurrent constructors for the same key build at most one dataset.
    /// Initialization uses up to `init_threads` available CPUs. Call this on a
    /// blocking thread; cache/dataset initialization finishes before return.
    ///
    /// # Errors
    /// Returns a native allocation or initialization failure. Large pages are
    /// attempted first and retried with ordinary pages, preserving CPU flags.
    pub fn new(key: &[u8], init_threads: usize) -> Result<Self> {
        let memory = KeyMemory::get(key)?;
        let dataset = memory.dataset(init_threads)?;
        Ok(Self { memory, dataset })
    }

    /// The exact key bound to this immutable dataset and its mining jobs.
    pub fn key(&self) -> &[u8] {
        &self.memory.key
    }

    /// Creates a private Fast Mode VM with its own scratchpad on this thread.
    ///
    /// # Errors
    /// Returns an allocation failure after retrying without large pages.
    pub fn fork(&self) -> Result<RandomXPow> {
        Ok(RandomXPow::from_vm(
            PowVm::fast(self.clone())?,
            self.key().to_vec(),
        ))
    }
}

type DatasetVm<'a> = RandomxVm<'a, RandomxDataset>;
type CacheVm<'a> = RandomxVm<'a, RandomxCache>;

self_cell::self_cell!(
    struct LightVm {
        owner: Arc<KeyMemory>,

        #[covariant]
        dependent: CacheVm,
    }
);

// Keep the dataset alive until its borrowing VM has been destroyed, without
// leaking a full dataset for the process lifetime. Worker forks share the Arc.
self_cell::self_cell!(
    struct FastVm {
        owner: RandomXMining,

        #[covariant]
        dependent: DatasetVm,
    }
);

enum PowVm {
    Light(LightVm),
    Fast(FastVm),
}

impl PowVm {
    fn light(memory: Arc<KeyMemory>) -> Result<Self> {
        Ok(Self::Light(LightVm::try_new(memory, |memory| {
            prefer_large_pages(memory.flags, |flags| RandomxVm::new(flags, &memory.cache))
        })?))
    }

    fn fast(memory: RandomXMining) -> Result<Self> {
        Ok(Self::Fast(FastVm::try_new(memory, |memory| {
            prefer_large_pages(memory.memory.flags | RandomxFlags::FULLMEM, |flags| {
                RandomxVm::new_fast(flags, &memory.dataset)
            })
        })?))
    }

    fn fork(&self) -> Result<Self> {
        match self {
            Self::Light(vm) => Self::light(Arc::clone(vm.borrow_owner())),
            Self::Fast(vm) => Self::fast(vm.borrow_owner().clone()),
        }
    }

    fn hash(&self, input: &[u8]) -> [u8; 32] {
        match self {
            Self::Light(vm) => vm.borrow_dependent().hash(input),
            Self::Fast(vm) => vm.borrow_dependent().hash(input),
        }
    }
}

/// Keep the successful-header cache bounded independently of sync duration.
const MAX_VERIFIED_HEADERS: usize = 4_096;
const MAX_ROTATED_POW_VMS: usize = 2;

#[derive(Default)]
struct KeyedPowVms {
    entries: HashMap<Vec<u8>, Arc<RandomXPow>>,
    order: VecDeque<Vec<u8>>,
}

impl KeyedPowVms {
    fn get_or_init(&mut self, key: &[u8]) -> Result<Arc<RandomXPow>> {
        if let Some(pow) = self.entries.get(key).cloned() {
            if let Some(position) = self.order.iter().position(|entry| entry == key) {
                self.order.remove(position);
            }
            self.order.push_back(key.to_vec());
            return Ok(pow);
        }

        let pow = Arc::new(RandomXPow::new_for_key(key)?);
        self.entries.insert(key.to_vec(), Arc::clone(&pow));
        self.order.push_back(key.to_vec());
        while self.order.len() > MAX_ROTATED_POW_VMS {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        Ok(pow)
    }
}

/// FIFO cache of complete headers whose `RandomX` proof was checked successfully.
#[derive(Default)]
struct VerifiedHeaders {
    hashes: HashSet<protocol::block::BlockHash>,
    order: VecDeque<protocol::block::BlockHash>,
}

impl VerifiedHeaders {
    fn contains(&self, hash: &protocol::block::BlockHash) -> bool {
        self.hashes.contains(hash)
    }

    fn insert(&mut self, hash: protocol::block::BlockHash) {
        if !self.hashes.insert(hash) {
            return;
        }
        self.order.push_back(hash);
        if self.order.len() > MAX_VERIFIED_HEADERS {
            if let Some(oldest) = self.order.pop_front() {
                self.hashes.remove(&oldest);
            }
        }
    }
}

/// A `RandomX` VM for one network key, with a bounded cache of successful
/// complete-header checks so headers-first sync can reuse work at block import.
///
/// Mining workers create private VMs through [`RandomXMining::fork`] and retain
/// them on their own threads. Only initialized memory is shared between workers.
pub struct RandomXPow {
    vm: Mutex<PowVm>,
    key: Vec<u8>,
    /// Additional consensus keys opened lazily and reused by height-based
    /// validation. Each key has an independent successful-header cache.
    keyed_vms: Arc<Mutex<KeyedPowVms>>,
    /// Shared by VM clones/forks so sync verification can be reused at import.
    verified: Arc<Mutex<VerifiedHeaders>>,
    #[cfg(test)]
    hash_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl RandomXPow {
    /// Initializes light-mode RandomX with one key. Block validation selects
    /// that key from the network's height schedule before calling this VM.
    ///
    /// The 256 MiB cache is shared by all active VMs/miners for that key and is
    /// released after the final owner. Built-in network keys do not rotate.
    pub fn new(key: &'static [u8]) -> Result<Self> {
        Self::new_for_key(key)
    }

    fn new_for_key(key: &[u8]) -> Result<Self> {
        let vm = PowVm::light(KeyMemory::get(key)?)?;
        Ok(Self::from_vm(vm, key.to_vec()))
    }

    fn from_vm(vm: PowVm, key: Vec<u8>) -> Self {
        Self {
            vm: Mutex::new(vm),
            key,
            keyed_vms: Arc::new(Mutex::new(KeyedPowVms::default())),
            verified: Arc::new(Mutex::new(VerifiedHeaders::default())),
            #[cfg(test)]
            hash_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Initializes Fast Mode for mining with a shared full dataset.
    ///
    /// Prefer [`RandomXMining`] when starting multiple workers; create each VM
    /// on the worker's own thread. Active same-key miners share one dataset and
    /// one cache with verifiers. Call this on a blocking thread.
    ///
    /// # Errors
    /// Returns a `RandomX` initialization/allocation failure without falling back
    /// to Light Mode.
    pub fn new_fast(key: &[u8], init_threads: usize) -> Result<Self> {
        RandomXMining::new(key, init_threads)?.fork()
    }

    /// Returns an independent VM sharing the initialized cache or full dataset.
    ///
    /// This is intended for miner workers that must hash concurrently.
    pub fn fork(&self) -> Result<Self> {
        let vm = self
            .vm
            .lock()
            .map_err(|_| Error::InvalidHeader("RandomX VM lock poisoned"))?
            .fork()?;
        Ok(Self {
            vm: Mutex::new(vm),
            key: self.key.clone(),
            keyed_vms: Arc::clone(&self.keyed_vms),
            verified: Arc::clone(&self.verified),
            #[cfg(test)]
            hash_calls: Arc::clone(&self.hash_calls),
        })
    }

    /// Checks the committed RandomX hash and its target.
    pub fn check(&self, header: &BlockHeader) -> Result<()> {
        let target = Target::from_compact(header.target)?;
        let header_hash = header.hash();
        if self
            .verified
            .lock()
            .map_err(|_| Error::InvalidHeader("PoW verification cache lock poisoned"))?
            .contains(&header_hash)
        {
            // The complete serialized header (including nonce, solution and
            // target) is the cache key. Recheck the inexpensive target relation
            // on every call; only the RandomX computation is skipped.
            return if target.is_met_by_hash(header.solution.as_bytes()) {
                Ok(())
            } else {
                Err(Error::InvalidHeader(
                    "RandomX hash does not meet the target",
                ))
            };
        }
        let hash = self.hash(&header.pow_input())?;
        if header.solution.as_bytes() != &hash {
            return Err(Error::InvalidHeader("RandomX hash mismatch"));
        }
        if !target.is_met_by_hash(&hash) {
            return Err(Error::InvalidHeader(
                "RandomX hash does not meet the target",
            ));
        }
        self.remember_verified_header(header_hash)?;
        Ok(())
    }

    /// Checks a header using the consensus key selected for its height.
    /// Alternate key VMs are initialized on first use and then shared by
    /// concurrent validators; their verification caches remain key-specific.
    pub fn check_with_key(&self, header: &BlockHeader, key: &[u8]) -> Result<()> {
        if key == self.key {
            return self.check(header);
        }
        let selected = self
            .keyed_vms
            .lock()
            .map_err(|_| Error::InvalidHeader("RandomX key registry lock poisoned"))?
            .get_or_init(key)?;
        selected.check(header)
    }

    /// Hashes the current header and installs the result if it meets target.
    pub fn try_nonce(&self, header: &mut BlockHeader) -> Result<bool> {
        let hash = self.hash(&header.pow_input())?;
        if Target::from_compact(header.target)?.is_met_by_hash(&hash) {
            header.solution = PowSolution::from_bytes(hash);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn remember_verified_header(&self, hash: protocol::block::BlockHash) -> Result<()> {
        self.verified
            .lock()
            .map_err(|_| Error::InvalidHeader("PoW verification cache lock poisoned"))?
            .insert(hash);
        Ok(())
    }

    /// Mines `header` by trying random nonces, up to `max_nonces` of them.
    pub fn mine(
        &self,
        header: &mut BlockHeader,
        max_nonces: u32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<bool> {
        self.mine_while(header, max_nonces, rng, || true)
    }

    /// Mines with a cancellation check before each nonce.
    pub fn mine_while(
        &self,
        header: &mut BlockHeader,
        max_nonces: u32,
        rng: &mut (impl RngCore + CryptoRng),
        keep_going: impl Fn() -> bool,
    ) -> Result<bool> {
        for _ in 0..max_nonces {
            if !keep_going() {
                return Ok(false);
            }
            rng.fill_bytes(&mut header.nonce);
            if self.try_nonce(header)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn hash(&self, input: &[u8]) -> Result<[u8; 32]> {
        #[cfg(test)]
        self.hash_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let vm = self
            .vm
            .lock()
            .map_err(|_| Error::InvalidHeader("RandomX VM lock poisoned"))?;
        Ok(vm.hash(input))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::pallas;
    use protocol::block::{BlockHash, empty_header};
    use protocol::transaction::Anchor;
    use rand::SeedableRng;

    fn easy_header() -> BlockHeader {
        let mut header = empty_header(
            1,
            BlockHash::ZERO,
            Anchor::from_base(pallas::Base::from(1u64)),
        );
        header.target = 0x207f_ffff;
        header
    }

    #[test]
    fn caches_only_successful_exact_header_checks_across_pow_forks() {
        let pow = RandomXPow::new(b"Kryptos PoW cache test key").unwrap();
        let fork = pow.fork().unwrap();
        let mut header = easy_header();
        let mut found = false;
        for nonce in 0..128u32 {
            header.nonce = [0; 32];
            header.nonce[..4].copy_from_slice(&nonce.to_le_bytes());
            if pow.try_nonce(&mut header).unwrap() {
                found = true;
                break;
            }
        }
        assert!(found, "the deliberately easy test target should be met");

        let mined_calls = pow.hash_calls.load(std::sync::atomic::Ordering::Relaxed);
        assert!(mined_calls > 0, "mining must hash its candidate nonces");
        pow.hash_calls
            .store(0, std::sync::atomic::Ordering::Relaxed);
        pow.check(&header).unwrap();
        let checked_calls = 1;
        assert_eq!(
            pow.hash_calls.load(std::sync::atomic::Ordering::Relaxed),
            checked_calls,
            "the first successful header check computes RandomX once"
        );
        fork.check(&header).unwrap();
        assert_eq!(
            pow.hash_calls.load(std::sync::atomic::Ordering::Relaxed),
            checked_calls,
            "VM forks share verified-header results"
        );

        let mut changed = header.clone();
        changed.timestamp = changed.timestamp.saturating_add(1);
        assert!(fork.check(&changed).is_err());
        assert_eq!(
            pow.hash_calls.load(std::sync::atomic::Ordering::Relaxed),
            checked_calls.saturating_add(1),
            "a changed header must be hashed and cannot inherit the old result"
        );

        let mut invalid = header;
        invalid.nonce[0] ^= 1;
        invalid.solution = PowSolution::empty();
        let before = pow.hash_calls.load(std::sync::atomic::Ordering::Relaxed);
        assert!(pow.check(&invalid).is_err());
        assert!(pow.check(&invalid).is_err());
        assert_eq!(
            pow.hash_calls.load(std::sync::atomic::Ordering::Relaxed),
            before.saturating_add(2),
            "failed proof checks must not be cached"
        );
    }

    #[test]
    fn height_selected_key_uses_a_separate_verifier_vm() {
        let root = RandomXPow::new(b"Kryptos PoW epoch root key").unwrap();
        let epoch = RandomXPow::new(b"Kryptos PoW epoch one key").unwrap();
        let mut header = easy_header();
        let mut found = false;
        for nonce in 0..128u32 {
            header.nonce = [0; 32];
            header.nonce[..4].copy_from_slice(&nonce.to_le_bytes());
            if epoch.try_nonce(&mut header).unwrap() {
                found = true;
                break;
            }
        }
        assert!(found);
        root.check_with_key(&header, b"Kryptos PoW epoch one key")
            .unwrap();
        assert!(root.check(&header).is_err());
    }

    #[test]
    fn verified_header_cache_evicts_old_entries_at_its_fixed_bound() {
        let mut cache = VerifiedHeaders::default();
        let first = BlockHash::from_bytes([0; 32]);
        cache.insert(first);
        for index in 1..=MAX_VERIFIED_HEADERS {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&u64::try_from(index).unwrap().to_le_bytes());
            cache.insert(BlockHash::from_bytes(bytes));
        }
        assert!(!cache.contains(&first));
        let mut newest = [0; 32];
        newest[..8].copy_from_slice(&u64::try_from(MAX_VERIFIED_HEADERS).unwrap().to_le_bytes());
        assert!(cache.contains(&BlockHash::from_bytes(newest)));
        assert_eq!(cache.hashes.len(), MAX_VERIFIED_HEADERS);
        assert_eq!(cache.order.len(), MAX_VERIFIED_HEADERS);
    }

    #[test]
    fn manual_ffi_matches_the_published_randomx_vectors() {
        // RandomX upstream vectors test_a/test_b in the vendored
        // randomx/src/tests/tests.cpp. These exercise the manual FFI and
        // native library together, independently of Kryptos header encoding.
        let pow = RandomXPow::new(b"test key 000").unwrap();
        for (input, expected) in [
            (
                b"This is a test".as_slice(),
                "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
            ),
            (
                b"Lorem ipsum dolor sit amet".as_slice(),
                "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
            ),
        ] {
            assert_eq!(
                crypto::encoding::to_hex(&pow.hash(input).unwrap()),
                expected
            );
        }
    }

    #[test]
    fn large_page_fallback_preserves_full_memory_and_detected_cpu_flags() {
        let detected = RandomxFlags::default() | RandomxFlags::FULLMEM;
        let mut attempts = Vec::new();
        let value = prefer_large_pages(detected, |flags| {
            attempts.push(flags);
            if flags.contains(RandomxFlags::LARGEPAGES) {
                Err(())
            } else {
                Ok(42)
            }
        })
        .unwrap();
        assert_eq!(value, 42);
        assert_eq!(attempts, [detected | RandomxFlags::LARGEPAGES, detected]);

        attempts.clear();
        assert!(
            prefer_large_pages(detected, |flags| {
                attempts.push(flags);
                Err::<(), _>(())
            })
            .is_err()
        );
        assert_eq!(attempts.len(), 2, "ordinary-page errors must surface");

        attempts.clear();
        prefer_large_pages(detected, |flags| {
            attempts.push(flags);
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(attempts, [detected | RandomxFlags::LARGEPAGES]);
    }

    #[test]
    fn fast_mining_matches_light_verification_and_releases_shared_dataset() {
        // Concurrent constructors exercise the process registry and dataset
        // publication barrier without allocating multiple full datasets.
        let light = RandomXPow::new(b"test key 000").unwrap();
        let start = std::sync::Barrier::new(2);
        let (mining, another) = std::thread::scope(|scope| {
            let start_ref = &start;
            let first = scope.spawn(move || {
                start_ref.wait();
                RandomXMining::new(b"test key 000", 2).unwrap()
            });
            start.wait();
            let second = RandomXMining::new(b"test key 000", 2).unwrap();
            (first.join().unwrap(), second)
        });
        assert!(Arc::ptr_eq(&mining.memory, &another.memory));
        assert!(Arc::ptr_eq(&mining.dataset, &another.dataset));
        {
            let light_vm = light.vm.lock().unwrap();
            let PowVm::Light(vm) = &*light_vm else {
                panic!("verification must use Light Mode");
            };
            assert!(Arc::ptr_eq(vm.borrow_owner(), &mining.memory));
        }
        let dataset = Arc::downgrade(&mining.dataset);
        let memory = Arc::downgrade(&mining.memory);
        let inputs = [
            (
                b"This is a test".as_slice(),
                "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
            ),
            (
                b"Lorem ipsum dolor sit amet".as_slice(),
                "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
            ),
        ];
        let ready = std::sync::Barrier::new(2);
        let headers = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for shared in [&mining, &another] {
                let ready = &ready;
                workers.push(scope.spawn(move || {
                    // VM construction, hashing and destruction stay on this
                    // thread; workers only receive immutable shared memory.
                    let pow = shared.fork().unwrap();
                    let vm_address = {
                        let vm = pow.vm.lock().unwrap();
                        let PowVm::Fast(vm) = &*vm else {
                            panic!("mining must use Fast Mode");
                        };
                        std::ptr::from_ref(vm.borrow_dependent()) as usize
                    };
                    for (input, expected) in inputs {
                        assert_eq!(
                            crypto::encoding::to_hex(&pow.hash(input).unwrap()),
                            expected
                        );
                    }
                    let mut header = easy_header();
                    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0xFA57);
                    let before = header.clone();
                    assert!(
                        !pow.mine_while(&mut header, 128, &mut rng, || false)
                            .unwrap()
                    );
                    assert_eq!(header, before, "cancellation must not mutate the header");
                    assert!(pow.mine(&mut header, 128, &mut rng).unwrap());
                    // Hold both live VMs at once to check their identities.
                    ready.wait();
                    (header, vm_address)
                }));
            }
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_ne!(headers[0].1, headers[1].1, "workers need distinct VMs");
        for (mut header, _) in headers {
            light.check(&header).unwrap();
            header.timestamp = header.timestamp.saturating_add(1);
            assert!(light.check(&header).is_err());
        }
        for (input, expected) in inputs {
            assert_eq!(
                crypto::encoding::to_hex(&light.hash(input).unwrap()),
                expected
            );
        }
        drop(mining);
        assert!(
            dataset.upgrade().is_some(),
            "another miner keeps the dataset alive"
        );
        drop(another);
        assert!(dataset.upgrade().is_none(), "final miner frees the dataset");
        assert!(
            memory.upgrade().is_some(),
            "Light verification retains its cache"
        );
        drop(light);
        assert!(
            memory.upgrade().is_none(),
            "final verifier frees the shared cache"
        );
    }
}
