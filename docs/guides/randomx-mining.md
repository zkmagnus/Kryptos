# RandomX mining modes

The built-in Kryptos miner uses RandomX Fast Mode. The process shares one
initialized cache and one dataset for each active network key, including across
multiple miners. Each worker creates its own VM and scratchpad on a dedicated
blocking thread, retains that VM for its entire loop, and destroys it on the
same thread. Workers share initialized memory; they do not clone VMs between
batches. Nodes verify proof of work with Light Mode using the same cache.
A process that only verifies blocks does not allocate a Fast Mode dataset.

## Memory and startup

The shared Fast Mode dataset occupies approximately **2,080 MiB** (2.03 GiB),
and its shared cache occupies approximately **256 MiB**. These allocations are
per active key, rather than per miner or worker. Mainnet and testnet have
different keys and therefore require separate memory if used in one process.
During rotation, the current and next epoch datasets coexist until every
worker has switched and released the old generation, so allow roughly twice
the dataset-and-cache memory during prebuild.
Each worker also needs its own VM and scratchpad, and the node needs memory for
block validation, storage, transactions, and proof generation.

Dataset construction reuses the same cache as Light Mode verification; it does
not create another construction cache. The dataset and cache together require
about **2,336 MiB** before per-worker and node/prover memory. Allow for all these
allocations when choosing a machine; 2 GiB of free RAM is not enough for the
complete mining process.

The first miner for a key builds the dataset before workers begin hashing. This
uses CPU time and delays the first mining attempt. Parallel construction divides
the item ranges between threads and joins every initialization thread before
publishing the dataset. The cache and dataset remain read-only after they are
built. Allocation or initialization errors are reported as mining startup
failures; the miner does not silently fall back to Light Mode.

The registry holds weak references. The dataset is released when the final
miner and worker using that key stop; another active miner keeps it alive.
Restarting after the last miner stops requires dataset construction again.
The cache remains available to active verifiers and is released after the final
verifier/miner using that key is dropped.

The existing [mining readiness rules](mining-readiness.md) still determine when
workers may produce blocks. A readiness pause does not require rebuilding the
dataset while the same miner remains alive.

## CPU flags and large pages

`randomx_get_flags()` selects the available JIT compiler, hardware AES, and
Argon2 SIMD optimizations for the current build and CPU. Kryptos preserves those
detected flags and adds `FULL_MEM` for dataset allocation and mining VMs. Fast
VMs are created with a null cache argument and the completed dataset.

Cache, dataset, and VM scratchpad allocations each try `LARGE_PAGES` first.
If an allocation fails, that allocation is retried with ordinary pages by
clearing only `LARGE_PAGES`. The retry retains `FULL_MEM` and the detected CPU
flags. A machine without configured huge pages can therefore still mine in
Fast Mode.

## Compatibility and performance

Fast Mode and Light Mode produce the same RandomX hash for the same key and
input. The mining mode does not change block formats, difficulty rules, or
Mainnet rotates every 2,048 blocks and testnet every 256 blocks. Epoch zero
uses the network's configured base key. For epoch `e = height / EPOCH_BLOCKS`
greater than zero, the key is the 32-byte BLAKE2b short hash personalized with
`RandXEpochKey___`, over the base key followed by `e` as a little-endian `u64`.
The interval and derivation version are part of the consensus rules digest.

Block validation chooses the key from the candidate block height and lazily
creates a verifier VM for each active key. A mining worker calls the same
height-based key-selection function. It builds the next epoch dataset in the
background starting halfway through the current epoch. At the first template
height in the new epoch, it creates its VM on the worker thread and replaces
the old generation only after the replacement is complete. The old dataset
stays alive through the old VM owner until the swap. A failed initialization
cannot hash work with the wrong dataset.

Fast Mode avoids repeatedly calculating dataset items during hashing. The
improvement in full mining throughput depends on CPU, memory access, worker
count, and the time Kryptos spends building and proving blocks. No particular
hashrate increase is guaranteed without measuring that workload on the target
machine.

## Validation

The regressions check concurrent constructors sharing one cache and dataset,
separate VMs created on worker threads, published RandomX vectors,
height-selected verification keys, cancellation, and mined headers accepted by
a Light Mode verifier. They also check dataset and cache release after their
final owners. The large-page fallback regression checks that retrying
preserves the other flags. The runtime integration starts two workers, waits
for a block accepted by the node, and stops the miner cleanly. Run these checks
serially to bound RAM:

```sh
RUSTFLAGS="" CARGO_BUILD_JOBS=2 cargo test -p chain --lib --locked --offline -- --test-threads=1
RUSTFLAGS="" CARGO_BUILD_JOBS=2 cargo test -p runtime --lib miner::tests --locked --offline -- --test-threads=1
RUSTFLAGS="" CARGO_BUILD_JOBS=2 cargo test -p runtime --test miner --locked --offline -- --test-threads=1
```

Local validation on 2026-11-28 passed 58 chain library tests, including five
RandomX tests, eight miner unit tests, two wrapper dataset-partition tests, and
the miner integration test. Uncapped Clippy was blocked by three existing
`arithmetic_side_effects` errors in `protocol/src/block.rs` and
`protocol/src/encryption.rs`; a diagnostic run with `--cap-lints warn` completed.
These checks do not measure hashrate gains.
