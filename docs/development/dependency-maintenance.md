# CI dependency feature cleanup

This change removes unused dependency features that retained four RustSec
warnings in `Cargo.lock`. It does not change transaction encodings, consensus,
cryptographic algorithms, RandomX parameters, or the vendored RandomX C++ source.
No advisory is ignored and the CI audit still denies warnings.

For the pre-remediation lockfile's fresh result, see the
[December 1, 2026 audit and remediation assessment](../reports/dependency-audit-2026-12-01.md).
The historical runs below are retained with their original scope and dates.

The [SQLite/RSA follow-up](../reports/sqlite-rsa-remediation-2026-12-01.md)
completes the Arti/SSH compatibility migration to RSA 0.10.0, rusqlite 0.41.1,
and libsqlite3-sys 0.39.1. The current `tor-dirmgr` `static` selection builds the
fixed SQLite 3.54.1 source. The [final maintenance follow-up](../reports/dependency-maintenance-2026-12-01.md)
then resolves crypto-bigint 0.5.5 and all four maintenance warnings. Its fresh
strict audit passes with zero findings and no ignores; public release readiness
remains unclaimed. Historical blockers below describe their dated lockfiles.

The [first security remediation stage](../reports/dependency-remediation-2026-12-01.md)
updates Dalek and URL with their official sources, lockfile checksums, and
inventory. It records the remaining upstream Arti blockers and the post-update
audit; the original audit above is the pre-remediation baseline.

## Source layout

Normal Cargo builds and routine CI use the checked-in `vendor/registry/`
packages and `vendor/patches/randomx-bindings-sys/` path patch. Commit reviewed
changes to those sources, package checksums, licenses, inventory, manifests, and
`Cargo.lock` together in Kryptos. A normal build does not prepare another
repository; see [BUILD.md](../../BUILD.md).

Upstream source maintenance and the isolated Halo2 baseline/overlay comparison
use a separate checkout at `../dependency/`, with registry packages under
`registry/` and the RandomX path patch under `patches/randomx-bindings-sys/`.
`DEPENDENCY_REV` records that checkout's reviewed source commit.
`python3 scripts/setup_dependencies.py` prepares it; `--check` verifies it
offline, including the application-owned overlay described below. The script
can normalize older flat snapshots by relocating intact package directories.
It does not refresh Kryptos's checked-in vendor tree. Publish a new upstream
snapshot before advancing the root pin, then review any imported vendor changes.

### Supplementary registry packages

Wallet encryption adds Argon2, Blake2, rpassword and rtoolbox beyond the base
dependency snapshot; `patches/wallet-encryption-dependencies.json` pins their
official crate archive SHA-256 values, which must also match `Cargo.lock`. The
P2P session layer no longer has a separate Rustls transport or supplementary
registry packages; Arti's native relay TLS remains part of its Tor dependency
graph. Maintenance setup downloads only missing pinned archives from crates.io,
verifies each hash, safely extracts regular files/directories and generates
Cargo vendor checksum metadata. Existing package sources are preserved. These
supplements work with either supported snapshot layout and do not change
`DEPENDENCY_REV` or require an unpublished dependency commit.

`--check` remains offline and read-only: it reports missing additions rather than
fetching them. Refresh the manifest and lockfile together when these packages
change. The setup-dependency unit tests cover checksum failures, unsafe archive
paths, duplicate entries, idempotency and read-only checks. Future published base
snapshots can include these same packages; existing matching identities are not
downloaded again.

### Reviewed registry security replacements

`patches/security-dependency-updates.json` pins the exact before/after archive
checksums and Cargo checksum-manifest hashes for the Dalek, URL, and required
`form_urlencoded` updates, plus RSA, rusqlite, libsqlite3-sys, and PKCS#1.
Maintenance setup verifies every existing source file,
downloads and authenticates all replacement archives before installation, and
replaces only those known package identities. An unknown local edit, extra file,
symlink, or checksum change stops the update. `--check` is offline and read-only,
and accepts only the installed fixed versions. The base `DEPENDENCY_REV`, Halo2
overlay, and both RandomX packages are retained.

The root `vendor/registry/` already contains the replacements. This manifest is
also needed when preparing the separate pinned maintenance snapshot used by the
Halo2 comparison CI job; it does not make normal builds access the network.

### Arti SQLite/RSA compatibility overlay

`patches/arti-sqlite-rsa-compat.{patch,json}` pins the reviewed changes to
`tor-dirmgr 0.48.0`, `tor-llcrypto 0.48.0`, `tor-key-forge 0.48.0`, and
`ssh-key-fork-arti 0.6.7`. These are application integration patches, not new
upstream Arti releases. The metadata authenticates the full before/after source
state and the new SQLite regression fixtures. RSA's integer, RNG, digest and
signature APIs are adapted while retaining Tor/SSH encodings and blinding.

`patches/arti-sqlite-rsa-dependencies.json` pins five additional official source
archives. `security-dependency-retirements.json` authenticates the obsolete
`num-bigint-dig 0.8.6` and `num-iter 0.1.46` trees before moving them outside the
registry to `dependency/retired/`; no source bytes are discarded. Unknown edits,
symlinks, collisions, partial patch states, or unexpected new files stop setup.
The normal vendor tree excludes these unused packages. A maintenance replay
against actual old package trees passed for both supported source layouts.
See the follow-up report for its bounded scope and commands.

Run the committed RSA compatibility regressions offline:

```sh
CARGO_BUILD_JOBS=2 cargo test \
  --manifest-path scripts/checks/rsa-migration-regressions/Cargo.toml \
  --locked --offline --target-dir target/rsa-migration-regressions
```

### Final maintenance overlay and time adapter

`patches/dependency-maintenance-compat.{patch,json}` follows the SQLite/RSA
compatibility overlay. It records the SSH curve API migration, bincode-next and
pastey aliases, Jiff time-adapter aliases, and removal of serde_with's unused
Chrono integration. `dependency-maintenance-dependencies.json` pins 16 official
archives. `dependency-maintenance-local.json` pins all source files of the
application-owned `kryptos-time-compat 0.1.0` path patch. Its supported formats,
regression commands and deliberate malformed-input rejections are documented in
`vendor/patches/kryptos-time-compat/README.md`.

The helper authenticates both intermediate and final overlay states, including
complete final source trees. It installs the exact adapter under
`dependency/patches/kryptos-time-compat/` and rejects extra files or local edits.
Keep Cargo build outputs outside that authenticated source directory: use
`--target-dir target/time-compat-regressions` when testing the adapter.
That maintenance stage retired 23 additional obsolete packages. Actual-source
replay passed for both layouts; the final report records its bounded scope.

The later client-façade removal excludes `arti-client` from the active overlay
and the checked-in vendor tree. For maintenance snapshots that still contain
it, `security-dependency-retirements.json` authenticates the pristine or previously
reviewed patched package tree before preserving it under `dependency/retired/`,
outside Cargo's registry search. Unknown edits are rejected. This retirement
does not reintroduce the client into normal builds, and the historical replay
results above do not claim a new actual-source replay of this removal.

Run the committed optional SSH/bincode/time/macro regressions offline:

```sh
CARGO_BUILD_JOBS=2 cargo test \
  --manifest-path scripts/checks/dependency-maintenance-regressions/Cargo.toml \
  --locked --offline --target-dir target/dependency-maintenance-regressions
```

### Halo2 borrowed-evaluator overlay

The application keeps `patches/halo2-proofs-borrowed-evaluator.patch` and its JSON
metadata in its own repository. Maintenance setup applies this overlay
to the pinned `halo2_proofs 0.3.5` registry package, including its Cargo vendor
file checksums. `Cargo.lock` and `DEPENDENCY_REV` continue to identify the base
dependency snapshot; the checked application patch supplies the reviewed source
changes reproducibly without introducing another Cargo path dependency.

Metadata records the patch SHA-256, package identity, and complete before/after
SHA-256 values for every affected file. Setup verifies the payload, restricts
its target list to the Halo2 package, and checks every source before writing.
It also applies the patch in an isolated temporary Git tree and checks every
declared output hash before touching the installed sources.
It applies only to a complete known baseline and accepts a complete patched
state without rewriting it. Unknown edits, mixed states, unsupported package
versions, symlinks and unexpected patch targets fail closed. Unrelated local
work is retained. `--check` only verifies the installed overlay and reports an
unapplied overlay without installing it.

Refresh the patch, metadata and vendor checksums together when changing this
backend optimization or its base package. Exercise the local fixture tests with
`python3 -m unittest discover -s scripts/tests -p test_setup_dependencies.py`.
The [differential harness](../../scripts/benchmarks/halo2-buffer-validation/README.md)
builds isolated baseline and optimized backends offline, checks real synthetic
proofs byte for byte, and records per-process resources. See its
[validation report](../reports/halo2-borrowed-evaluator-validation.md) for results
and production-proof limits. Linux CI runs a small K9 compatibility comparison;
larger synthetic memory measurements remain explicit developer runs. The
unchanged stress fixture models the historical K18 ek-only experiment, not the
restored K12 production circuit. Current Pallas production VK/proof/payment pins
were reproduced separately; see the
[restoration report](../reports/pallas-ownership-restoration.md).

An applied overlay is a local change in the sibling dependency checkout, so the
existing `--update` safety rule still requires a clean checkout before switching
the pinned dependency revision.

When applying or refreshing this registry-source overlay in an existing build
tree, invalidate its cached Halo2 artifacts with `cargo clean -p halo2_proofs`
before rebuilding. Cargo normally treats registry package sources as immutable.
Fresh CI builds and the differential runner's isolated target directories do
not reuse these artifacts.

## Embedded Arti dependencies

The workspace pins the lower-level Arti service and Tor manager crates to
`=0.48.0` and Rust to 1.100.0. The direct engine is the only backend; the
`arti-client` crate and its backend-selection features are removed. The selected
integration includes Tokio, native relay TLS, onion client/service support,
key-manager access, bundled SQLite, and Vanguards. Full vanguard mode is also
selected at runtime. Optional XZ/Zstd directory compression, daemon/SOCKS,
bridge/PT, and experimental PoW support are not enabled. The former
`tokio-socks` dependency and strict-authentication patch
have been removed from the active dependency graph, and the unused
`dependency/tokio-socks` directory has been deleted.

The Arti packages, `futures-util`, `fs-mistrust` and `safelog` use permissive
`MIT OR Apache-2.0` licenses. The original façade-based migration recorded a
589-package workspace graph; that historical count predates the direct-only
integration and subsequent dependency maintenance. It included `option-ext` under
MPL-2.0 and other documented upstream license expressions. `r-efi` offers
`MIT OR Apache-2.0 OR LGPL-2.1-or-later`; this alternative license expression must
not be reported as mandatory LGPL linkage. The graph does not include `equix`
or `hashx` because `hs-pow-full` is disabled. Enabling that experimental feature
would require reviewing its additional LGPL dependencies and distribution terms.

Arti's native TLS backend uses OpenSSL development headers/pkg-config on Linux
and platform TLS on macOS/Windows. CI installs Linux native prerequisites. Keep
runtime shared libraries available when packaging binaries. New registry sources
are vendored alongside existing packages without overwriting the local RandomX
patch. A dependency update must refresh `Cargo.lock`, vendor sources/checksums and
the package-license review together. Do not run a vendor replacement that
discards existing local patches.

The original migration's isolated API probe compiled successfully and workspace metadata
resolved offline with an empty Cargo home, entirely from this repository. Final
verification on 2026-11-16 with Rust 1.100.0 passed 545 workspace tests, with zero
failures and nine ignored tests (two public-Tor exercises, six measurements and one fixed-base
table generation test).
Formatting, the source network guard, whitespace checks and Clippy passed; legacy
Clippy warnings remain outside the new networking code. No fresh RustSec audit of
this expanded graph was run. These historical results do not validate the current
direct-only engine; see its [migration record](../reports/tor-direct-engine-2026-12-01.md).
Dependency security updates for embedded Tor require a new application release.

## Dependency validation on 2026-11-18

The cached audit command failed with three vulnerabilities and two unmaintained
dependency warnings:

```sh
cargo audit --deny warnings --no-fetch --db "$HOME/.cargo/advisory-db"
```

The advisory database was commit `02e2517f457a359fc6d3440ea4560c8ea188fee8`,
dated 2026-11-15. Offline dependency-tree checks, including workspace
`--all-features --target all`, established the following scope:

| Package | Advisory | Scope and required update |
| --- | --- | --- |
| `crypto-bigint 0.5.5` | `RUSTSEC-2026-0387` | Timing variability; retained in the lockfile through inactive SSH elliptic-curve dependencies, absent from the selected build graph. Patched in >=0.7.6. |
| `libsqlite3-sys 0.38.2` | `RUSTSEC-2026-0459` | Active through `tor-dirmgr` and `rusqlite`; patched crate >=0.39.0. Selected features link system SQLite, without `bundled`; review the system library separately. |
| `rsa 0.9.10` | `RUSTSEC-2023-0071` | Active through Arti crypto/key-management dependencies; private-key timing advisory, patched in >=0.10.0. Application RSA private-key exposure was not established by this dependency review. |
| `bincode 2.0.1` | `RUSTSEC-2025-0141` | Unmaintained; inactive optional lockfile dependency through `typed-index-collections`. No patched version listed. |
| `paste 1.0.15` | `RUSTSEC-2024-0436` | Unmaintained proc macro active through Arti and supporting crates. No patched version listed. |

The SQLite advisory concerns opening a database and sibling WAL written by a
less trusted party. This host reports system SQLite 3.46.1, older than the
advisory's fixed 3.54.0; distribution backports were not verified. The affected
bundled source is also present in vendor, although not selected by this build.
Fixed crate versions are unavailable in the current vendor tree. Updating them
requires reviewing upstream migrations: current Arti dependencies constrain RSA
to 0.9 and rusqlite below 0.41. The inactive elliptic-curve dependencies and
unmaintained packages also require dependency maintenance.

These findings block the configured `cargo audit --deny warnings` CI check and
public-release readiness. No dependency updates or advisory suppressions were
performed. Restricted network access blocked a fresh database fetch, and the
automatic approval reviewer returned an account/API error for the escalation.
The cached run also could not lock the crates.io index, so it provides neither
current advisory coverage nor yanked-release coverage. A fresh online audit is
still required after remediation.

### Cached recheck on 2026-11-21

`cargo audit --deny warnings --no-fetch --no-yanked` reproduced the same three
vulnerabilities and two warnings against the November 15 advisory snapshot.
Fetching a fresh snapshot failed because this environment could not resolve
GitHub. The cached result neither checks yanked releases nor reflects advisories
added after the snapshot. No dependencies or audit exclusions were changed.

### Fresh online audit on 2026-11-21

A subsequent online `cargo audit --deny warnings --db
/tmp/kryptos-release-advisory-db` successfully fetched 1,555 advisories at commit
`f291af9b1cc0d21dfcea1709d6b037963cef262b`, updated the crates.io index, and
scanned all 589 locked packages. It exited with status 1: the same three
vulnerabilities and **four** denied unmaintained warnings. In addition to
`bincode` and `paste`, these include `chrono 0.4.45`
(`RUSTSEC-2026-0543`) and `humantime 2.4.0` (`RUSTSEC-2026-0542`).
`cargo tree --locked --offline -i humantime` confirms active Arti paths;
`chrono` is absent from the default host dependency tree, which does not
establish its absence on other targets or feature selections.

This November 21 online result superseded that cached recheck. At that
checkpoint, the configured audit remained a release blocker. No dependencies,
vendor sources, lockfile entries, or advisory exclusions were changed by that
audit. The December 1 remediation reports linked above supersede its status.

## RandomX C API declarations

`randomx-bindings-sys` keeps only the C API declarations used by
`randomx-bindings` in its Rust source. Its build script compiles the vendored
RandomX C++ library with CMake and does not run bindgen. A normal build therefore
needs a C/C++ toolchain and CMake, but no libclang. The old vendored bindgen crate
and its dependency edges should remain absent from the root workspace lockfile.
Remove registry sources only when no remaining package or enabled feature uses
them; other dependencies may still carry optional bindgen support.

### Shared RandomX dataset construction

The vendored `randomx-bindings` wrapper has a local `RandomxDataset::from_cache`
constructor so Fast Mode can reuse the process's initialized cache instead of
allocating a second construction cache. The constructor divides native
`randomx_init_dataset` calls into disjoint ranges and joins every initialization
thread before returning the dataset. Spawn/join failures are returned as errors
after all active writers finish; an incomplete dataset is never published.
Range calculations use C's `unsigned long` type to match the native API on
Windows as well as Unix. Zero initialization threads return an error.

The wrapper's default-flag documentation also reflects the native
`randomx_get_flags()` behavior: JIT is included when supported by the build,
along with CPU-supported AES and Argon2 optimizations. Kryptos adds `FULL_MEM`
to dataset and mining VM flags, and retries cache/dataset/VM allocations without
`LARGE_PAGES` when necessary. The fallback retains the other flags. These wrapper
changes do not modify the RandomX algorithm, key schedule, or hash outputs.

Keep the hashes for edited wrapper files in
`vendor/registry/randomx-bindings/.cargo-checksum.json` synchronized with their
contents, preserving the upstream package archive checksum. Rebuild the wrapper
after editing vendored sources; Cargo treats registry sources as immutable and
may otherwise reuse a cached build. Validate item-range coverage and published
vectors, plus the shared-memory, fallback, and worker-lifetime regressions in
the [RandomX mining guide](../guides/randomx-mining.md).

## RedDSA feature selection

Keep reddsa 0.5.2 and select `alloc` and `zeroize` explicitly instead of its
default `std` feature. `alloc` keeps the existing batch verification and
multiscalar multiplication paths. `zeroize` remains enabled. Kryptos uses its
own canonical signature/key bytes and maps RedDSA errors into its own error
type; it does not need RedDSA's serde derives or `std::error::Error` implementation.

In reddsa 0.5.2, `std` enables `serde`, whose weak optional FROST feature edge
retains frost-core, postcard, heapless 0.7 and atomic-polyfill in the lockfile.
Those FROST dependencies were not in Kryptos's active target build graph.
Removing unused serde/std integration removes that dormant path and
`RUSTSEC-2023-0089`. No signing or verification source is patched, and no package
version is upgraded. The account/key derivation and network activation rules
remain unchanged.

## Verification

Review the manually maintained RandomX declarations against
`randomx/src/randomx.h` whenever the C API or wrapper changes, build the native
dependency, and verify the published RandomX hash vectors. The
`pow::tests::manual_ffi_matches_the_published_randomx_vectors` regression test
exercises the Rust declarations together with the native library. Run
the crypto tests to cover signatures, malformed inputs, batching and basepoints,
then run the workspace checks with the committed lockfile. Run `cargo audit
--deny warnings` against a freshly fetched advisory database, including yanked
release checks. A no-fetch cached check is useful during development but does
not replace that final online audit.

The feature-only update passed `cargo check -p crypto -p chain --all-targets
--offline` on Rust 1.90.0. The published RandomX vector regression test uses upstream
`test_a` and `test_b` from `../dependency/patches/randomx-bindings-sys/randomx/src/tests/tests.cpp`
(relative to the Kryptos repository root).

A fresh `cargo audit --deny warnings` fetched 1,509 RustSec advisories and
checked 214 locked packages successfully, including yanked-release checking.
The advisory result is a point-in-time check; CI refreshes it on every audit
run. Historical audit results above predate the embedded Arti graph; refresh
RustSec rather than treating them as current coverage.

## Unused vendor source cleanup

The [vendor usage audit](../reports/vendor-usage-audit.md) identified 15 unused source
directories by exact package identity, including obsolete versions. The authorized
cleanup removed those directories (38.49 MiB of logical file bytes), retaining
579 active vendor packages, platform-specific dependencies and local patches.
At the time of that cleanup, locked offline all-features resolution contained
589 packages, including ten workspace crates, with an unchanged dependency graph.
The excluded fuzz workspace still requires a separate `libfuzzer-sys` vendoring
step.
