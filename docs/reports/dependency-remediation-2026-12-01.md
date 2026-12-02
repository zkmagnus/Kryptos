# Dependency security remediation on 2026-12-01

**Historical first stage.** The subsequent
[SQLite/RSA remediation](sqlite-rsa-remediation-2026-12-01.md) completes those
two migrations and records a fresh audit with one remaining vulnerability and
four warnings. The first-stage results and limitations below are retained as
the evidence for that earlier lockfile.

**First stage implemented; release audit still fails.** Dalek and URL now use
the fixed official releases, with the required form-url-encoding update. The
fresh audit reports **three vulnerabilities and four unmaintained warnings**,
down from five vulnerabilities and four warnings in the
[pre-remediation audit](dependency-audit-2026-12-01.md). No advisory is ignored.

The review date is 1 December 2026, Asia/Jakarta. Reproducible provenance,
constraints, command results, scope checks and raw audit output are retained in
[the remediation evidence](measurements/2026-12-01-dependency-remediation.json).
The original audit remains the historical baseline, not the current result.

## Implemented updates

| Package | Previous version | Installed version | Review |
| --- | --- | --- | --- |
| `curve25519-dalek` | 5.0.0 | **5.1.0** | Official release fixes the AVX-512 IFMA invalid-point regression; upstream regression vector exercised below. |
| `url` | 2.5.8 | **2.5.9** | Official release bounds nested `blob:` origin handling; both origin APIs exercised below. |
| `form_urlencoded` | 1.2.2 | **1.2.3** | Required by the updated URL manifest's `^1.2.3` constraint. |

Crates.io API checksums and registry-index checksums were checked before the
official archives were unpacked with the repository's safe extraction helper.
Package sources and license/notice files are retained intact. Dalek remains
BSD-3-Clause; URL and form_urlencoded remain MIT OR Apache-2.0.

`Cargo.lock`, the three `vendor/registry/` packages, Cargo package/per-file
checksums, and `vendor/INVENTORY.md` changed together. Cargo performed the
resolution offline; no lockfile package was removed by hand. All 586 other
locked package records, including dependency edges, remain identical.

Verification covered all **580 locked registry packages / 28,328 source files**.
All **202 files** in `halo2_proofs`, the patched `randomx-bindings` wrapper and
the `randomx-bindings-sys` path patch match their pre-update SHA-256 values.
The root source replacement, native CPU flag, feature selection, `DEPENDENCY_REV`
and Halo2 overlay payload/metadata were not changed.

## Reproducing the maintenance snapshot

Normal builds continue to use the committed vendor tree offline. The separate
maintenance snapshot used by the Halo2 comparison also needs the same updates.
`patches/security-dependency-updates.json` records each exact old/new package,
official archive hash, and authenticated Cargo checksum-manifest hash.

`scripts/setup_dependencies.py` verifies the complete known source trees,
stages all authenticated archives before installation, and replaces only the
declared packages. It rechecks sources after downloads, rejects unknown local
edits or path collisions, and retains recovery copies if restoration fails.
Flat and grouped snapshots are supported. `--check` stays offline and read-only.
The existing Halo2 overlay and RandomX patch flow remains in place.

The three actual old package trees were replayed against the authenticated
official replacement archives in an isolated temporary snapshot. All three
upgrades succeeded; an immediately repeated offline check made no changes.
This replay did not create or modify a sibling checkout.

## Validation

The offline workspace build passed with the committed lockfile:

```sh
CARGO_BUILD_JOBS=2 cargo build --workspace --locked --offline
```

The isolated dependency regression harness passed three tests on the native
SIMD backend and the same three on the explicit serial backend. It exercises
the upstream Dalek `vartime_multiscalar_mul_negate_lazy_regression` vector,
10,000 nested `blob:` prefixes through `Url::origin()` and
`url::quirks::origin()`, and ordinary/single-blob/malformed origin semantics.
The evidence includes the complete harness sources, lockfile and commands.

An explicit AVX-512 backend test binary compiled with `--no-run`. This host has
AVX2 but lacks `avx512ifma` and `avx512vl`, so **AVX-512 execution is not
validated**. Run the regression on affected-capability hardware before claiming
that coverage; successful compilation is not a runtime result.

Three native Arti disk-keystore regressions were added to
`crates/p2p/src/transport.rs`: identity and exact OpenSSH bytes survive two
reopens, a corrupt key is rejected without overwrite, and removing a key causes
the next explicit generation to persist a new identity. They use the production
nickname/storage layout and the inert service API, without public Tor traffic.

| Validation | Result |
| --- | --- |
| Offline workspace build | Passed. |
| Workspace `cargo check --all-targets --all-features --locked --offline` | Passed. |
| Crypto + P2P unit/integration/doc tests | **241 passed**, zero failures, two ignored cases. Includes all three new keystore tests and TLS identity/authentication regressions. |
| Runtime discovery, sync, Tor readiness/recovery and RPC test targets | **16 passed**, zero failures, two public-network cases ignored in this run. Includes chain restart and saved-anchor reconnection. |
| Explicit public-Tor P2P smoke | **Passed**, 55.78 seconds; two independent embedded services exchanged secured Ping/Pong. |
| Explicit public-Tor RPC recovery smoke | **Passed**, 127.18 seconds; status/hash/compact and wallet sync, reconnect after idle closure, and fresh authenticated sessions. |
| Dependency vector/origin harness | Three native + three serial tests passed; AVX-512 compiled only. |
| Python helper suite | **100 passed**, seven skipped (107 total), including **59** dependency-setup tests. |
| Actual-archive maintenance replay | Three updates installed; repeated offline read-only check passed. |
| Rust formatting, Tor-only source guard, scoped whitespace checks | Passed. |

The two public smoke tests were run explicitly with `--ignored --nocapture`,
each under a 240-second outer timeout; neither timed out. Ignored cases in the
ordinary test runs were not counted as passes. Exact commands and result lines
are in the evidence. These are selected relevant suites, not a claim that every
workspace test, production proof measurement, or cross-platform test was run.

The public P2P smoke emitted two `Unable to flush state on circuit manager drop`
errors during shutdown despite passing its message assertions. This result
alone does not establish durable shutdown persistence. The separate native
keystore reopen tests and public RPC recovery assertions passed; the shutdown
messages are retained in the evidence rather than suppressed.

The first sandboxed keystore attempt hit the sandbox's remapped owner (UID
65534) for `/`; final private-filesystem and runtime tests ran outside that
sandbox with host permissions. Arti's production permission checks were not
disabled. The initial new fixture also used an uppercase key role; it was
corrected to Arti's actual lowercase `ks_hs_id.ed25519_expanded_private` path
before the successful final runs.

## Fresh audit and remaining blockers

```sh
CARGO_NET_OFFLINE=false cargo audit --deny warnings \
  --db /tmp/kryptos-dependency-audit-2026-12-01 --json
```

The fresh online run, including yanked-release checking, exited **1** against
1,591 advisories at database commit
`8cfccd2c20916f01964332b40623bc7cb8e1f211`. It scanned 589 locked packages.
`RUSTSEC-2026-0620` (Dalek) and `RUSTSEC-2026-0592` (URL) are absent.

| Remaining package | Status / required work |
| --- | --- |
| `libsqlite3-sys 0.38.2` | `tor-dirmgr 0.48.0` requires `rusqlite >=0.36.0,<0.41.0`. A reviewed Arti migration/fork is still needed for rusqlite 0.41 / libsqlite3-sys >=0.39. |
| `rsa 0.9.10` | `tor-llcrypto` and `tor-key-forge` require `^0.9.10`; `ssh-key-fork-arti 0.6.7` requires `^0.9`. All three parent constraints require coordinated migration. |
| `crypto-bigint 0.5.5` | Retained by inactive optional SSH EC paths: `ssh-key-fork-arti -> p256/p384/p521 -> elliptic-curve -> crypto-bigint`. |
| `bincode 2.0.1` | Retained by `tor-netdir -> typed-index-collections`' optional bincode dependency. Even published `typed-index-collections 4.0.0-rc.1` retains it. |
| `chrono 0.4.45` | Retained by optional `serde_with` integration. Published `serde_with 3.25.0` still declares optional chrono `^0.4.20`; updating it alone does not remove this warning. |
| `humantime 2.4.0` | Active through Arti and `humantime-serde`. Published `humantime-serde 1.1.1` still requires humantime 2. |
| `paste 1.0.15` | Active through multiple Tor parents plus `pwd-grp` and `slotmap-careful`; their inspected releases still require paste 1. |

The first three rows are vulnerability findings; the final four are maintenance
warnings. Post-update inverse-tree checks for the full workspace with
`--all-features --target all` confirm that crypto-bigint, bincode and chrono
remain lockfile-only; the other four unresolved packages remain active.

Official crates.io metadata was fetched for the relevant parents. Arti client,
directory manager and crypto/key packages still have 0.48.0 as their newest
published release, and the SSH fork still has only 0.6.7. Thus no supported
parent version bump was found that completes the requested SQLite/RSA migration
or removes these maintenance paths. No incompatible version was forced and no
optional manifest entry was deleted to hide a lockfile finding.

The newly built executable dynamically links `/lib/x86_64-linux-gnu/libsqlite3.so.0`.
`pkg-config` reports SQLite **3.46.1**; installed runtime/development packages
are **3.46.1-7+deb13u2**. No distro backport for the reported issue was verified,
and no system package was changed. Both the crate migration and deployment
SQLite >=3.54.0 or a verified fixed distro backport remain release blockers.

The implemented stage removes the two directly updatable findings. It does
not complete the Arti/SSH migration or establish release readiness; the
unchanged `cargo audit --deny warnings` release gate remains blocked.
