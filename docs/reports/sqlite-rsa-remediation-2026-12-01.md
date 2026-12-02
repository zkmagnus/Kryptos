# SQLite and RSA remediation on 2026-12-01

**Historical stage.** The [final maintenance remediation](dependency-maintenance-2026-12-01.md)
resolves the remaining crypto-bigint finding and four warnings; its fresh audit
passes. Results below describe this earlier SQLite/RSA lockfile. Public release
readiness remains unclaimed.

The SQLite/RSA dependency migration is implemented with authenticated official
sources and an explicit Arti/SSH compatibility overlay. The fresh online audit
no longer reports `RUSTSEC-2026-0459` (SQLite) or `RUSTSEC-2023-0071` (RSA).
**The release audit still fails:** `crypto-bigint 0.5.5` has a separate advisory,
and bincode, chrono, humantime, and paste retain maintenance warnings.

The review date is 1 December 2026, Asia/Jakarta. Commands, raw audit output,
archive provenance, source checks and regression results are retained in
[the evidence](measurements/2026-12-01-sqlite-rsa-remediation.json).
The [original audit](dependency-audit-2026-12-01.md) and
[Dalek/URL first stage](dependency-remediation-2026-12-01.md) remain historical
records for their respective lockfiles.

## Installed sources and integration

| Package | Before | Installed | Source |
| --- | --- | --- | --- |
| `rsa` | 0.9.10 | **0.10.0** | Official RustCrypto release, unmodified. |
| `rusqlite` | 0.40.2 | **0.41.1** | Official release, unmodified. |
| `libsqlite3-sys` | 0.38.2 | **0.39.1** | Official release, including SQLite **3.54.1**, unmodified. |
| `pkcs1` | 0.7.5 | **0.8.0** | Official release required by RSA's encoding API. |

The new official supporting packages are `crypto-bigint 0.7.11`,
`crypto-primes 0.7.2`, `base16ct 1.0.0`, `pem-rfc7468 1.0.0`, and
`serdect 0.4.3`. Archive SHA-256 values were checked against crates.io metadata
and available registry-index records before safe extraction. License and notice
files are retained: the SQLite crates are MIT; RSA and the new RustCrypto
supporting packages offer MIT OR Apache-2.0 / Apache-2.0 OR MIT.

The unchanged Arti 0.48.0 and SSH fork 0.6.7 releases need local integration
changes. `patches/arti-sqlite-rsa-compat.{patch,json}` records 21 affected files
across four parents, including checksums and two new SQLite fixture files.
These patches are application-maintained changes, not claimed upstream releases:

- `tor-dirmgr` requires rusqlite 0.41.1 and carries six focused storage regressions.
- `tor-llcrypto` uses RSA's new key/integer/RNG API and native PKCS#1 encoding,
  preserving Tor's existing DER, fingerprint, and unprefixed signature bytes.
- `tor-key-forge` adapts the updated public/private RSA conversion types.
- `ssh-key-fork-arti` adapts fixed-precision integers, CRT coefficient export,
  digest and signature APIs while retaining its existing signature 2 and
  rand_core 0.6 interfaces. Temporary private serialization buffers are zeroized;
  entropy failures propagate, and RSA's system-entropy blinding stays enabled.

Arti now enables **`static-sqlite`**, compiling the fixed vendored SQLite source.
Normal builds therefore do not depend on the host's older system SQLite. Native
library overrides such as `LIBSQLITE3_SYS_USE_PKG_CONFIG` can change that behavior
and require a separate review; the source feature alone is not a guarantee for
an arbitrarily overridden build. [BUILD.md](../../BUILD.md) and the operations
guide describe the new native prerequisites.

Cargo resolved the migration offline. The lockfile has **592 packages**, including
**583 registry packages**; 572 previous package records are byte-for-byte
equivalent after parsing. Other changes are the expected package additions,
version changes, feature-dependent edges, and version disambiguation. Cargo
removed the obsolete `num-bigint-dig 0.8.6` and `num-iter 0.1.46` records; no
required lock entry was removed by hand. The separate inactive
`crypto-bigint 0.5.5` path is retained and remains an audit finding.

The Halo2 and RandomX source/overlay inputs and `DEPENDENCY_REV` are preserved.
The evidence checks all 202 previously recorded protected source hashes.

## Reproducing the maintenance snapshot

Normal builds continue to use the checked-in vendor tree offline. For the
separate pinned maintenance checkout, setup now uses:

- `security-dependency-updates.json`: seven exact official replacements,
  including the three earlier Dalek/URL packages and four updates above.
- `arti-sqlite-rsa-dependencies.json`: five exact additional archives.
- `security-dependency-retirements.json`: authenticated obsolete numerical
  package trees, moved intact to `dependency/retired/`, outside Cargo's search.
- `arti-sqlite-rsa-compat.{patch,json}`: the explicitly authenticated four-parent
  overlay, including the new text-encoded legacy database fixtures.

Setup checks complete known source trees, stages authenticated archives before
installation, rejects unknown edits and unsafe paths, and retains recovery
copies on an interrupted replacement. `--check` remains offline and read-only.

An actual-source replay passed for both supported flat and grouped layouts.
It used a bounded 13-package registry fixture: old migration targets, four Arti
parents, and five supplements. It reproduced all patched parent bytes, retained
obsolete source bytes/modes/mtimes, preserved the local RandomX fixture, and
passed a repeated read-only check. This was not a replay of the whole upstream
checkout and did not change the sibling checkout or its root pin.

## Regression coverage

The committed [RSA regression harness](../../scripts/checks/rsa-migration-regressions/README.md)
passes **seven tests** offline:

```sh
CARGO_BUILD_JOBS=2 cargo test \
  --manifest-path scripts/checks/rsa-migration-regressions/Cargo.toml \
  --locked --offline --target-dir target/rsa-migration-regressions
```

It checks historical Tor signature/fingerprint bytes, 2048-bit DER parsing,
1024-bit Tor key generation, exact OpenSSH persistence across two reopens,
Arti key conversion, legacy 3072-bit OpenSSH keys, SHA-256/SHA-512 signature
interoperability, optional CRT-cache reconstruction, malformed inputs, default
blinding-entropy dispatch, and explicit entropy failures. A minimal consumer
with SSH defaults disabled also passes `#![no_std]` compilation. CI now runs
the committed harness. These are functional tests, not timing measurements or
an independent cryptographic review.

The SQLite parent contains six regressions: the bundled security version floor,
schema upgrade/reopen, committed WAL recovery, invalid database preservation,
and genuine SQLite 3.46.1 plain/WAL cache migration. The fixed sparse fixtures
and regeneration script are retained with their producing SQLite version and
hashes. A separate C-engine check compiled the unmodified bundled SQLite 3.54.1
and passed old-cache/schema migration, integrity/read-only reopen, WAL recovery,
and invalid-file rejection. The copied-parent test harness reports **17 SQLite storage tests passed**; a full parent-suite run adds seven unrelated upstream temp-directory failures because this sandbox remaps root ownership to UID 65534. The same owner check is why three P2P disk-keystore tests fail in the restricted run; do not weaken Arti filesystem mistrust. The separate C-engine validation and successful RSA persistence regressions pass. Public-Tor P2P smoke timed out while Arti retried HSDir circuits before reaching Ping/Pong; no successful public-network result is claimed. These results are recorded separately in the evidence.

The selected runtime test targets pass: nine discovery tests, six sync/restart tests, and one Tor recovery test (16 total); the ignored public-Tor RPC case was not counted. Workspace all-target/all-feature checking passes with the locked offline graph.
The Python helper suite passes **128 tests**, with seven skipped (135 total),
including all **87** dependency-setup tests. Formatting, the Tor-only source
guard, and scoped whitespace checks pass. Further native build, P2P, runtime,
and real-Tor results are recorded in the evidence with their exact scopes.

## Fresh audit and remaining release work

```sh
CARGO_NET_OFFLINE=false cargo audit --deny warnings \
  --db /tmp/kryptos-dependency-audit-2026-12-01 --json
```

The fresh online command fetched the advisory database, checked the registry,
and scanned 592 locked packages. It exited **1** against 1,591 advisories at
database commit `8cfccd2c20916f01964332b40623bc7cb8e1f211`.
The SQLite and RSA findings are absent. No advisory is ignored and yanked-release
checking was not disabled.

The remaining vulnerability is `RUSTSEC-2026-0387` on `crypto-bigint 0.5.5`,
retained by inactive optional SSH elliptic-curve dependencies; the inverse tree
is empty for the full workspace with all features and targets. The new active
RSA dependency uses crypto-bigint 0.7.11. Bincode and chrono remain inactive
maintenance paths; humantime and paste remain active. Their warnings continue
to fail the unchanged `cargo audit --deny warnings` gate.

This follow-up completes the SQLite/RSA integration; it does not declare public
release readiness, replace independent review, or establish validation of every
platform, CPU backend, or protocol proof measurement.
