# Final dependency maintenance remediation on 2026-12-01

**The strict dependency audit now passes: zero vulnerabilities and zero warnings.**
The fresh online `cargo audit --deny warnings` command exited 0 for the final
586-package lockfile, with no advisory ignores and yanked-release checking enabled.
This resolves the `crypto-bigint 0.5.5` advisory and all four maintenance warnings
left by the [SQLite/RSA migration](sqlite-rsa-remediation-2026-12-01.md).
It does **not** declare public release readiness or establish a successful new
public-Tor message exchange.

The review date is 1 December 2026, Asia/Jakarta. Machine-readable provenance,
commands, raw audits, regression results and source checks are retained in
[the evidence](measurements/2026-12-01-dependency-maintenance.json).
The earlier reports describe historical lockfiles and remain available.

## Changes

| Finding | Remediation |
| --- | --- |
| `crypto-bigint 0.5.5`, RUSTSEC-2026-0387 | Migrated the optional SSH curves to official P-256/P-384/P-521 0.14.0, elliptic-curve 0.14.3, ECDSA 0.17.0 and SEC1 0.8.1. The remaining integer dependency is fixed `crypto-bigint 0.7.11`. All three SSH curve features are retained. |
| `bincode 2.0.1`, RUSTSEC-2025-0141 | The optional typed-index-collections `bincode` integration uses maintained `bincode-next 3.2.0` through an explicit Cargo alias. Historical Bincode 2 bytes are tested. |
| `chrono 0.4.45`, RUSTSEC-2026-0543 | Removed the unused `chrono` / `chrono_0_4` feature and dependency integration from the locally maintained serde_with 3.24.0 source. No Kryptos workspace feature/target enabled it. Existing Jiff/time integrations remain. This optional upstream API is deliberately unavailable in this local package; it is not a new upstream release. |
| `humantime 2.4.0`, RUSTSEC-2026-0542 | Arti and humantime-serde use the application-owned `kryptos-time-compat 0.1.0` adapter on maintained Jiff 0.2.46. It preserves configuration vocabulary and persisted duration/UTC timestamp spellings. |
| `paste 1.0.15`, RUSTSEC-2024-0436 | Replaced normal/build and relevant Tor test dependency aliases with maintained `pastey 0.2.3`, preserving existing Rust imports and generated identifiers. |

The time adapter is new application code, not a renamed copy of humantime or a
registry-package identity override. Jiff handles duration term conversion,
Gregorian validation and timestamp formatting. The adapter preserves fixed
month/year duration units, legacy precision rules and exact serialized UTC
formats. It deliberately rejects malformed timestamp suffixes that the old
parser accepted, such as trailing text after `Z` and malformed numeric offsets;
valid stored formats are unchanged. Its source and 10 regression tests are
under `vendor/patches/kryptos-time-compat/`.

The SSH patch bridges SEC1/signature APIs and fallible rand_core generations
without dropping P-256/P-384/P-521 features or changing SSH's external RNG API.
Entropy failures propagate. Existing RSA/SQLite integration and source versions
remain in place. These are application-maintained parent patches, not upstream
Arti or SSH releases. Serde_with's inactive Chrono implementation remains as
historical source behind false cfg branches, with the local scope documented
in `vendor/registry/serde_with/KRYPTOS-MAINTENANCE.md`.

Cargo performed offline resolution and removed 23 obsolete registry package
records, including all five flagged packages; no required lockfile entry was
hand-deleted. Sixteen authenticated official archives and one local adapter
were added. `wnaf 0.14.0` was rejected because it is yanked; compatible official
`0.14.1` is installed. Archive hashes match crates.io version metadata and any
available cached registry-index records. Original package license/notice files
are retained. Newly installed official packages use MIT/Apache-2.0 alternatives;
the application-owned adapter uses the application's GPL-3.0-or-later license.

The final lockfile contains 576 registry packages and 10 local/workspace
packages. Its SHA-256 is
`66e21cde2be472ab82afbab908d65665e27b64ef177b1de7d8c0fc3c8512eeb3`.
All **28,374 files** in the locked registry sources match their Cargo per-file
checksums. The **202 protected Halo2/RandomX files** match the pre-change hashes.
`DEPENDENCY_REV`, Cargo's offline source replacement, native CPU flags, and
existing Halo2/RandomX patches remain unchanged.

## Reproducing the source snapshot

Normal builds continue to use checked-in sources offline. The separate pinned
maintenance snapshot also installs this exact final state:

- `patches/dependency-maintenance-dependencies.json` pins the 16 official archives.
- `patches/dependency-maintenance-compat.{patch,json}` authenticates 103 changed
  files across 31 parent packages, after the earlier SQLite/RSA overlay.
- `patches/dependency-maintenance-local.json` pins all six adapter source files,
  including its independent lockfile and regression tests.
- `security-dependency-retirements.json` now authenticates the 23 additional
  obsolete source trees before retaining them under `dependency/retired/`.

The setup helper verifies ordered overlay hash chains and complete final source
trees, including untouched files. It rejects partial states, unknown edits,
extra local source files, symlinks, and broken checksums. Checks stay offline
and read-only. CI runs the adapter and optional-integration regression suites.

An actual-source replay passed in both flat and grouped layouts. Its bounded
fixture included 48 final registry packages, both overlays (32 distinct
parents), all 16 official additions, all six adapter files, and 25 retirements
(the 23 new packages plus two from the previous stage). Every final parent
matched the live vendor bytes. Repeated offline checking **and** repeated normal
preparation preserved bytes, modes and mtimes; the real root lockfile was
unchanged. The fixture excluded the seven previous official version replacements
and the Halo2 overlay; it is not a replay of the entire upstream checkout.

## Validation and remaining release scope

| Check | Result |
| --- | --- |
| Fresh online `cargo audit --deny warnings` | Passed, exit 0; 586 packages, 1,591 advisories; zero vulnerabilities/warnings; ignores empty; yanked checking enabled. |
| Workspace all-target/all-feature locked offline check | Passed. |
| Workspace locked offline build | Passed. |
| Crypto + P2P unit/integration/doc tests | 241 passed, zero failures, two ignored tests; ignored public-network/performance tests were not counted as passes. |
| Time adapter regressions | 10 passed; strict Clippy passed. |
| Old/new time differential comparison | 37,253 assertions passed, including full-range durations, aliases, precision/overflow and UTC calendar boundaries. Comparator source is retained in the evidence. |
| Optional integration + time/paste harness | 10 passed; includes legacy OpenSSH curves/signatures, entropy failure, historical bincode bytes, serde persistence and generated macro identifiers. |
| Isolated SSH no_std consumers | Four passed: bare ECDSA and each of P-256, P-384, P-521 with defaults disabled. |
| Python helper suite | 143 passed, seven skipped (150 total); 102 dependency-setup tests. |
| Actual-source maintenance replay | Both supported layouts passed, including repeated read-only checks and unchanged retired sources. |

The final online audit fetched database commit
`8cfccd2c20916f01964332b40623bc7cb8e1f211` dated
`2026-11-30T14:01:19+01:00`:

```sh
CARGO_NET_OFFLINE=false cargo audit --deny warnings \
  --db /tmp/kryptos-dependency-audit-2026-12-01 --json
```

This follow-up resolves the dependency audit blockers. The previous public-Tor
message-exchange timeout remains outside this result: no ignored public-network
test was enabled in this follow-up. A passing dependency audit and local
functional regressions do not replace public-network validation, independent
cryptographic review, or validation on every target/backend. Public release
readiness remains unclaimed.
