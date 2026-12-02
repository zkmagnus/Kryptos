# Dependency audit on 2026-12-01

**Result: failed release gate.** A fresh RustSec database fetch and lockfile audit
found **five vulnerability advisories and four unmaintained-package warnings**
among 589 locked packages. No dependency versions, manifests, lockfile entries,
vendored sources, or advisory exclusions were changed. Presence in the lockfile
does not establish exploitability in Kryptos; the build and exposure distinctions
below are part of the result.

The review date is **1 December 2026, Asia/Jakarta**. The execution host also
reported 1 December 2026 in UTC, so there was no date discrepancy. This report
supersedes the 21 November dependency-audit result for the audited lockfile. It
does not supersede unrelated historical build or test results.

## Reproducible evidence

Machine-readable commands, the captured raw audit result, dependency-scope
summaries, compiler/CPU configuration, and host SQLite version are retained in
[the audit evidence](measurements/2026-12-01-dependency-audit.json).

| Item | Observed value |
| --- | --- |
| Tool | `cargo-audit 0.22.2` |
| Rust toolchain | `rustc 1.100.0 (0ef1bc386 2026-11-09)`, stable, x86_64 Linux |
| Advisory checkout | `8cfccd2c20916f01964332b40623bc7cb8e1f211` |
| Advisory commit time | `2026-11-30T14:01:19+01:00` |
| Advisory count | 1,591 |
| Locked packages scanned | 589 |
| `Cargo.lock` SHA-256 | `ab152354d6998c833823c7fcff3ea9c1ffeb3f6fbada7f619d8386e32b39657d` |
| Audit exit status | 1 |
| Vulnerability advisories | 5 |
| Denied unmaintained warnings | 4 |
| Advisory ignores | None |

The repository defaults to offline vendored Cargo sources. The audit explicitly
enabled networking without changing that configuration:

```sh
CARGO_NET_OFFLINE=false cargo audit --deny warnings \
  --db /tmp/kryptos-dependency-audit-2026-12-01 --json
```

The first fetch failed in the restricted environment. The same command was
retried with elevated network permission and fetched the database successfully.
The audit then exited 1 with the findings above, rather than a database-fetch
failure. Crates.io/yanked checking was not disabled: neither `--no-yanked` nor an
offline audit option was used. No yanked-package warnings or index-fetch errors
were returned in the captured audit result.

The JSON artifact was captured immediately afterward with the same audit command
plus `--no-fetch`, retaining the fetched database and crates.io checking. In this
mode cargo-audit reports null database commit/date fields. The artifact preserves
that raw output and separately records the freshly fetched checkout's commit and
date, verified using `git rev-parse HEAD` and `git show`. The capture completed
at `2026-12-01T00:17:30.158853+00:00` with exit status 1 and no stderr errors.

Scope was checked for every reported package using both forms below. All 18
commands exited 0; empty inverse trees were reported as `nothing to print`.

```sh
cargo tree --locked --offline --prefix none -i PACKAGE
cargo tree --locked --offline --prefix none -i PACKAGE \
  --workspace --all-features --target all
```

`--target all` resolves dependency paths; it does not compile or execute every
target. No claim about unsupported configurations or future feature additions is
implied by an empty tree.

## Vulnerability advisories and build scope

| Package | Advisory / patched version | Observed scope and exposure limits |
| --- | --- | --- |
| `crypto-bigint 0.5.5` | [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html); `>=0.7.6` | Present in the lockfile, absent from both inspected build graphs. The advisory concerns timing variability in secret-integer operations. No active Kryptos call path was established. |
| `curve25519-dalek 5.0.0` | [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html); `>=5.1.0` | Active through `tor-llcrypto 0.48.0`, `ed25519-dalek 3.0.0`, and `x25519-dalek 3.0.0`. The advisory concerns only the AVX-512 backend; see the deployment distinction below. This is part of Tor's cryptography, not the Pallas/Halo2 transaction circuit. |
| `libsqlite3-sys 0.38.2` | [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html); crate `>=0.39.0`, SQLite `>=3.54.0` | Active through `rusqlite 0.40.2 -> tor-dirmgr 0.48.0`. The selected host graph does not enable bundled SQLite; exposure depends on the linked system library. `pkg-config --modversion sqlite3` returned `3.46.1`; distribution backports and a deployed binary's actual runtime library were not verified. The advisory requires opening a malicious local database together with a crafted sibling WAL. No network-to-local-file exploitation path was established. |
| `rsa 0.9.10` | [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html); `>=0.10.0` | Active through `ssh-key-fork-arti 0.6.7 -> tor-key-forge 0.48.0`, and Tor crypto/key-management paths. The advisory concerns RSA private-key timing leakage. Active inclusion does not show that Kryptos exposes a vulnerable RSA private-key operation to an attacker; that reachability remains to be determined. |
| `url 2.5.8` | [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html); `>=2.5.9` | Active through `async-native-tls 0.6.0 -> tor-rtcompat 0.48.0`. The affected operation is `Url::origin()` / `url::quirks::origin()` on deeply nested `blob:` URLs, causing process-aborting stack exhaustion. Source searches did not find such calls in application code or the inspected direct TLS/Tor dependencies. This is not a whole-program reachability proof. |

### AVX-512 distinction

The freshly fetched advisory describes erroneous scalar multiplication on an
attacker-chosen Edwards/Ristretto point when using the AVX-512 backend. It states
that x-only multiplication in `x25519-dalek` is unaffected; for `ed25519-dalek`,
the stated worst case is rejection of a valid signature under an attacker-chosen
public key. These statements describe the advisory, not a reproduced Kryptos
exploit.

The vendored `curve25519-dalek/build.rs` agrees with the advisory's backend
selection condition: on Rust >=1.89, x86_64 with `avx512ifma` and `avx512vl` can
select AVX-512 automatically; an explicit backend override is another route.
Kryptos's `.cargo/config.toml` sets `-C target-cpu=native`, so a build on an
AVX-512-capable machine must not be assumed to use the unaffected backend.

On this review host, `rustc --print cfg -C target-cpu=native` reported AVX2 but
neither `avx512ifma` nor `avx512vl`. `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` were
unset. That observation narrows this host's default configuration; it does not
clear binaries built elsewhere. No affected-backend exploitation or cross-CPU
runtime test was performed.

### URL call-site search

The following application/direct-dependency search had no matches:

```sh
rg -n '\.origin\(|quirks::origin|Url::origin' \
  crates vendor/registry/async-native-tls vendor/registry/arti-client \
  vendor/registry/tor-rtcompat vendor/registry/native-tls
```

A broader Rust-source search of `vendor/registry` found the URL crate's own
implementation/tests and unrelated geometry/font methods named `origin`; it did
not establish a Kryptos caller of the vulnerable URL operation. This supports
prioritizing a small version update without asserting a demonstrated remote
crash route or treating the advisory as resolved.

## Unmaintained-package warnings

| Package | Advisory | Observed graph scope |
| --- | --- | --- |
| `bincode 2.0.1` | [RUSTSEC-2025-0141](https://rustsec.org/advisories/RUSTSEC-2025-0141.html) | Lockfile-only in both inspected graphs. |
| `chrono 0.4.45` | [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) | Lockfile-only in both inspected graphs. |
| `humantime 2.4.0` | [RUSTSEC-2026-0542](https://rustsec.org/advisories/RUSTSEC-2026-0542.html) | Active through Arti, including `humantime-serde`. |
| `paste 1.0.15` | [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436.html) | Active proc macro, including `pwd-grp -> fs-mistrust` and Tor paths. |

No patched versions are listed for these maintenance advisories. They are
maintenance risks, not four additional demonstrated vulnerabilities. They still
fail the configured `cargo audit --deny warnings` gate.

## Assessed remediation sequence

1. **Update the two newly reported active packages in an isolated change.**
   `tor-llcrypto` permits `curve25519-dalek = "5.0"`, and `async-native-tls`
   permits `url = "2.1.1"`. The advisory-fixed minima (`5.1.0` and `2.5.9`)
   satisfy those inspected constraints. This is an update candidate, not proof
   that a complete dependency resolution/build succeeds. Refresh reviewed
   official sources, Cargo vendor checksums, inventory/licenses, and the
   lockfile together; preserve Kryptos's existing Halo2 and RandomX patches.
   Run the unchanged advisory gate, workspace checks/tests, crypto vectors,
   TLS/onion-identity and Tor integration regressions. Exercise the affected
   architecture/backend when validating the Dalek update. A temporary explicit
   unaffected backend may narrow deployment exposure, but must not be described
   as an audit pass or replace updating the package.

2. **Resolve SQLite at both packaging and dependency levels.** Verify the actual
   deployed system SQLite package and any documented distribution fix/backport.
   Keep Tor state private and do not open untrusted database/WAL pairs. For the
   crate update, `tor-dirmgr` currently requires `rusqlite >=0.36.0,<0.41.0`;
   the advisory points to the `rusqlite 0.41` / `libsqlite3-sys 0.39` transition.
   Prefer a compatible upstream Arti update, or review a deliberately scoped
   integration patch with Tor cache migration/recovery tests. Do not blindly
   force a second incompatible SQLite binding or switch to affected bundled
   sources. A host library update alone will not remove the lockfile finding.

3. **Trace and migrate RSA usage.** Inspect which RSA key types and private-key
   operations are actually reachable in Arti/SSH key management. The current
   SSH fork requires `rsa = "0.9"`; the advisory-fixed `0.10` requires upstream
   migration or a reviewed compatibility patch. Do not force a major version
   outside that bound or remove key-management features without proving Tor
   service identity and persistence still work. Validate key parsing,
   generation/signing where used, and restart/backup behavior after migration.

4. **Remove maintenance warnings through reviewed upstream changes.** For
   lockfile-only packages, identify the optional dependency edges retaining
   them and use a supported upstream feature/dependency change. For active
   `humantime` and `paste`, work through the Arti/supporting packages' maintained
   replacements and compatibility tests. Do not hand-delete required lockfile
   entries, alter vendored manifests without checksum/provenance review, or
   introduce advisory ignores merely to obtain a green result.

5. **Repeat the fresh audit after remediation and require all release checks.**
   A successful graph update, or a clean audit by itself, does not replace the
   independent protocol/cryptography review, adversarial tests, or network and
   recovery validation. No such external review is claimed here.

This work completed the current dependency audit and scope assessment. It did
not remediate package versions. The audit gate remains failed, and public
release readiness must remain open until fixes and their required validation
are complete.
