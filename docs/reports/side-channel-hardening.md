# Side-channel hardening — November 28, 2026

This change hardens two implementation paths identified by source review:
ML-KEM polynomial sampling/reduction and FF1 diversifier arithmetic. It removes
avoidable secret-dependent lookup and variable-width arithmetic. The review did
not demonstrate key recovery from the previous implementation, and this patch
does not establish whole-program or cross-platform constant-time execution.
The follow-up scanner kernel hardening is described below.

## ML-KEM polynomial operations

The vendored `ml-kem 0.2.3` sampler previously selected `Eta::ONES` entries with
secret PRF-derived values. It now counts the low and high eta-bit groups with a
fixed number of shifts and masks, then computes the same coefficient modulo
3329. Eta is a public compile-time parameter. Coefficients no longer select an
entry in this sampling table.

The small modular reduction for inputs below `2 * 3329` now uses wrapping
subtraction and a high-bit correction mask in place of a source-level branch on
the coefficient. Exhaustive tests compare the reduction over its complete input
domain and sampling against every old table entry for eta 2 and eta 3.

These are local modifications to the vendored upstream package. Its
`.cargo-checksum.json` file hashes describe the modified files; its package
archive checksum and `Cargo.lock` still identify the original upstream archive.
Preserve and review this local diff when refreshing the dependency snapshot.
Rebuild affected cached registry artifacts after refreshing the source, for
example with `cargo clean -p ml-kem`, before running application checks.

## Fixed-size FF1 diversifiers

The generic `fpe::ff1::BinaryNumeralString` backend used variable-width
`BigUint` arithmetic on AES round outputs. The application now supplies a
private fixed-size numeral representation to the same upstream FF1-AES256
implementation. Its 88-bit input is split into two 44-bit `u64` values. Bit
conversion traverses fixed public positions; addition and subtraction modulo
`2^44` use wrapping arithmetic and masking. Owned intermediate numeral and
encoding buffers are zeroized on drop.

The algorithm, key, radix, empty tweak, bit ordering, ten FF1 rounds and
11-byte output remain unchanged. Differential tests compare encryption and
decryption with the previous generic backend over all 4096 wallet indices,
full-width boundary and single-bit patterns with multiple keys, and randomized
88-bit inputs. Existing address and crypto-vector tests also exercise the
unchanged public outputs.

## Fixed-work scanner detection kernel

The full and compact wallet scanners now use dedicated masked trial APIs. The
legacy prepared/unprepared decryption APIs remain available with their existing
error behavior and are not covered by the fixed-work kernel claim.

The full scanner decrypts its fixed 52-byte payload unconditionally, then uses
the existing AEAD's detached encryption to reconstruct the ciphertext/tag.
Constant-time tag equality produces a `Choice`, rather than returning early on
authentication failure. This intentionally uses an additional ChaCha pass;
it does not implement a new cipher or authenticator. Compact scanning decrypts
the fixed lead without a tag and still requires a matching commitment.

Both paths always read the same plaintext fields and reconstruct a commitment.
Version, decrypted diversifier, authentication where available, and commitment
checks are combined as masks. The candidate uses the prepared recipient and a
cached, prevalidated curve point; malformed decrypted diversifiers never select
a hash-to-curve or error path. The result retains a cached commitment so
nullifier calculation does not rederive a curve point from the selected address.

Each output tries every configured candidate. Birthday eligibility and
match validity mask selection of all candidate fields and the cached commitment;
neither a match nor a future birthday skips a trial. The scanner computes one
nullifier and appends one fixed detection slot for every public output, including
failed and zero-valued results. Owned-only filtering occurs after the complete
block's detection pass. Rejecting invalid candidates before they reach wallet
state remains mandatory.

Candidate count and output count still affect runtime. Trying keys before their
birthday increases CPU cost in exchange for avoiding that skip-dependent work.
Final result materialization and database writes remain variable-work and can
reveal aggregate ownership; this change does not provide oblivious storage,
hide aggregate runtime, or establish compiler/hardware constant-time behavior.

## Compatibility and remaining boundaries

No address, transaction, wallet, seed, circuit or consensus format is changed.
Addresses retain their 11-byte diversifier, lowercase `kr`/`tkr` representation,
and existing checksums. This change does not introduce a migration.

The scanner's result-release phase still has ownership-dependent allocation and
database writes. A masked detection kernel is not a constant-time whole-scanner guarantee.
Network scheduling, aggregate scan duration, proving, unlocked-process memory,
and physical power/EM leakage remain outside the guarantees of this patch.
Zeroization reduces residual memory exposure but does not erase every compiler
or dependency-owned copy or prove timing resistance.

Functional equivalence tests are not statistical side-channel tests. Compiler
transformations and CPU behavior require separate target-specific review; the
upstream ML-KEM independent-audit warning remains applicable.

## Initial arithmetic validation

After rebuilding the changed registry package with `cargo clean -p ml-kem`:

```sh
cargo test -p crypto -p protocol -p wallet --locked --offline -- --test-threads=2
cargo test -p crypto --test mlkem_side_channel_compatibility --locked --offline
```

The package run passed 111 crypto unit tests, one pinned crypto build-vector
test, 144 protocol tests, 75 wallet tests and three crypto doc tests. Two existing
wall-time measurements remained ignored. The separate compatibility target
passed three tests, one per ML-KEM parameter set. These fixtures pin the original
serialized secret/public keys, ciphertext, shared secret and implicit-rejection
secret for public synthetic inputs and run with ordinary workspace tests.
The existing NIST ACVP ML-KEM-768 encapsulation vector also passed.

An isolated offline copy of the vendored ML-KEM package passed 17 selected unit
tests, including the exhaustive reduction and sampling tests, NTT, codecs, PKE
and KEM round trips. Modules requiring unavailable optional test dependencies
were omitted from that temporary copy. Three additional differential tests
compared the original and modified package for ML-KEM-512/768/1024, each over
16 deterministic seed sets and ciphertext mutations at three positions.

An independent local source review found no correctness blocker. Narrow
wrappers around the modified ML-KEM source were also compiled for native
x86-64 with rustc 1.100 / LLVM 23, optimization level 3 and overflow checks.
The reduction used conditional register selection rather than a conditional
jump. Eta-2 sampling used fixed-offset vectorized loads; eta-3 sampling loops
were controlled by fixed public counters. Neither sampler used a secret-indexed
table in that inspected assembly. This does not cover whole-application LTO
or other compiler/CPU combinations and is not a statistical timing test.

Focused crypto formatting, vendored-source formatting, file checksum and
whitespace checks passed. A strict crypto-library Clippy run encountered
18 existing diagnostics outside `diversifier.rs`; unrelated source was left
unchanged.

## Scanner validation

Focused checks passed for the fixed-buffer crypto primitives (7 encryption
tests), protocol validation and selection (18 tests), and wallet candidate
aggregation (4 tests). New cases include authenticated bad versions/diversifiers,
wrong recipients, modified KEM/payload/tag, wrong commitments/rho, zero/maximum
amounts, invalid/inactive selection after an earlier match, and every candidate
being called at every birthday boundary. The fixed crypto tests also cover
empty buffers and lengths around cipher block boundaries.

The integrated run passed with the locked offline dependency graph:

```sh
cargo fmt -p crypto -p protocol -p wallet -- --check
cargo test -p crypto -p protocol -p wallet --locked --offline --quiet -- --test-threads=2
```

Results: 112 crypto unit tests, one crypto build-vector test, three ML-KEM
compatibility tests, 151 protocol tests, 76 wallet tests and three crypto doc
tests passed: 346 passing tests in total. Two pre-existing wall-time measurements
remained ignored. Wallet coverage includes full/compact parity, receive rotation,
recovery, backups, scanning persistence and spend preparation. An independent
local source review found no correctness blocker in the fixed authentication,
masked validation/selection, cached nullifiers or deferred result release.

Functional and source-review checks do not substitute for statistical
timing/cache measurements on deployed binaries.
