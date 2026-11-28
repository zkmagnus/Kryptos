# Separate ML-KEM keys for diversified addresses

Status: the composite address and Pallas ownership design is restored as of
2026-11-27. The [ek-only experiment](ek-only-addresses.md) is reverted. This
remains development software; no public-network activation or independent
external audit is implied.

## Address and ownership relation

The current wire-version-1 address contains `version(1) || d || pk_d || ek`:
an 11-byte diversifier, a 32-byte Pallas transmission key and a canonical
1,184-byte ML-KEM-768 encapsulation key, preceded by one version byte. The
network text prefix wraps the raw bytes, and the checksum covers the version
byte too. Wire version 2 is reserved for the Stage 2 ownership-key encoding.
Capsule ownership uses the Pallas relation:

```text
sk -> ask, nk, rivk             (separate PRF tags)
ak   = [ask] G_spend
ivk  = Poseidon(ak.x, nk, rivk) mod r
g_d  = HashToCurve(d)
pk_d = [ivk] g_d
```

The capsule commitment hashes the affine coordinates of `g_d` and `pk_d`, its
value, `rho`, `psi` and `rcm` as eight Poseidon field elements. The spend circuit
checks the diversified ownership relation. ML-KEM key generation and the
encapsulation key are not inputs to that ownership proof. ML-KEM protects
capsule payload encryption only; it does not make Pallas commitments,
authorization signatures or Halo2 proofs post-quantum.

New addresses derive separate ML-KEM pairs from the full viewing key (FVK)
material and diversifier. BLAKE2b-256 under the dedicated `KemAddrSeed_____`
personalization hashes `rivk || ak || nk || d`; the existing ML-KEM seed
expansion tag and deterministic key generation follow. All input fields have
fixed lengths, and temporary seed material is zeroized. The FVK
`(ak, nk, rivk)` derives the receiving keys and supports scanning without `ask`
or the spending root. This does not add a watch-only wallet CLI or a new
serialized receiving-bundle format.

## Compatibility and persisted state

The restored address, action, encrypted plaintext and transaction layouts use
the pre-ek-only composite relation and version-1 encodings. Their difference
from the withdrawn ek-only experiment is a protocol and wallet-format change;
relabeling those experimental bytes or changing only a version marker is not a
migration. Keep any ek-only database or export with its matching development
binary. The current wallet rejects that scheme before decoding its capsule
records, and version-2 ek-only JSON backups are rejected.

The supported wallet address scheme is marker 1 with the per-address range
starting at index zero. Missing markers, shared-key legacy allocation ranges,
unknown schemes and missing receive-rotation metadata are rejected. The chain
has not launched, and there is no old-wallet migration or conversion path.
Current encrypted wallets retain issued addresses, labels, allocation counters
and their explicit current receive selection when reopened. A phrase/key
restore reserves its historical range before selecting a fresh current address.
See [wallet encryption](wallet-encryption.md) for the required storage format.

Owned-capsule records retain their diversifier, Pallas transmission key and
per-address scheme metadata. The wallet reconstructs the actual receiving
address from those records. Version-1 plaintext JSON backups preserve that
state, including address reservations; persisted table names retain their
historical `coins` spelling. See [wallet backup and restoration](wallet-backup.md).

Historical shared-key addresses used the same ML-KEM public key at every
diversifier, so comparing those addresses remains linkable. The current wallet
does not recover or scan that old scheme. The public composite byte layout
alone is not evidence that a wallet can recover every historical derivation.
Reusing an identical current address also remains recognizable.

## Scanning and recovery

Derive each configured per-diversifier ML-KEM key and prepared Pallas incoming
viewing key once for a scan context. For each action, try every configured
candidate, including after an ownership match. Birthday eligibility masks
acceptance without skipping a key trial. Full scanning
authenticates the AEAD ciphertext and reconstructs the commitment. Compact
scanning decrypts the lead and confirms the same commitment. The recovered
diversifier and Pallas key must match the candidate, and the wallet's FVK
nullifier key computes spent identifiers.

Normal scans cover the durable allocated range. Seed/key recovery requires
`--restore-through` specifying the inclusive highest previously reserved index,
including unpaid receive addresses, change keys and gaps left by failed proof
construction. Reserve that whole range before issuing another address. A finite
automatic gap limit cannot establish complete recovery. To extend the historical
range later, restore to a new file and rescan from genesis.

The wallet issues indices 0 through 4095 and rejects oversized scan ranges
rather than silently omitting keys. CPU cost grows with addresses times outputs;
the ceiling is a local resource guard, not a promise that maximum-range scanning
is practical. Keep the original database and allocation records or use a fresh
account for future receipts when the old range is unknown. See
[operations](../guides/operations.md) for commands and [address rotation](address-rotation.md)
for receive/change reservations and exhaustion behavior.

Candidate-loop parity and commitment checks do not establish a constant-time
guarantee. No public routing hint or stable receiver-key identifier is added.
The [local arithmetic hardening](../reports/side-channel-hardening.md) removes
secret-indexed ML-KEM sampling and variable-width FF1 arithmetic while preserving
the existing address derivation. Its masked scanner kernel uses fixed plaintext
buffers, reconstructs every candidate commitment, and mask-selects results.
One detection slot is populated for every public output before owned/zero-value
filtering begins. Final result release and wallet/database writes remain
ownership-dependent, so this does not add a whole-scanner guarantee. Trying
future-birthday keys is an intentional extra CPU cost of the masked kernel.
Independent protocol and cryptography review remains required before a public
activation under [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Historical local cost measurement

This measurement describes an earlier implementation that also tried one
legacy shared receiver key. It is retained for context and is not a measurement
of the restored per-address-only scanner.

One development-machine run used Rust 1.99.0, test-profile optimization level 1,
32 repeated synthetic compact outputs, cached scan keys, and eight alternating
owned/foreign samples. Other builds and tests ran concurrently, so these are
cost illustrations rather than stable performance or timing-privacy results.

| Separate address keys | Total keys including legacy | Owned scan mean | Foreign scan mean |
|---|---|---|---|
| 1 | 2 | 162 ms | 158 ms |
| 4 | 5 | 342 ms | 311 ms |
| 16 | 17 | 1,063 ms | 1,148 ms |

Key derivation took approximately 0.62, 2.08 and 7.73 ms respectively, outside
the scan timings. The 4,096-key ceiling is a local resource guard, not a promise
that scanning at that limit is practical. Choose the smallest recovery range
known to cover all previously used new addresses, and measure real workloads.

## Historical implementation validation

These results predate the November 27 restoration. They describe the tested
revision and its legacy-address support, not current test totals or compatibility.

`cargo check --workspace --all-targets --locked --offline`, workspace rustfmt,
and `git diff --check` passed. Tests were run with two test threads and local
TCP permissions for runtime integration:

```sh
cargo test --workspace --exclude chain --locked --offline --no-fail-fast -- --test-threads=2
cargo test -p chain --test chain --test mempool --locked --offline -- --test-threads=2
```

These runs passed 458 non-chain tests and 29 chain integration tests. The 29
chain unit tests also passed in the workspace run, for 516 passing tests in
total. Three existing measurement/table-generation tests stayed ignored. At that time, the
only failing test was the previously documented seed derivation pin
`seed::tests::derivation_is_pinned_and_accounts_differ`; this work does not
change spending-key derivation or its expected vector. The later
[seed compatibility review](seed-derivation-compatibility.md) documents the
independent vector correction.

Coverage includes distinct address keys, legacy decoding, full/compact receipt
scheme agreement, persisted migration/default addresses, metadata corruption,
bounded recovery at index 42 plus legacy index 5000, prevention of recovered
index reuse, and correct RPC receipt addresses. CI YAML and local documentation
links were checked locally. Hosted CI, hosting security settings, and external
independent reviews have not been performed by adding these files. Remaining
dependency advisories are recorded in [the operations guide](../guides/operations.md).
