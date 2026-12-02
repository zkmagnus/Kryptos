# Production Pallas proof validation

The active relation uses `K = 12`, diversified Pallas ownership and separate Pallas key agreement for
note encryption outside the circuit. The previous
[K18 runner audit](../reports/k18-runner-readiness.md) records the abandoned
ek-only relation and its historical memory requirements. Its 35.52 GiB buffer
count does not describe the restored circuit.

The current proof envelope uses `KRYP`; see the
[marker compatibility rule](../protocol/circuit.md#proof-envelope-marker-2026-11-30).

The source binding also covers the engine-independent `proof-types` crate,
which now owns the envelope encoding, public-input ordering, and plain witness
helpers. Key generation/proving/verification remain in `circuit`. Moving these
types does not change the audited circuit shape, retained-buffer model, or
proof/VK/payment expectations. Source hashes include both layers so moving a
helper out of the engine cannot bypass drift detection.
The 2026-11-27 restoration report retains its original `RHA1` encoding evidence.
The current complete-payment serialization pin is
`c6eb0730faa5100f508c2d8bfa4034043b5373bdddc487d23e145c76cb9f9762`.
It was updated only after successful transfer verification and wrong-branch
rejection with `KRYP`; the raw Halo2 proof and VK pins are unchanged.

## Check a Linux runner

This backend validation additionally checks the pinned maintenance dependency
checkout, including its checksum-verified borrowed-evaluator overlay. Prepare it
as described in [dependency maintenance](dependency-maintenance.md); normal
workspace builds use `vendor/` directly. Use the same reviewed working-tree
sources, not merely a clone of the last commit, then run:

```sh
python3 -B scripts/setup_dependencies.py --check
python3 -B scripts/checks/check_production_proof.py --work-dir /tmp/kryptos-pallas-preflight
```

Choose a new work directory each time. Without `--run`, the command reads the
bound sources and Linux memory counters and writes `validation.json`; it does
not build a proving key. Exit status 0 means ready under the configured policy;
status 2 means not ready. It also prints the report to stdout.

The source-derived retained polynomial payload for two actions is **140.875 MiB**
(223 base and 113 extended polynomials). This excludes parameters, witness
allocations, allocator overhead and temporary buffers. The default process
address-space budget is **4 GiB**, with a separate **2 GiB** host reserve, so at
least **6 GiB available physical/cgroup memory** is required. Swap is reported
but does not satisfy the guard. The policy budget is not a measured RSS upper
bound or a guarantee of completion. Each larger action class needs separate
capacity review.

The count uses K12, degree 9, 22 advice, 25 fixed, one instance, 25 permutation
columns and one lookup per action. An active layout regression checks K12 and
all four proof-size constants. The historical K18 arithmetic fixture remains
in the helper tests to cover the large-domain counting calculation.

## Run the exact two-action proof

On a runner that passes the preflight:

```sh
python3 -B scripts/checks/check_production_proof.py --run --work-dir /tmp/kryptos-pallas-proof --threads 2 --timeout-minutes 30
```

The runner builds only `circuit`'s `prove` integration-test executable, offline
with the lockfile enforced. New target and intermediate build directories
inside the work directory prevent reuse of pre-overlay registry artifacts.
Build logs and Cargo's JSON artifact events are retained. Disk-backed work
directories are preferable when `/tmp` is a memory-backed filesystem.

After compilation it repeats the preflight and runs only:

```text
two_action_proof_roundtrips_and_rejects_wrong_inputs
```

One test thread and the configured Rayon thread count are used. The proof
process receives a hard `RLIMIT_AS` address-space cap. The parent samples RSS
and host/cgroup headroom, terminates on reserve exhaustion or timeout, and
retains `proof.log` and its report. Sampled RSS can miss a short-lived peak;
these guards cannot protect against every sudden change in host pressure.

The preflight binds all circuit and crypto Rust sources, the exact test body,
manifests, lockfile, toolchain and overlay payload/metadata to the reviewed
model. The complete installed Halo2 package is checked against its bound vendor
checksum manifest. Source drift blocks execution until reviewed. This is a local
reproducibility guard, not host/toolchain attestation.

On 2026-11-30 the model's bindings for `circuit/src/error.rs`,
`circuit/src/proof.rs`, and `circuit/tests/prove.rs` (under `crates/`) were refreshed
after reviewing the envelope marker, host-side class/length checks, and their
test changes. They do not alter the circuit configuration or retained polynomial
counts. This source rebind does not replace the historical guarded run or claim
a new RSS measurement. Direct test results are recorded in the
[soundness map](soundness-invariants.md#kryp-marker-resolution).
On the current development checkout, full source verification still stops at
the missing optional sibling
`dependency/registry/halo2_proofs/.cargo-checksum.json`. Prepare that maintenance
checkout before attempting a guarded run; the source rebind does not waive
the dependency/vendor check. Normal Cargo builds use the repository vendor tree.

On 2026-12-01 the bindings for `circuit/src/action.rs`,
`circuit/src/gadgets/{ecc,range}.rs`, and `circuit/tests/prove.rs` were refreshed
after reviewing their adversarial **test-only** changes. The non-test source
prefixes match the base revision, and the real proof/VK pins remain unchanged;
the K12 shape and retained polynomial counts were not altered. The
[coverage map](soundness-invariants.md#adversarial-follow-up-on-2026-12-01)
records the bounded test results and remaining gaps. A fresh preflight reached
the same missing maintenance-checkout checksum file and returned
`not_ready` / exit 2. No source/vendor guard was bypassed, and no new guarded
proof timing or RSS measurement is claimed. The
[review source manifest](../reports/measurements/2026-12-01-security-review-sources.json)
also pins the complete application/test inputs for reviewer handoff.

## Interpret proof and payment results

The test verifies the proof, its exact 8,736-byte length, valid and invalid
batches, wrong public inputs/order, empty inputs, modified bytes and truncated
proof rejection before comparing the historical deterministic digest.
`two_action_semantic_checks=passed` appears only after those checks complete.

The runner reports `passed` only when exactly one test ran, its normal result
succeeded, both VK/proof candidate digests were present, and the semantic marker
was observed. A nonzero test exit after semantic completion still returns 1
and reports `semantic_checks_passed_but_test_failed`. Zero tests, incomplete
logs and historical pin mismatches cannot count as success.

Validate the separate payment proof and branch binding with:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p protocol --lib --locked --offline builder::tests::payment_is_padded_to_two_actions_and_fully_verifies -- --exact --nocapture --test-threads=1
```

This is a separate production proof. The guarded runner's memory cap and timeout
do not apply to a direct Cargo command; provision and supervise it separately.
`payment_semantic_checks=passed` precedes the historical transaction pin
assertion, and a failed pin remains a failed test. The restored VK, proof and
payment expectations must match verified results; synthetic fixtures or
MockProver alone cannot justify changing them.

The restoration validation and remaining limits are recorded in the
[Pallas ownership report](../reports/pallas-ownership-restoration.md).
