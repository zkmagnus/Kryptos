# Packed ek-only ownership validation

> Historical report: the ek-only relation described here has been replaced by
> the restored K12 Pallas ownership relation. See the
> [restoration report](pallas-ownership-restoration.md) for current validation.

Validation date: 2026-11-27. This continuation changes tests and documentation;
the production constraint configuration and layout remain frozen.

## Changes

- Added three packing regressions for 48/49 input variables, 8/9 instructions,
  fixed-parameter batching, cross-batch dependencies and padded rows.
- Changed the malicious-action test helper to require successful synthesis
  before checking constraint rejection. Synthesis errors now fail the test.
- Strengthened the ML-KEM ACVP `tcId 26` test with a full `MockProver` check of
  all 1,184 encapsulation-key bytes through the instance column.

## Completed checks

| Check | Result |
| --- | --- |
| Valid non-dummy action, complete MockProver check | Passed; 83.96 s |
| Layout and all four calculated proof-size constants | Passed; 3.79 s |
| Focused derivation and ownership suite | 29 passed, 0 failed, 1 ignored; 746.72 s |
| Strengthened ACVP test, standalone constraint check | Passed; 46.20 s |
| Circuit library and test Clippy | Exit 0; warnings remain |
| Scoped Rust formatting and whitespace checks | Passed |

The focused suite covers nine arithmetic tests, eight hash tests, seven enabled
ML-KEM tests, and five action tests: dummy spend, foreign `ak`, foreign
recipient, wrong nullifier key, and wrong spending root. The separate
`full_keygen_mock_prover_matches_native` case remains ignored. The strengthened
ACVP test was compiled and rerun separately after the suite binary was built.
Its observed peak RSS was 2,128,188 KiB (about 2.03 GiB); this is MockProver
memory, not real-proof memory or a dedicated performance benchmark.

MockProver validation used `/tmp/kryptos-fastmock-test.sh`. The temporary Halo2
copy differs from `../dependency/registry/halo2_proofs` only in `src/dev.rs`:
region-cell membership diagnostics use a cached `HashSet`. Original cell
vectors and checked predicates remain intact. The wrapper restores
`Cargo.lock`; no vendored source changes are required by these test additions.

The focused invocation was:

```sh
/tmp/kryptos-fastmock-test.sh test -p circuit --lib --offline -- --nocapture --test-threads=1 gadgets::derivation:: action::tests::dummy_spend_accepts_any_anchor spend_authority action::tests::foreign_recipient_is_rejected
```

The positive action test is named
`action::tests::valid_spend_satisfies_the_circuit`; the earlier
`action::tests::valid_action` filter matches no current test.

## Frozen layout

Measured configuration: `K = 18`, degree 9, 48 advice columns, 32 fixed columns,
one instance column, 52 permutation columns and 41 lookup arguments. Five
derivation lookups are shared per lane: eight lanes therefore contribute 40
lookups, with one additional ECC lookup. The maximum assigned row count is
242,540. The ML-KEM-only tape has 235,168 packed rows and 3,290,224 nodes.

Calculated proof lengths remain 34,720, 64,992, 125,536 and 246,624 bytes for
2, 4, 8 and 16 actions, excluding the `RHA2` envelope marker. These were checked
against `CircuitCost`; real proof sizes were not remeasured in this continuation.

## Outstanding proof validation and pins

Verifying-key generation succeeded. `proof::tests::verifying_key_is_pinned`
failed at its historical expected digest after 302.67 s. The newly derived
digest is:

```text
2985f415169fe15c60cd94b69b971639eea525f95ffb55029770ff3dc25e3685
```

The expected VK digest in `crates/circuit/src/proof.rs`, deterministic proof
digest in `crates/circuit/tests/prove.rs`, and payment transaction digest in
`crates/protocol/src/builder.rs` have not been refreshed. This is not a green
full-workspace test result.

A real two-action proof was not launched. Source inspection of the vendored
prover estimates about 48 GiB of retained polynomial buffers at this layout,
before temporary allocations and allocator overhead. The extended domain has
`2^21` field elements: a base polynomial occupies 8 MiB and an extended
polynomial 64 MiB. Advice and evaluator copies alone require about 14.25 GiB;
key, lookup and permutation buffers raise the retained total substantially.
This is a static estimate, not an observed memory failure. Available RAM plus
swap on the validation machine was below even the advice-only estimate.

The remaining step is real proof generation and verification on a sufficiently
resourced runner, followed by deliberate VK/proof pin updates, completion of
the proof's rejection and batch checks, refresh of the validated protocol
payment vector, and broader workspace testing. Larger action classes retain
more instances and need their own resource measurements.

## Backend storage follow-up

The [borrowed-evaluator validation](halo2-borrowed-evaluator-validation.md) records
subsequent isolated backend tests, byte-identical real synthetic proofs and
K13 memory measurements. It leaves the production relation and the outstanding
K18 proof/pin validation above unchanged; its synthetic RSS is not a production
memory measurement.
