# Halo2 evaluator buffer validation

This standalone harness compares the pinned Halo2 backend with the application's
borrowed-evaluator overlay, using public synthetic fixtures. It checks real proof
generation and verification without running the production Pallas ownership
circuit. The current production relation uses K12; its historical VK, proof and
payment pins were reproduced separately during the
[Pallas ownership restoration](../../../docs/reports/pallas-ownership-restoration.md).

## Reproduce the comparison

Run from the Kryptos repository root with the pinned sibling dependency checkout
available. Python 3.11+, Git, and the project's Rust toolchain are required. The
resource runner supports Linux and macOS; only Linux has been exercised here.

```sh
python3 -B scripts/benchmarks/halo2-buffer-validation/run.py --work-dir /tmp/kryptos-halo2-validation --threads 4 --stress-k 13 --repeats 2
```

Choose a new work directory for each invocation. The runner verifies the
dependency revision, overlay metadata, and complete Halo2 vendor file checksums.
It accepts either the exact baseline or exact installed overlay, constructs both
versions in isolated Git trees, and builds two isolated harness copies offline.
Only these temporary copies' lockfiles change to select their local Halo2 path.
The application lockfile, pin, source, and sibling dependency checkout are read
only. No dependency setup against the real checkout is necessary for this test.

Each build has its own `build-BACKEND.log`. Proof logs, artifact directories and
`results.json` sit beside the build logs. Results record the toolchain, platform,
dependency revision, source/patch hashes, thread count, per-process peak RSS and
elapsed/user/system times. Builds and proof processes run serially, and measured
resources exclude compilation. Alternating the backend order on repeated stress
runs reduces a fixed ordering bias; a small number of runs is still only a local
observation. A failed comparison leaves the report marked incomplete.

The default stress domain is K13. The runner permits K5 through K14 to keep this
synthetic check bounded. The stress shape is retained from the withdrawn K18
ek-only experiment; its larger columns and lookups are not the current
production layout. Each backend still retains multiple full-domain buffers.

## Fixtures and rejection checks

- `basic`: 8 advice columns, one lookup, degree 9. Creates one-, two- and
  three-instance proofs with the same proving key, then replays the first proof
  with the same random seed and requires identical bytes. Includes invalid
  lookup-witness rejection.
- `stress`: 48 advice columns, 32 fixed columns, one instance column, 52
  permutation columns and 41 lookups, degree 9. Creates a two-instance proof.
  Polynomial counts and degree match the historical K18 ek-only experiment,
  not the restored production K12 circuit. The witness occupies only a few rows
  and is synthetic. This fixture is retained unchanged for backend comparisons.

Both modes exercise advice/fixed/instance values and cosets, nonzero rotations
in both directions, copy permutations across regions, constant columns, and
lookup/permutation boundary polynomials. They check valid fixtures with
MockProver, verify each real proof and valid batches, and reject mixed invalid
batches, wrong public output/input, reordered instances, modified proof bytes
and truncated proofs.

The comparison requires byte-for-byte identical layout, pinned verifying key,
manifest, and proof artifacts. It validates every manifest record, digest,
length and expected filename before comparing. The completion marker is emitted
only after all checks pass, and the Rust harness rejects an existing nonempty
output directory before generating artifacts.

To recheck a pair of artifact directories independently:

```sh
python3 -B scripts/benchmarks/halo2-buffer-validation/compare.py /tmp/kryptos-halo2-validation/baseline-basic-k9-0 /tmp/kryptos-halo2-validation/optimized-basic-k9-0
```

## Scope

The fixtures exercise the changed backend storage paths, including full-domain
polynomial allocation, rather than production witness construction. Their proof
digests, proof lengths and timings do not replace the action circuit's pinned
vectors or real production proof validation. Historical K18 memory findings
apply to the reverted experiment and must not be used as the current K12 memory
requirement. The backend verifier and protocol are unchanged. See the [validation report](../../../docs/reports/halo2-borrowed-evaluator-validation.md)
for measured results and remaining limits.
