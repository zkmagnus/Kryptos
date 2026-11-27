# Halo2 borrowed-evaluator validation

Validation date: 2026-11-27. This continues the
[packed ek-only ownership validation](ek-only-ownership-validation.md) by testing
a backend storage optimization. It does not refresh the production action
circuit's verifying-key, proof, or payment transaction pins.

Scope update: the measurements below use unchanged synthetic fixtures; the
stress shape mirrors the historical ek-only K18 experiment. No production K18
proof was measured. The current production relation has returned to Pallas
ownership at K12; separate restoration runs
reproduced its historical VK, proof and payment pins. See the
[Pallas ownership restoration](pallas-ownership-restoration.md). The synthetic
measurements and their recorded source hashes are retained as observed.

## Backend and setup changes

The application overlay replaces evaluator-owned copies of retained advice,
fixed, instance, permutation and boundary polynomials with immutable borrows.
Newly constructed polynomials remain owned. Evaluation arithmetic, transcript
operations, RNG order and verifier code are unchanged.

The reviewed overlay is checked into `patches/`, including its vendor checksum
update and complete before/after SHA-256 metadata. Two errors in its regression
tests were corrected: generic scalar multiplication now names the scalar
`Mul` implementation explicitly, and the coefficient-basis test chooses a
domain with room for both linear coefficients in an evaluation chunk. The
original regression failed to compile; correcting only the multiplication
exposed an unchanged upstream chunk-size-one coefficient edge case. These
corrections do not change production evaluator code.

Dependency setup now applies the patch to an isolated scratch Git tree and
checks all output hashes before writing the installed source. Incorrect output
metadata therefore fails without modifying the checkout. The proof harness
rejects stale output directories, and its comparator checks complete manifests,
exact artifact sets, hashes, lengths and deterministic replay before comparing.

## Reproduction and provenance

Run the [offline differential harness](../../scripts/benchmarks/halo2-buffer-validation/README.md)
from the repository root:

```sh
python3 -B scripts/benchmarks/halo2-buffer-validation/run.py --work-dir /tmp/kryptos-halo2-validation-20261127-final --threads 4 --stress-k 13 --repeats 2
```

Use a new directory when repeating the command. This run used Rust 1.100.0,
Linux x86_64, the harness's optimized dev profile, four Rayon threads, and
dependency revision `3cb61b525a13976c19540ae2df00c54ab0933258`. Two isolated
backends were built offline from checksum-verified sources. Build resources
are excluded from proof measurements. Each proof process ran serially, with
the stress backend order reversed for the second pair.

The overlay SHA-256 is
`e8bdcfbfaa4e69fb48531412bfbbba1fed3db13da415ec1826a00e895cc42fbc`.
The harness source SHA-256 is
`c831b1573f2b987ce742fa42a33b246c6174205966535f8ba2de19339c6045f4`.
The [raw result](measurements/2026-11-27-halo2-borrowed-evaluator.json) retains
resource data, platform/toolchain details, source hashes and artifact manifests.

## Real synthetic proof checks

All baseline and optimized layout descriptions, pinned verifying keys,
manifests and proof bytes matched exactly:

| Fixture | Instances per proof | Proof bytes | Result |
| --- | --- | --- | --- |
| Basic, K9 | 1 | 2,752 | Identical, including deterministic PK replay |
| Basic, K9 | 2 | 3,840 | Identical |
| Basic, K9 | 3 | 4,928 | Identical |
| Stress, K13, both pairs | 2 | 33,408 | Identical |

Each backend checked the valid fixtures with MockProver, verified individual
proofs and valid batches, and rejected mixed invalid batches, wrong public
output/input, reordered instances, changed proof bytes and truncated proofs.
Basic mode also rejected an invalid lookup witness. These checks all completed
before the harness wrote its completion manifest.

The stress fixture has degree 9, 48 advice columns, 32 fixed columns, one
instance column, 52 permutation columns and 41 lookup arguments. These match
the former K18 ek-only action circuit's column/lookup counts and degree, not the
restored production K12 circuit. The fixture uses a short synthetic witness
and K13 domain; its Rust source is unchanged for reproducible backend comparisons.

## Synthetic memory measurements

Peak RSS is per proof process, as reported by `wait4`, including its internal
key generation, MockProver checks and proof/rejection/batch checks.

| Stress pair | Backend | Peak RSS (KiB) | Elapsed (s) |
| --- | --- | ---: | ---: |
| 0, baseline first | Baseline | 1,602,888 | 28.488 |
| 0, baseline first | Borrowed | 1,190,036 | 29.292 |
| 1, borrowed first | Baseline | 1,603,148 | 28.831 |
| 1, borrowed first | Borrowed | 1,190,132 | 28.973 |

Mean peak RSS fell from 1,603,018 to 1,190,084 KiB, a **25.76% reduction**
(about 403 MiB). Mean elapsed time was 28.660 s baseline and 29.133 s borrowed;
these two pairs do not establish a speed improvement. The runs were local
observations on a shared host, rather than an isolated performance campaign.
Do not extrapolate their RSS directly to the historical K18 relation or to
current production K12 witness building.

## Additional validation

- All 46 repository Python helper tests passed: 27 dependency setup tests,
  12 artifact comparator tests and seven runner isolation tests. The latter
  reconstruct both backends from installed baseline and installed overlay
  states, including the actual project patch, without changing the source copy.
- All 36 isolated upstream default-feature library tests passed, including the
  five evaluator regressions. Three Rayon threads exercised the upstream
  short-final-chunk case. The unit harness uses available default dependencies
  and one equivalent `assert_matches!` to `assert!(matches!(...))` test shim;
  it does not cover every optional feature or upstream integration target.
- The stale-output guard rejected an existing completion marker before proof
  work, preserving that marker and creating no new artifacts.
- Workspace and standalone harness formatting, whitespace checks, seed vectors
  and the Tor source-policy guard passed.
- The overlay was installed into the local sibling checkout, then verified by
  `python3 -B scripts/setup_dependencies.py --check`. The application lockfile
  and dependency pin were retained. Cached Halo2 artifacts were explicitly
  invalidated before the workspace integration check.
- `CARGO_BUILD_JOBS=2 cargo check --workspace --all-targets --locked --offline`
  passed after rebuilding the installed Halo2 backend.

Linux CI now runs the Python helper tests, checks standalone harness formatting,
and runs a small K9 baseline/borrowed proof comparison. K13 resource measurements
remain explicit developer runs. The CI configuration itself has not been run
on GitHub as part of this local validation.

## Historical production validation limits

This synthetic compatibility check was not a real K18 action/ML-KEM proof and
did not establish production proof success for that experimental relation. The
VK/proof/payment pin refreshes described in the earlier ownership report were
not completed for K18. No production constraint layout, consensus encoding or
protocol pin was changed by the backend validation recorded here.

The subsequent [K18 runner audit](k18-runner-readiness.md) counted buffers for
that now-reverted relation and recorded its guarded refusal on the local host.
Its memory estimates are historical and are not current K12 requirements.

The restored production relation uses K12 Pallas ownership. Its historical VK,
proof and payment pins were subsequently reproduced by actual production tests,
as recorded separately in the [restoration report](pallas-ownership-restoration.md).
The K9/K13 synthetic artifacts in this report are backend compatibility evidence
and do not replace those production runs.
