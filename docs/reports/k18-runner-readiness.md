# Production K18 runner readiness

> Historical report: the ek-only relation described here has been replaced by
> the restored K12 Pallas ownership relation. See the
> [restoration report](pallas-ownership-restoration.md) for current validation.

Audit date: 2026-11-27. This continues the
[borrowed-evaluator validation](halo2-borrowed-evaluator-validation.md).
The current machine does **not** have enough memory for a real two-action K18
proof, so no proving key or production proof was launched during the preflight.

## Source-derived retained buffer count

For the frozen production relation, K=18 and degree=9 give a base domain of
2^18 field elements and an extended domain of 2^21. A field element occupies
32 bytes: one base polynomial is 8 MiB and one extended polynomial is 64 MiB.
There are 48 advice, 32 fixed, one instance and 52 permutation columns, with
41 lookups per action. This count uses two actions and the installed borrowed
evaluator; borrowed references add no owned polynomial buffers.

| Owned storage | Base polynomials | Extended polynomials | GiB |
| --- | ---: | ---: | ---: |
| Proving key: fixed/permutation representations and boundaries | 168 | 87 | 6.750000 |
| Advice for two actions | 192 | 96 | 7.500000 |
| Instance columns for two actions | 4 | 2 | 0.156250 |
| 82 lookups: six permuted base arrays, product coefficients, three cosets | 574 | 246 | 19.859375 |
| Permutation products: eight sets per action | 16 | 16 | 1.125000 |
| Vanishing random polynomial | 1 | 0 | 0.007813 |
| Subtotal before permutation construction | **955** | **447** | **35.398438** |
| Additional permutation coefficient clones during construction | 16 | 0 | 0.125000 |
| Retained payload at the audited construction phase | **971** | **447** | **35.523438** |

The clone row remains live because the returned permutation expression iterator
still owns the original sets while `Constructed` holds cloned coefficients.
This phase precedes lookup construction, which later releases four base arrays
per lookup. The count therefore does not assume that arrays from different
phases coexist when they actually do not.

Relevant Halo2 source locations, under `../dependency/registry/halo2_proofs/src/`:

- `plonk.rs`, `ProvingKey`: fixed representations and boundary arrays.
- `plonk/permutation.rs`, `ProvingKey`: permutation representations.
- `plonk/prover.rs`, `InstanceSingle`/`AdviceSingle` and commitment/construct
  sequencing: retained per-action data and phase ordering.
- `plonk/lookup/prover.rs`, `Permuted`/`Committed` and `commit_product`: six
  base permuted arrays, a base product polynomial and three owned cosets.
- `plonk/permutation/prover.rs`, `construct`: cloned coefficients and the
  lazy expression iterator retaining originals.

This is a **lower bound on owned field-element buffers**, not a measured peak
RSS or an upper bound. Parameters, cloned VK parameters, witness tape/cells,
AST nodes, allocator overhead, FFT/MSM and evaluator temporaries are excluded.
Key generation also allocates permutation mapping/auxiliary/size arrays; on a
64-bit host those three arrays account for roughly 520 MiB at this shape.
Reducing Rayon threads does not remove the retained polynomial storage.

## Local readiness decision

The [recorded preflight](measurements/2026-11-27-k18-preflight.json) reports the
host's physical total/available RAM, swap, visible cgroup limits, source hashes
and policy budget. Physical RAM totals approximately 15.46 GiB. Even total
physical RAM plus total swap is below the 35.52 GiB retained lower bound.

The guarded `--run` invocation exited with status 2 and wrote only its readiness
report; compilation and proof execution were skipped. Default policy requires
48 GiB available physical/cgroup memory: a 46 GiB process address-space budget
and a separate 2 GiB reserve. The lower-bound-plus-margin rule requires at least
45 GiB for an explicitly selected process budget. Neither policy is a measured
proof-memory guarantee. A dedicated 64 GiB RAM Linux runner is a reasonable
starting point for the first observed production measurement.

## Validation workflow changes

The production proof test now completes all batch/rejection checks before its
existing deterministic proof pin assertion. Truncated-proof rejection was added.
The payment test likewise performs its wrong-branch check before its existing
transaction pin assertion. Both print explicit semantic-completion markers, and
all pin values remain unchanged.

Both test executables compiled successfully offline with the lockfile enforced:

```sh
CARGO_BUILD_JOBS=2 cargo test -p circuit --test prove --locked --offline --no-run
CARGO_BUILD_JOBS=2 cargo test -p protocol --lib --locked --offline --no-run
```

These builds do not demonstrate production proof success. The guarded runner's
success path is tested with lightweight child fixtures; no K18 execution is
needed to test its parsing, process controls or refusal on insufficient memory.

The repository helper suite passed 74 tests, including 28 production-preflight
tests. Workspace all-targets checking, Rust formatting, whitespace checks, seed
vectors and the Tor source-policy guard also passed. These checks do not execute
a production K18 proof.

Use the [production validation procedure](../development/production-proof-validation.md)
on the selected runner. VK/proof/payment pin refreshes and the broader workspace
suite remain pending actual production proof evidence and adequate capacity for
each action class.
