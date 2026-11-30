# ML-KEM / Poseidon key-generation research

Status: isolated performance experiment, started November 29, 2026. It is not
an approved KEM suite, a post-quantum security claim, or a production feature.
The application does not depend on this nested workspace.

This experiment measures native K-PKE key generation and proves component
relations in Halo2, including a 39-proof chain for one bounded candidate
`seed -> encapsulation key` relation. The candidate replaces SHA3/SHAKE with
the experimental Poseidon construction below. Its matrix samplers have a
768-byte successful-trace bound, and the separately linked proofs expose
secret-derived intermediates. An expansion-only measurement still excludes
sampling, NTT, matrix multiplication and key encoding; it must not be
presented as a complete-keygen proof result. The active Kryptos action circuit
remains the Pallas K12 relation.

## Native comparison

All three paths reuse the repository's vendored ML-KEM polynomial arithmetic,
sampling, compression and encoding source files directly through Rust `#[path]`
modules. These files are read-only inputs; no vendor source is copied or patched.

| Path | Matrix XOF | Secret/noise PRF | Keygen seed expansion G |
| --- | --- | --- | --- |
| `standard` | SHAKE128 | SHAKE256 | SHA3-512 |
| `poseidon-expand` | Counter-based Poseidon expansion below | Same expansion, separate domain | SHA3-512 |
| `poseidon-keygen` | Counter-based Poseidon expansion below | Same expansion, separate domain | Same expansion, separate domain |

The measurement is `K-PKE.KeyGen(d)`: it produces the 1,184-byte encapsulation key
and 1,152-byte PKE decryption key. It does not include the complete ML-KEM key
wrapper's public-key hash, implicit-rejection secret, or encapsulation/decapsulation.
In particular, these paths do not replace or test `J`, and they must not be used
as complete alternative KEM implementations.

The standard path is compared byte for byte with independent calls to the
existing `ml_kem::MlKem768::generate_deterministic` API. Candidate PKE
encryption/decryption checks exercise the unchanged arithmetic and samplers;
they do not establish KEM CCA security. Existing application ACVP vectors and
compatibility pins are retained.

The native adapter includes diagnostic counters and allocation of encoded
outputs. Matrix-byte counters include the unchanged sampler's 96-byte prefetch,
not only the minimum bytes needed for accepted coefficients. Every 16-byte
Poseidon block initializes a fresh existing `Hash`, including its round-constant
allocation. Native timings therefore describe this initial implementation,
not an optimized sponge or the application's complete key-generation API.

## Shared-prefix continuation

The follow-up adds two native-only variants that cache the state after absorbing
the suite tag, role, and both seed limbs. Since these four words are constant
for all counters in one stream, each subsequent block absorbs only its nonce
and counter before the final permutation. The original `poseidon-expand` and
`poseidon-keygen` paths remain available as reference controls. The shared
variants must produce byte-identical matrix, noise, and candidate `G` streams;
tests compare complete generated keys as well as independently recomputed
counter hashes across seed boundaries and roles. This changes only the
implementation strategy for the same version-1 counter construction. It does
not reduce the three permutations per output block, alter the security
caveats, or prove any lattice operation in-circuit.

The follow-up runner includes all five paths in its rotated three-repetition
native comparison. Its report is separate from the initial baseline and keeps
the same prepared seeds, warm-ups, resource guards, and source-integrity
checks. A speedup here measures prefix/state setup reuse on this host; it does
not by itself make the expansion faster than SHAKE or justify a KEM
replacement.

## Bounded SampleNTT trace continuation

The next trace stage fixes one matrix-polynomial stream at 256 three-byte
groups (768 bytes, 48 Poseidon blocks), yielding at most 512 12-bit candidates.
Each group decodes `d1` then `d2`; candidates below 3329 are accepted in that
order, and the first 256 accepted values are compared with the vendored
unbounded `SampleNTT` implementation. A trace that supplies fewer than 256
values returns an explicit exhaustion error. This fixes circuit shape but
introduces a bounded domain; the relation only covers traces that satisfy the
budget. The Halo2 decoder constrains trace bytes, candidate decoding, exact
acceptance flags, and ordered first-256 selection. It links to Poseidon
expansion through shared public limbs.

The runner's `sample-ntt-trace` stage scans all nine matrix coordinates for
deterministic synthetic seeds and records the acceptance histogram and byte
offset of the 256th accepted value. Any IID-uniform binomial exhaustion bound
would be only a model estimate: the candidate low-byte Poseidon stream has not
been shown independent or uniform, so no such bound is claimed for this
construction.

`sample-ntt-decode-layout` measures the Halo2 decoder relation: byte
reconstruction, candidate nibble wiring, exact `< 3329` flags, successful
budget handling, and ordered first-256 compaction. Linked mode binds the
decoder's 768 private bytes to 96 public 64-bit limbs from an expansion proof.
`ExpansionCircuit::new_seed_bound` additionally exposes its 32-byte seed as
four public 64-bit limbs, allowing verifier-level composition with a preceding
proof that derived that seed.

### First seed-to-matrix proof chain

The `keygen_matrix_stage` test chains three relations with `MockProver` for one
synthetic ML-KEM-768 fixture and matrix coordinate `(0, 0)`:

1. Candidate key-generation `G(d || 3)` proves the private input seed to public
   `rho || sigma` limbs.
2. A seed-bound matrix expansion uses those exact public `rho` limbs and proves
   the 768-byte stream for `(0, 0)`.
3. The linked decoder proves the stream's first 256 accepted SampleNTT values;
   the test also compares them with the unchanged vendored sampler.

The same seed-binding interface can be used for the `sigma`-derived PRF
streams. A second chain in `keygen_matrix_stage` proves candidate
`G(d || 3) -> sigma`, one eta-2 PRF expansion with keygen nonce zero, and that
stream's CBD polynomial against the vendored sampler. `CbdCircuit` binds 128
PRF bytes to their 16 shared limbs, decodes low then high nibble, and restricts
each result to the canonical ML-KEM coefficient set `{0, 1, 2, 3327, 3328}`.
The tests cover every nibble value and reject altered limbs, bytes, outputs,
reversed nibble order, and a coefficient shifted by the modulus.

The CBD layout has 1,424 rows at K=12, nine advice columns, no lookups, degree
six, and 272 public instances (16 input limbs plus 256 coefficients).
`CircuitCost` estimates 2,688 proof bytes; that layout estimate is separate from
the real-proof results produced by `cbd-proof-chain` and `keygen-proof-chain`.
Reproduce its layout with:

```sh
cargo run --release --locked --offline \
  --manifest-path scripts/benchmarks/mlkem-poseidon/Cargo.toml -- cbd-layout
```
The resource runner can retain the layout result, source hashes and process
usage in a new JSON record:

```sh
python3 scripts/benchmarks/mlkem-poseidon/run.py \
  --output /tmp/kryptos-mlkem-poseidon-cbd.json --cbd-only
```

These are sequences of separately verified component relations, not one
combined or hiding `seed -> ek` proof. The matrix path covers one polynomial;
the noise path covers one of six eta-2 keygen polynomials. Those initial
one-polynomial tests exclude NTT of the noise vectors, matrix-vector
multiplication, modular accumulation and U12 public-key encoding; the
all-polynomial continuation below now covers those operations as separately
linked components. Public limbs reveal the corresponding synthetic
intermediate values; this is an engineering prototype, not a private-key
proof system.

## All-polynomial arithmetic continuation

The bounded candidate keygen composition now covers **all nine matrix
polynomials and all six eta-2 noise polynomials**, followed by their six forward
NTTs, the complete `t_hat = A_hat * s_hat + e_hat` operation, and canonical U12
public-key encoding with the same G-derived `rho` suffix. Matrix entry `(row,
column)` uses the vendor's exact `XOF(rho, column, row)` ordering. Noise PRF
nonces are zero through five (eta two is included in the expansion domain).
The assembled 1,184-byte key must match the unchanged vendored candidate K-PKE
key-generation path byte for byte.

`keygen-chain-check` verifies **39 component relations with MockProver**:
one candidate G, nine expansion/sampler pairs, six PRF/CBD/NTT triples, one
matrix-vector-plus-error relation, and one encoding relation. Every edge uses
exact public-instance equality: G-derived seeds, expansion limbs, sampled
coefficients, NTT results, matrix-vector operands, encoded coefficients, and
rho limbs. A host assertion that two private seeds matched is insufficient.

The NTT relation constrains all seven layers and 896 butterflies. Twiddles are
fixed powers of 17 in bit-reversed order; copy constraints connect stages.
Canonical coefficients and bounded nonnegative modular quotients rule out
modulus aliases and arithmetic wrap in the proving field. The matrix-vector
relation uses the fixed ML-KEM base-case gamma schedule, canonical operands
and outputs, and 25-bit quotients. Its largest unreduced integer expression is
below `2^37`, far below the Pallas field modulus. The encoding relation binds
all 768 canonical coefficients to their 1,152 little-endian U12 bytes and all
32 rho bytes to four shared 64-bit limbs.

`lattice-proof-chain` generates and verifies **eight real arithmetic-tail
proofs**: six NTT proofs using one witness-independent verification key, a
full matrix-vector-plus-error proof, and an encoding proof. It checks all
eight cross-component links, and each real verifier must reject changed
public inputs and outputs. This command starts from public matrix/noise
polynomials and rho. It does **not** generate real proofs of G, the nine
matrix expansions/samplers, or six PRF/CBD pairs. The separate
`keygen-chain-check` command uses MockProver. The real prefix continuation is
provided by `keygen-proof-chain`, described below.

Reproduce the complete mock composition and layout measurements, optionally
including the eight real arithmetic-tail proofs:

```sh
python3 scripts/benchmarks/mlkem-poseidon/run.py \
  --keygen-arithmetic --lattice-proof --timeout 600 \
  --output /tmp/kryptos-mlkem-poseidon-arithmetic.json
```

The recorded November 29 continuation completed all eight real proofs and
rejected changed public inputs/outputs. NTT proofs are 4,096 bytes each;
the matrix-vector proof is 5,632 bytes and encoding is 4,320 bytes. Arithmetic
tail measurement (including parameters and keys) took 34.132 seconds with
120.891 MiB process peak RSS on the recorded host. The separate 39-component
mock check took 47.031 seconds with 219.910 MiB peak RSS. See the
[measurement record](../../../docs/reports/measurements/2026-11-29-mlkem-poseidon-keygen-arithmetic.json).

Omit `--lattice-proof` to check only the full mock composition and layouts.
The successful-trace matrix domain remains bounded to 768 bytes per entry.
All these separate relations expose synthetic secret-derived intermediates;
this is not a hiding proof system, a complete alternative KEM, or authorization
to replace production ML-KEM. Production files and dependencies are untouched.

## All-polynomial real proof continuation

`keygen-proof-chain` generates and verifies **39 real component proofs** for
the public synthetic fixture seed `[0x42; 32]`: one candidate G, nine matrix
expansion/SampleNTT pairs, six noise PRF/CBD/NTT triples, one complete
matrix-vector-plus-error relation, and one canonical public-key encoding
relation. The final 1,184-byte public key is compared byte for byte with the
unchanged native candidate K-PKE key-generation path. This is the Poseidon
candidate, not standard ML-KEM key generation.

The composition verifier consumes component proofs and their public instances,
checks their expected shapes and every cross-component link, and verifies
them against trusted circuit keys. Each matrix coordinate and noise nonce has
its own expansion key: suite, role, nonce and counter schedule are fixed in
the circuit, so keys cannot be reused across different expansion domains.
Witness-independent sampler, CBD and NTT keys can be shared across the
corresponding polynomials. The real-proof checks cover substitutions from a
different seed, swapped nonces or matrix coordinates, and altered links.

The recorded fixture run verified all 39 real proofs and 53 intercomponent
links, matched the native candidate key, and passed every rejection check.
Its [validation record](../../../docs/reports/measurements/2026-11-29-mlkem-poseidon-keygen-proof-chain.json)
retains per-component proof data and timings, resource usage and successful
source/production-file integrity checks. The ordinary release test suite
passed 53 active tests, with two expensive tests ignored; the full real-proof
path was executed separately by the guarded runner.

Run the full real chain with the existing timeout, memory and source-integrity
guards:

```sh
python3 scripts/benchmarks/mlkem-poseidon/run.py \
  --keygen-proof --timeout 1800 \
  --output /tmp/kryptos-mlkem-poseidon-keygen-proofs.json
```

`--keygen-proof` runs only the 39-proof chain and cannot be combined with the
other stage flags. The JSON report retains per-process resource usage and the
chain result; expansion-only and arithmetic-tail measurements retain their
original scopes. `total_component_proof_bytes` sums only proof transcripts;
it excludes public-instance payloads, parameters and verification keys. Passing
this fixture establishes the bounded public-
intermediate milestone only. It does not hide `sigma`, noise polynomials or
other intermediates, extend the 768-byte matrix sampling budget, establish a
complete KEM relation, or authorize production integration. Hiding intermediate
witnesses, resolving sampler continuation, and a subsequent security review
remain separate work.

## Experimental byte expansion, version 1

This first experiment deliberately uses the existing constant-length Poseidon
hash and its existing Halo2 gadget. It is a counter construction, **not a new
implementation of the SHAKE sponge**, and is not asserted optimal.

For a 32-byte seed `s`, role `r`, nonce `n`, and counter `c`, compute:

```text
block_field = Poseidon_P128Pow5T3_ConstantLength6(
    0x4b505f4b454d5f31,
    r,
    LE128(s[0..16]),
    LE128(s[16..32]),
    n,
    c,
)
block_bytes = canonical_little_endian(block_field)[0..16]
stream = block_bytes(c=0) || block_bytes(c=1) || ...
```

The field is the Pasta Pallas base field. Width is 3, rate is 2; the existing
`P128Pow5T3` implementation supplies the constants, 8 full rounds and 56 partial
rounds. `ConstantLength<6>` supplies its existing capacity/length convention.
The explicit suite tag separates this experiment from production commitment
and nullifier domains. Each block invokes three Poseidon permutations.

| Role | Value | Nonce | Output requested |
| --- | --- | --- | --- |
| Matrix XOF | 1 | `i + (j << 8)` | Streaming, as requested by unchanged `SampleNTT` |
| Noise PRF | 2 | `b + (eta << 8)` | `64 * eta` bytes |
| Candidate keygen G | 3 | ML-KEM dimension `k` | 64 bytes, split into `rho` and `sigma` |

The two 128-bit seed limbs are injective encodings, with no reduction of the
256-bit seed modulo the field. Counters start at zero. Output length is not
absorbed, so sequential reads, one-shot reads and shorter prefixes agree.
All extraction work is fixed for a requested length. The matrix sampler's
existing rejection behavior is unchanged.

Taking 16 low bytes avoids treating a canonical 32-byte field encoding as a
uniform 32-byte string. It does **not** make the stream exactly uniform or prove
PRF/XOF security. Even a uniform field element has a small low-bit bias; actual
Poseidon security and correlations require separate analysis. This prototype's
128-bit parameter set is not a justification for claiming ML-KEM-768's security
category, nor a specified quantum security level. No production adoption is
authorized by passing these tests.

## Constrained expansion

The expansion circuit uses private seed material, fixed role/nonce and sequential
counters. Public output is two 64-bit little-endian limbs per 16-byte output
block. Range checks and canonical field decomposition bind these public limbs
to the actual Poseidon output. The less-than-field-modulus check is essential:
modular recomposition alone could admit a different integer representative and
therefore different output bytes.

The default workload is one eta-2 PRF: 128 output bytes, eight counter blocks.
An additional simple boolean Keccak circuit constrains the standard SHAKE256
PRF for the same private 32-byte seed, nonce zero and 128 output bytes. It uses
the same sixteen 64-bit public output limbs. This is an explicit arithmetic
baseline, not a claim to be the fastest available Keccak gadget. Comparisons
with it are backend- and implementation-specific.
Native ML-KEM-768 keygen uses six PRF invocations plus nine matrix streams;
neither multiplying this microbenchmark's time by six nor extrapolating its
rows constitutes a measured complete-keygen proof.

## Reproduce

From the repository root, with the existing offline vendor configuration:

```sh
CARGO_BUILD_JOBS=2 cargo test --release --locked --offline \
  --manifest-path scripts/benchmarks/mlkem-poseidon/Cargo.toml

python3 scripts/benchmarks/mlkem-poseidon/run.py \
  --output /tmp/kryptos-mlkem-poseidon-results.json \
  --iterations 64 --repeats 3 --threads 2 --timeout 600 --proof --shake-baseline
```

Use a new report path for every run. The runner records the source and manifest
hashes, compiler, CPU, Rust flags/configuration, per-process peak RSS, wall time
and child CPU time. Builds are excluded from runtime/RSS measurements. Native
measurements use identical prepared synthetic seeds and four warm-up keygens
per path; the default three repetitions rotate the backend order. These are
local implementation measurements, not a controlled statistical performance
claim. The native-process RSS covers all configured paths together. Layout and
trace and proof commands are separate child processes. Proof generation runs with a
default 4 GiB address-space limit, 180-second wall timeout and 180-second CPU
time limit. The report preserves
failures and resource limits rather than substituting estimated successes.

The pinned Halo2 `CircuitCost` includes the lookup-only query set `[-1, 0]`
even when there are no lookups (`halo2_proofs/src/dev/cost.rs:305-307`). That set
is unused by these two circuits, so its raw proof-size estimate includes one
extra 32-byte scalar. The harness retains the raw estimate, records actual
proof bytes and this explicit overhead, and checks that exact relationship.
No vendor source is patched. `--proofs-only --proof --shake-baseline` can resume
the proof stages without repeating completed native measurements.
`--shake-proof-only` together with those flags resumes just a failed SHAKE
proof. The recorded K17 baseline exceeded the default 180-second CPU guard
during parameter construction; its resumed run uses a 600-second CPU/wall guard.
`--trace-only` records just the bounded native trace distribution and the
fixed-trace decoder circuit layout.

The runner verifies hashes of protected production files before and after the
measurements. Its report records whether they stayed unchanged. Unrelated
working-tree changes are not staged, committed, or modified.

## Limits and next decisions

1. A full keygen proof still needs all CBD polynomials, NTT of the noise
   vectors, bounded modular arithmetic for the matrix-vector product, canonical
   public-key encoding and all intermediate seeds bound into one relation.
2. Public matrix generation may be moved out of a circuit only if verification
   independently derives and binds the matrix from the public `rho`; an
   unchecked matrix witness does not prove deterministic keygen.
3. A full experimental KEM would additionally need specified H/G/J semantics,
   constant-time decapsulation and implicit rejection, and independent security
   review. None of those claims follows from native PKE round trips.
4. A future optimized sponge or Poseidon2 implementation must receive a separate
   suite/domain, vectors, matching circuit and measured comparison. The current
   counter construction is only the first reproducible cost baseline.
5. Any eventual application integration needs explicit algorithm identifiers
   and address/recovery versioning. This experiment changes none of them and
   does not touch the separate Rustls/AWS-LC TLS implementation.

References: NIST FIPS 203, section 4.1 and key-generation algorithms;
Grassi et al., *Poseidon: A New Hash Function for Zero-Knowledge Proof Systems*,
USENIX Security 2021; Grassi et al., *Poseidon2: A Faster Version of the Poseidon
Hash Function*, ePrint 2023/323. Those sources motivate this experiment; they do
not establish security of this counter-based construction.
