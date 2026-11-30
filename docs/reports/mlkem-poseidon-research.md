# ML-KEM / Poseidon expansion experiment

Research date: November 29, 2026. Scope: an isolated native K-PKE key-generation
comparison, constrained 128-byte PRF expansion components, and a bounded
all-polynomial candidate keygen composition. This is not a complete hiding
key-generation proof, a complete alternative KEM, or a security review.

The executable experiment is in
[`scripts/benchmarks/mlkem-poseidon`](../../scripts/benchmarks/mlkem-poseidon/README.md).
That document defines the exact counter encoding, fields, domains, byte
extraction, verification relation and reproduction commands.

## Question

Does replacing SHAKE expansion with the existing Poseidon/Halo2 machinery
provide a useful engineering tradeoff for a future deterministic lattice-key
proof? The active production action circuit uses Pallas ownership at K12 and
does not constrain ML-KEM. Consequently none of these component results is a
measured acceleration of the active production proof.

## Implemented experiment

The native harness reuses the unchanged vendored ML-KEM lattice source through
module paths. It compares these keygen-only paths over identical prepared
synthetic seeds:

- Standard SHA3-512 G, SHAKE128 matrix expansion and SHAKE256 noise expansion.
- Poseidon matrix/noise expansion with SHA3-512 G retained.
- Poseidon matrix/noise expansion with keygen G also replaced.

The candidate uses explicitly tagged, fixed-length Poseidon counter hashes over
the Pallas base field. Two 128-bit limbs retain every seed bit. Each hash emits
the low 16 bytes of its canonical field representation. The unchanged matrix
rejection sampler and CBD noise sampler consume that stream. The extraction is
not exactly uniform, and this construction's PRF/XOF and quantum security have
not been established.

The component proof constrains seed packing, hashes, canonical decomposition
and public output. A less-than-modulus check prevents alternate integer
representations of the same field value from changing output bytes. The
standard comparator is a simple boolean Keccak-f[1600] circuit, for SHAKE256
over a 32-byte private seed plus one nonce byte and 128 output bytes. Both
proofs expose the same number of 64-bit public output limbs. This comparator
is an explicit local implementation, not an optimized-Keccak performance bound.

## Functional validation

The native baseline is compared byte for byte against the existing `ml_kem`
public API over 32 deterministic seeds. The test checks both the encapsulation
key and the PKE portion of the decapsulation key. A separate check matches the
existing NIST ACVP encapsulation ciphertext, with the standard H and G behavior.

All five measured backends exercise PKE encryption/decryption round trips for
twelve synthetic fixtures each. Candidate vectors pin the derived public keys and
expansion bytes. Additional checks cover seed limbs, purpose/nonce/counter
separation, streaming prefixes, read chunk boundaries and parallel backend
selection. These are functional checks, not evidence of CCA security or a
statistical estimate of the decryption-failure probability.

The Poseidon circuit has positive tests for boundary seeds, all expansion roles
and a full eta-2 PRF, plus negative tests for altered outputs, a foreign seed and
an integer representation equal to the correct digest plus the field modulus.

The earlier expansion/sampler release test run passed **32 active integration tests**: ten
native, five Poseidon expansion, three bounded `SampleNTT` trace, four
decoder-circuit, three SHAKE baseline, five eta-2 CBD-circuit, and two
seed-bound keygen-stage tests. One additional
Poseidon proof timing test is ignored by the normal suite; real proofs are
executed separately by the resource-measurement runner. The SHAKE tests match
the standard's output for both the common comparison fixture and an all-0xff
seed with nonce 255, and reject a modified last public output limb.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test --release --locked --offline \
  --manifest-path scripts/benchmarks/mlkem-poseidon/Cargo.toml
```

## Measurement method

The standalone crate has its own Cargo lock and offline workspace. Native input
preparation and result hashing are outside the timer. Every backend receives
four warm-up keygens. Three repetitions rotate backend order. The adapter
includes diagnostic counters and encoded-output allocations; the candidate
initializes a fresh existing Poseidon hash per 16-byte block. Its native cost
therefore includes repeated hash initialization and constant allocation.
XOF diagnostic byte counts include the sampler's unchanged 96-byte prefetch.

Proof processes measure parameter construction, proof-key generation, proof
generation and verification separately. Peak RSS is measured for the whole
child process with `wait4`; it includes parameters, keys and proof operations,
but excludes compilation. Altered public outputs must be rejected by the real
verifier. A successful run also checks actual proof length against `CircuitCost`,
accounting for its identified 32-byte overestimate for these lookup-free
circuits. The raw estimate and actual proof length are both retained.
The default guards cap address space at 4 GiB and CPU/wall time at 180 seconds
per child. These are guards, not measured resource consumption.

The JSON record contains compiler, CPU, threads, flags/configuration, source
hashes and before/after hashes for protected production files. Local machine
load, this first counter construction and the chosen arithmetic gadgets limit
how broadly its measurements can be generalized.

## Estimator correction and preserved first run

The first measurement run completed all three native repetitions and the
Poseidon layout, then stopped on a strict proof-size assertion: the produced
proof was 2,816 bytes whereas `CircuitCost` estimated 2,848 bytes. Inspection of
the pinned estimator identified its unconditional insertion of the lookup-only
`[-1, 0]` point set, which is unused by these lookup-free circuits and adds one
scalar to the estimate. The experiment now explicitly checks and records that
32-byte overhead rather than changing vendor code or disguising an estimate as
an actual result. Proof generation and verification were resumed separately;
the completed native measurements were not repeated. The original failed run
is retained as evidence, including its successful native results.

## Recorded native results

Host: Intel Core i7-8550U at 1.80 GHz, Linux x86-64, Rust 1.100.0, release
profile, repository default `-C target-cpu=native`, two Rayon threads for proofs.
Native figures below are the median of the three per-run means, with 64 timed
keygens per backend per repetition and rotated backend order. These are
instrumented K-PKE timings, not complete ML-KEM API timings.

| Native path | Mean per keygen, median across runs |
| --- | ---: |
| Standard | 0.0643 ms |
| Poseidon matrix/noise, SHA3 G retained | 30.5384 ms |
| Poseidon matrix/noise and keygen G | 29.7168 ms |

This first counter-based implementation is about 475 times slower natively for
the expansion-only replacement, or 462 times for the variant also replacing G.
The small relative difference between the two candidates is not evidence that
replacing G accelerates keygen: their matrix seeds and rejection workloads
differ, and local timing variance is present. There is no demonstrated native
performance win.

## Shared-prefix native continuation

The follow-up reuses the intermediate Poseidon state after absorbing the
suite tag, role, and both seed limbs. It leaves the version-1 counter stream
unchanged while avoiding recomputation of the two permutations for this
constant prefix on every output. The original per-block construction remains
in the runner as a reference control. Four synthetic seed patterns were
checked for matrix, eta-2 PRF, and keygen-G output lengths; complete generated
encapsulation and PKE decryption keys are also byte-identical between each
reference and shared-prefix pair.

On the same host, the five-path follow-up used 64 prepared seeds per path per
repetition, four warm-up keygens per path, and three rotated-order repetitions.
The table gives the median of the three per-run means; it is local engineering
evidence, not a controlled statistical claim.

| Native path | Mean per keygen, median across follow-up runs |
| --- | ---: |
| Standard | 0.0878 ms |
| Poseidon matrix/noise, SHA3 G retained | 36.8020 ms |
| Same expansion with shared prefix, SHA3 G retained | 13.2110 ms |
| Poseidon matrix/noise and keygen G | 37.1822 ms |
| Same expansion and G with shared prefix | 13.4395 ms |

The shared-prefix paths were about 2.8 times faster than their per-block
reference controls in this run, while remaining about 151 and 153 times slower
than its standard SHAKE/SHA3 path. The standard result here was noisier than the
first run, so the within-run reference controls are the more direct comparison.
Both paired candidate keygen outputs retained identical SHA3-256 digests across
all repetitions. This is a native optimization of counter-hash setup, not a
change to the output construction or a complete KEM proof.

The separate expansion layout remained 3,290 rows at K=12 for the 128-byte
eta-2 PRF fixture. The optimization does not reduce the circuit relation or
advance the full `seed -> ek` proof. The raw record is
[the shared-prefix continuation measurement](measurements/2026-11-29-mlkem-poseidon-shared-prefix.json);
it completed with protected production-file and experiment-source hashes
unchanged.

## Bounded SampleNTT trace continuation

To start connecting expansion to matrix generation, the isolated harness now
builds a fixed 768-byte trace for each matrix-polynomial stream. It parses 256
three-byte groups into up to 512 12-bit candidates, in the exact `d1`, then
`d2` order, and selects the first 256 values below 3329. An insufficient trace
returns an explicit exhaustion error; it never silently pads or changes the
sampling result. This fixed budget covers successful traces only and is not a
total relation for every possible seed.

The trace was byte-for-byte compared with the unchanged vendored unbounded
`SampleNTT` sampler over all nine matrix coordinates for four synthetic seeds
(36 streams). A 32-seed runner pass examined 288 streams: no trace exhausted;
the total accepted candidates per fixed stream ranged from 389 to 439, and the
256th accepted value appeared at a median byte offset of 474 and a maximum of
504 within the 768-byte budget. The trace command took 0.806 seconds and used
11.2 MiB peak RSS on the same host. Those fixture results do not establish a
failure probability or independence property for the Poseidon stream.

The native trace remains a bounded experiment rather than evidence of a
failure probability or independence property. The raw record is
[the bounded SampleNTT trace measurement](measurements/2026-11-29-mlkem-poseidon-sample-ntt.json).

### Fixed-trace decoder circuit layout

A Halo2 relation now reconstructs all 512 candidates in source order and
constrains each exact `candidate < 3329` flag. A 10-bit running prefix count
advances only on accepted candidates. Its low four bits choose one of 16
coefficient lanes; the high bits route values into 16 packed output groups.
Each 16-coefficient group is range-constrained to 12 bits per coefficient and
packed below the field modulus, so equality with the routed candidate group
proves the first 256 accepted values in source order. The terminal count must
reach at least 256, so short traces fail. Boundary fixtures at 3328 and 3329,
mutated public bytes/candidates/flags/outputs, and an exhausted trace are
covered by `MockProver` tests.

The byte-input layout measures **25,648 rows at K=16**, with 35 advice columns,
degree four, no lookups, and 2,048 public instances. The runner measured layout
construction at 0.153 seconds and 37.6 MiB peak RSS on this host.

The linked decoder mode takes 96 public 64-bit limbs instead of public bytes.
It decomposes those limbs into bits and constrains every byte bit to the
matching little-endian limb bit. `ExpansionCircuit` proves those same limbs
from the private seed, with the SampleNTT role, nonce, suite tag, and counters
fixed in its verification key. Verifying the two relations with the exact same
limb instance vector therefore binds the selected coefficients to the seed;
the linkage is compositional, not one combined circuit. A mutation to a linked
byte is rejected. The linked decoder layout is also 25,648 rows at K=16, with
1,376 public instances. The matrix stage stops at one SampleNTT polynomial and
does not include noise CBD, NTT, modular multiplication, or public-key
encoding. The [linked trace and decoder measurement](measurements/2026-11-29-mlkem-poseidon-sample-ntt-linked-circuit.json)
records both layouts and the 32-seed trace distribution.

### Seed-bound keygen material continuation

`ExpansionCircuit::new_seed_bound` exposes its 32-byte input seed as four
public little-endian 64-bit limbs before the expansion output. This allows
separate component proofs to link a derived seed without relying on a host-side
claim that their private inputs matched. The current tests use `MockProver` to
check two verifier-level chains for synthetic ML-KEM-768 dimension `k=3`:

- Candidate `G(d || 3)` output limbs bind `rho` to a 768-byte expansion for
  matrix coordinate `(0,0)`, whose ordered first 256 accepted coefficients
  match the vendored `SampleNTT` sampler.
- The same candidate `G` output binds `sigma` to the nonce-zero eta-2 PRF
  expansion, and the new CBD circuit constrains its 128 bytes to all 256
  canonical polynomial coefficients. The native values match the unchanged
  vendored `Polynomial::sample_cbd::<U2>` implementation.

The CBD relation has **1,424 rows at K=12**, nine advice columns, no lookups,
degree six, and 272 public instances (16 PRF limbs plus 256 coefficients).
`CircuitCost` estimates 2,688 proof bytes; this is an estimate only, and no
real CBD proof was measured at that layout stage. Tests cover all sixteen nibble values,
mutated bytes/limbs/outputs, reversed nibble order, noncanonical coefficient
aliases, and foreign-seed linkage. These public intermediate limbs expose
synthetic secret-derived values; this is not a hiding proof system.

These initial seed-bound tests covered one matrix and one noise polynomial.
The all-polynomial continuation below extends their public-instance interfaces
through the remaining polynomials, NTT, matrix-vector arithmetic and encoding.
The component relations remain separate and expose their intermediate values.

## All-polynomial NTT, arithmetic and encoding continuation

The candidate composition now covers all nine matrix entries and all six
eta-2 noise polynomials. It verifies candidate G once, all nine matrix
expansion/sampler pairs, all six PRF/CBD/NTT triples, the complete
`t_hat = A_hat * s_hat + e_hat` relation, and canonical public-key encoding:
**39 separately checked MockProver relations**, with exact public-instance
links on every edge. Matrix addressing is `XOF(rho, column, row)`, matching the
unchanged vendored non-transposed matrix generation. Noise nonces zero through
two supply `s`, and nonces three through five supply `e`.

The assembled **1,184-byte** candidate key matches the unchanged vendored
K-PKE key-generation path byte for byte. Native assembly checks also cover
all-zero, all-0xff and incrementing seeds, while the measured full mock chain
uses `[0x42; 32]`. Its key SHA3-256 digest is
`64c1bdb0ab853bc3b0c29243aadc088469d3c429dcb9dda1d29100d4f6383ae6`.
The measured mock composition took **47.031 seconds** and **219.91 MiB**
whole-process peak RSS on the same host with two Rayon threads.

| New component | Rows | K | Advice columns | Degree | Public instances |
| --- | ---: | ---: | ---: | ---: | ---: |
| One full forward NTT, seven stages and 896 butterflies | 4,736 | 13 | 26 | 3 | 512 |
| All nine matrix polynomials times secret, plus error | 5,760 | 13 | 26 | 4 | 4,608 |
| All three U12 public polynomials and rho encoding | 2,724 | 12 | 13 | 3 | 1,956 |

All three layouts use no lookups. NTT stage values are canonical modulo 3329;
fixed twiddles and copy constraints connect every butterfly. Modular quotients
are range-constrained to 12 bits. The matrix-vector relation constrains the
correct fixed gamma schedule with canonical operands and outputs; its 25-bit
quotients keep unreduced arithmetic below `2^37`, excluding proving-field
wraparound. Encoding constrains every coefficient below 3329, every key byte,
all nibble wiring, and the same four G-derived rho limbs.

Validation passed **52 active integration tests**, with one existing timing
test ignored. The full release suite passed its 51 active tests; one additional
concrete cross-link regression was then added and passed separately. The 20
new active tests comprise five NTT, five matrix-vector, six encoding, and four
full-chain/assembly/linkage tests. Negative fixtures cover altered inputs,
outputs, intermediate butterflies and quotients, modulus aliases, incorrect
gamma or nibble ordering, matrix transposition, foreign seeds, swapped noise
nonces, exchanged matrix coordinates, and a foreign rho suffix.

The `lattice-proof-chain` run completed **eight real proofs**, all accepted by
the real verifier. Each verifier also rejected changed public inputs and
outputs. The six NTT proofs reuse one witness-independent verification key;
the matrix-vector and encoding relations each use their own key. Eight exact
public-instance links bind the arithmetic components and the rho suffix.

| Real-proof component | Count | Actual bytes per proof | Proving time per proof |
| --- | ---: | ---: | ---: |
| Forward NTT | 6 | 4,096 | 1.941–2.090 s |
| Full matrix-vector plus error | 1 | 5,632 | 3.020 s |
| U12 public-key encoding | 1 | 4,320 | 1.218 s |

The complete arithmetic-tail measurement took **34.132 seconds** with
**120.891 MiB** whole-process peak RSS. This wall time includes parameter
construction, proof-key generation, all eight proofs, verification and the
altered-instance rejection checks. Actual proof bytes total **34,528**, rather
than a single aggregate proof. The layout estimator is 32 bytes higher than
the actual proof in each of these lookup-free circuits, consistent with the
previously identified estimator behavior.

These real proofs start from public matrix/noise coefficients and rho. They
do not prove the entire G/expansion/sampler prefix or form a single hiding
seed-to-key proof. The 39-relation mock composition still has a 768-byte
successful-trace matrix budget, and public intermediate values reveal
synthetic secret-derived data. All guarded measurement processes succeeded;
protected production-file hashes and experiment source hashes remained
unchanged. Those records preserve the source hashes from that continuation;
the subsequent real-prefix stage below records its own updated source hashes.

Reproduction commands and the exact scope are in the
[experiment README](../../scripts/benchmarks/mlkem-poseidon/README.md#all-polynomial-arithmetic-continuation).
The [arithmetic continuation measurement](measurements/2026-11-29-mlkem-poseidon-keygen-arithmetic.json)
retains source hashes, resource guards, process measurements and production-file
integrity checks. Existing native/expansion measurements are retained; they
were not rebenchmarked during this continuation.

## All-polynomial real seed-to-key proof continuation

The November 29 real-prefix continuation completed the nearest milestone for
the public synthetic seed `[0x42; 32]`: **39 real Halo2 component proofs**, all
accepted by the real composition verifier. These comprise one candidate G,
nine matrix expansion/SampleNTT pairs, six noise PRF/CBD/NTT triples, the full
matrix-vector-plus-error relation and public-key encoding. The verifier checks
**53 intercomponent links** and binds the encoded result to the externally
supplied public key and fixed suite identity. Its trusted keys are constructed
without the fixture seed. Each fixed expansion role/nonce has its own key;
the witness-independent sampler, CBD and NTT keys are reused.

The resulting **1,184-byte** public key matches the unchanged native candidate
K-PKE key-generation path byte for byte and retains SHA3-256 digest
`64c1bdb0ab853bc3b0c29243aadc088469d3c429dcb9dda1d29100d4f6383ae6`.
The complete release regression suite passed **53 active tests**; two expensive
tests are ignored in the ordinary suite. The guarded CLI run separately
executed the full real-proof path and its adversarial checks.

Each of the 39 component verifiers rejected changed first/last public
instances. An additional valid PRF proof from a different seed was accepted
standalone under the correct nonce key, then rejected when substituted into
the chain. Nonce and matrix-coordinate substitutions were rejected by the
trusted destination-slot keys. The chain also rejected changed proof bytes,
a different target key or suite, missing/extra/truncated components, and a
changed expansion-to-sampler edge whose two endpoints were still equal.
That last check passes graph equality but fails cryptographic verification.

The validation run took **628.254 seconds** with **1,294.980 MiB** whole-process
peak RSS using two Rayon threads. This includes trusted parameter/key setup,
all 39 proofs, positive and negative verification, and the extra foreign-seed
proof used by the adversarial test. Setup took 125.067 seconds; verification
of the assembled 39-proof bundle took 7.948 seconds. Proof transcripts total
**166,944 bytes** (163.031 KiB), excluding public-instance payloads, parameters
and keys. These are initial validation measurements, not an optimization study
or production benchmark. No prior measurement stages were rerun.

The [real-chain measurement record](measurements/2026-11-29-mlkem-poseidon-keygen-proof-chain.json)
contains per-component timings, proof sizes, instance hashes, rejection results,
resource guards and exact source hashes. All source-integrity and protected
production-file checks passed. Reproduce with:

```sh
python3 scripts/benchmarks/mlkem-poseidon/run.py \
  --keygen-proof --timeout 1800 \
  --output /tmp/kryptos-mlkem-poseidon-keygen-proofs.json
```

This is a bounded Poseidon-candidate relation with public intermediates.
`sigma`, noise polynomials and other component instances remain exposed;
matrix sampling still requires 256 accepted coefficients within 768 bytes.
The run does not establish a hiding proof, unbounded key generation, standard
ML-KEM correctness for the replacement suite, or a complete alternative KEM.
Production integration and a security review remain outside this milestone.

## Recorded circuit layouts

Both component relations use a private 32-byte seed and expose 128 output bytes
as sixteen public 64-bit limbs. The candidate is role 2, nonce 512, denoting
PRF eta 2 and nonce byte zero; it does not reproduce SHAKE's output. The SHAKE
circuit uses nonce byte zero. Both
real-proof fixtures use `[0x42; 32]` as the private seed.

| Component | Rows | K | Advice columns | Fixed columns | Lookups | Degree |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Poseidon counter expansion and canonical encoding | 3,290 | 12 | 5 | 10 | 0 | 6 |
| Boolean SHAKE256 PRF and output encoding | 116,568 | 17 | 4 | 4 | 0 | 4 |

The candidate has 35.43 times fewer rows than this simple Boolean baseline.
This comparison does not establish the same factor for an optimized Keccak
gadget, a different proving backend, or a complete lattice-key relation.

The completed Poseidon real proof is 2,816 bytes. Parameter construction took
2.690 seconds, proof-key generation 0.556 seconds, proof generation 1.145
seconds and verification 34.42 ms. Whole-process peak RSS was 47.105 MiB.
The verifier accepted the correct output and rejected an altered output.

## Evidence and recovery stages

- [Initial native and layout measurements](measurements/2026-11-29-mlkem-poseidon.json):
  all native repetitions completed; the run then stopped at the identified
  proof-size estimator mismatch.
- [Resumed proof and SHAKE layout measurements](measurements/2026-11-29-mlkem-poseidon-proofs.json):
  the Poseidon real proof completed and the SHAKE layout was measured. The SHAKE
  proof process then reached the default CPU guard (SIGXCPU) after 90.176 seconds
  wall time and 179.662 seconds user CPU, with 59.867 MiB peak RSS. That failed
  process is not a completed proof or a measurement of proof-generation time.
- [SHAKE proof continuation](measurements/2026-11-29-mlkem-poseidon-shake-proof.json):
  resumes only the failed SHAKE proof with a 600-second CPU/wall guard and the
  same 4 GiB address-space limit. Completed native and Poseidon proof stages are
  retained rather than repeated.
- [Shared-prefix native continuation](measurements/2026-11-29-mlkem-poseidon-shared-prefix.json):
  compares the two reference counter-hash paths with byte-identical cached-prefix
  implementations in three rotated-order native runs and remeasures the unchanged
  expansion layout. Protected production files and experiment sources remained
  unchanged during this run.
- [SampleNTT trace and decoder layout continuation](measurements/2026-11-29-mlkem-poseidon-sample-ntt-circuit.json):
  records the 32-seed fixed-budget trace distribution and the fixed-trace
  byte-decoder circuit layout. The linked expansion/decoder and ordered
  compaction are exercised in the component tests, but this record measured
  layouts rather than generating a real sampler proof.
- [Eta-2 CBD circuit layout continuation](measurements/2026-11-29-mlkem-poseidon-cbd-circuit.json):
  records the linked PRF-byte-to-CBD layout, source hashes, guards, and
  per-process resource measurements. It does not generate a real CBD proof.

All measurements use public, unfunded synthetic fixtures. Individual records
preserve their own source hashes and guards. The estimator check was corrected
between the first and second stages; the SHAKE continuation adds a resume-only
runner option and corrects an explanatory source comment. The shared-prefix
continuation adds native-only implementations and comparisons; it does not
change the version-1 expansion output or circuit relation.

## Engineering decision

The experiment supports pursuing smaller arithmetic relations for secret
expansion, while showing a substantial native penalty for this initial counter
implementation. Shared-prefix reuse cuts much of that overhead but still leaves
the candidate far slower than SHAKE/SHA3 on this host. Neither result justifies
replacing production ML-KEM or changing the active ownership circuit.

The all-polynomial continuation now covers all six noise polynomials, their
NTTs, bounded modular matrix-vector arithmetic and canonical public-key
encoding with separately linked public instances, and the real-prefix
continuation verifies the entire bounded 39-proof chain. Remaining work
includes a combined relation that hides secret-derived intermediates and
explicit handling of the bounded sampling domain before claiming a complete
hiding `seed -> ek` proof. A public matrix
may be derived outside a circuit only when verification independently binds
it to public `rho`. Performance work remains separate from specifying and reviewing an entire alternative KEM, its quantum security
target, rejection behavior and application versioning.
