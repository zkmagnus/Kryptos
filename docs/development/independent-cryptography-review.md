# Independent protocol and cryptography review handoff

Prepared on **2026-12-01** against base commit
`6ed563f7f54c51d9b3e44152defd5aefb9270cf7` plus the reviewed working tree.
The [source manifest](../reports/measurements/2026-12-01-security-review-sources.json)
identifies the exact source bytes; the commit alone does not identify this tree.

**Status: external independent review has not been performed or approved.**
This handoff and the automated adversarial tests are preparation for that review.
They provide neither an independent audit opinion nor permission to activate
incompatible rules on a public network. No reviewer has been appointed, contacted,
or represented as having approved these changes.

## Review contract

Follow [CONTRIBUTING](../../CONTRIBUTING.md#review-expectations): obtain two
independent reviews before network activation, covering protocol/consensus and
the affected cryptographic implementation. Reviewers must not approve their own
changes. Keep the release blocked until identified security findings and failed
checks have dispositions agreed by the maintainers and reviewers.

Use generated test keys only. Do not send seeds, wallet databases, RPC tokens,
production witnesses, or exploitable findings through public issues. Use the
private process in [SECURITY](../../SECURITY.md).

## Scope and source boundaries

The active relation is the K12 Pallas ownership circuit, not the abandoned K18
ek-only experiment or the feature-gated Poseidon-transcript prototype. Production
proofs use the Halo2 Blake2b transcript and the `KRYP` envelope. Old `RHA1` and
other legacy markers are rejected. Review the compatibility implications of the
existing local marker, proof-length/count, and transaction-pin changes as well
as the new tests; none is identified solely by the base commit.

This follow-up also made allocation-bound arithmetic in
`crates/protocol/src/block.rs` and nonzero epoch division in
`crates/chain/src/params.rs` explicitly checked/saturating to satisfy existing
denied arithmetic lints. Existing nonzero guards and constants make their
results unchanged; block-budget and pinned epoch-vector tests were rerun after
that cleanup. Include these small production-source diffs in the review even
though no transaction rule or key epoch was changed.

| Area | Required reading | Questions to resolve independently |
| --- | --- | --- |
| Ownership and note relation | `crates/circuit/src/action.rs`, `gadgets/note.rs`, `gadgets/ecc.rs`, `gadgets/range.rs`, `crates/crypto/src/{keys,commitment,diversifier}.rs` | Are ownership, membership/dummy exceptions, nullifiers, both point coordinates, nonidentity roles, output rho, and value ranges enforced against a modified witness generator? Are `AnchoredBase` semantics sufficient for the intended variable-base multiplication? |
| Value conservation | Circuit net-value gadgets; `crates/protocol/src/{transaction,validate,builder}.rs`; `crates/crypto/src/signature.rs` | Does the actual transaction-wide sum, its sign, and its binding signature enforce the declared fee or mint without trusting builder checks? Do all 2/4/8/16-action classes satisfy the same relation? |
| Proof verification | `crates/circuit/src/proof.rs`, `constants/`, `crates/protocol/src/transaction.rs` | Are VK/profile selection, instance order, batch verification, canonical encoding, exact length, and action count bound consistently? Do the local pins identify the intended relation rather than merely a reproducible artifact? |
| Backend and source integrity | `patches/halo2-proofs-borrowed-evaluator.patch`, its metadata, `vendor/registry/halo2_proofs/`, `vendor/registry/halo2_gadgets/`, `Cargo.lock` | Does the local evaluator overlay preserve backend behavior? Are relevant upstream assumptions, source checksums, native and portable builds, and dependency findings accounted for? |
| Stateful acceptance | `crates/chain/src/{chain,validate,mempool}.rs`, `crates/storage/src/store.rs` | Do authorization tokens bind exact body bytes/network/rules, while imports recheck the relevant branch's anchors, nullifiers, header/work, and atomic transition? Can cached verification survive an invalid substitution, reorg, or restart? |
| Wallet and transport boundaries | `crates/wallet/src/{wallet,encrypted_file}.rs`, `wallet/backup.rs`, `crates/runtime/src/rpc.rs`, `crates/runtime/src/tor/{network,session}.rs`, `crates/p2p/src/transport.rs` | Are encryption-at-rest, crash consistency, secret handling, plaintext exports, token privilege and transport identity represented correctly? Tor transport alone is not an anonymity proof. |

Map each conclusion to the invariant IDs in the
[soundness and coverage map](soundness-invariants.md). That document distinguishes
circuit enforcement, host synthesis rejection, protocol authorization, and state
acceptance. A failure in one layer is not automatically evidence about another.

## Reproduction package

Use the pinned Rust toolchain, committed lockfile, and checked-in vendor sources.
Run these focused tests with bounded concurrency:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p circuit --lib --locked --offline -- --test-threads=1
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p circuit --test prove --test audit_proof_canonicality --test fixed_bases --locked --offline -- --test-threads=1
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p protocol --test adversarial_action_classes --locked --offline -- --nocapture --test-threads=1
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p chain --test authorization --locked --offline -- --test-threads=1
```

Expected observations are recorded with actual execution results in the coverage
map. Some historical measurements/table-generation tests remain ignored; an
ordinary successful test command does not execute them. The all-class protocol
test uses real proofs and transaction-wide aggregates, rather than substituting
the ignored independent-action proof-size fixture.

Run the complete workspace, native/portable comparisons, public-network and
recovery tests separately on an appropriately provisioned runner before release.
The focused commands do not replace those checks. Follow
[production proof validation](production-proof-validation.md) for guarded resource
measurements; its maintenance-checkout check must succeed before a new guarded
measurement can be claimed.

Read the [fresh dependency audit](../reports/dependency-audit-2026-12-01.md),
including dependency reachability and unresolved remediation. Refresh RustSec and
yanked-release checks again on the final release candidate. A historical clean
audit or an inactive dependency is not a blanket clearance for the locked graph.

## Remaining independent work and acceptance evidence

The reviewer should produce an independently authored report that records the
reviewed commit **and source hashes**, scope/exclusions, methods, findings with
severity and prerequisites, reproducible evidence, and remediation verification.
For each high-risk invariant, explain why the implementation enforces it against
a malicious prover, not only why the supplied builder creates valid witnesses.

The new tests remain bounded examples. In particular, identity-point synthesis
rejection is not constraint-level malicious-assignment coverage; a range-check
omission control is not mutation testing of the complete production circuit;
and deterministic sweeps are not a sustained fuzzing campaign. Review soundness,
privacy, side channels and worst-case resource use separately from test counts.

Release acceptance still requires the two independent reviewer approvals,
disposition of dependency/security blockers, final-revision CI and resource
evidence, and an explicit compatible network activation plan. All of these
remain pending where no external evidence has been recorded.
