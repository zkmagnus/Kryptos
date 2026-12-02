# Soundness invariants and test coverage

This map connects the intended transaction rules to their circuit, protocol,
and state checks, then identifies the tests that try to violate them. Use it
when reviewing cryptographic changes or choosing the next adversarial test.
It records source inspection and the bounded test runs below; it is not a
proof of soundness or an independent cryptographic audit.

Reviewed on 2026-11-30 against commit
`6ed563f7f54c51d9b3e44152defd5aefb9270cf7` **plus the existing working tree**.
Before this map was added, `crates/circuit/src/{error,proof}.rs` and
`crates/circuit/tests/prove.rs` were already modified, and
`crates/circuit/tests/audit_proof_canonicality.rs` was untracked. Their local
length/count checks and suffix regression are identified explicitly below;
they must not be attributed to the committed baseline.

The subsequent explicit selection of `KRYP` on the same date resolves G01.
The marker-resolution checks below supplement the original inspection record.

## Verification boundaries

The acceptance rule spans several layers:

1. The [action circuit] proves ownership, note commitments, membership for
   nonzero spends, nullifier derivation, randomized keys, output rho chaining,
   value ranges, and value-commitment openings.
2. [Transaction public inputs] derive the aggregate commitment from the actual
   action bodies and select the net sign for transfer or coinbase. Each
   `ActionCircuit` proves an opening of that aggregate; it does not independently
   sum all other circuit instances.
3. [Stateless validation] checks shape and fees, spend-auth signatures, binding
   signatures, and the proof. `verify_proof` checks only the proof and its public
   inputs. `verify_transfer` also checks shape, fee, and authorization. Neither
   establishes that the anchor is currently accepted or a nullifier is unspent.
4. [Block validation] and [mempool admission] check current state. Block import
   also checks mint, block roots, and the atomic state transition.

The adversary may replace the witness generator and transaction builder.
Builder rejection alone is not evidence that a malicious prover is rejected.
The circuit and complete node acceptance path must enforce the relevant rule.

## Circuit relation

Test names in this table are in `action::tests` unless another module or file
is given. Naming a test records its presence; execution is reported separately
under [Validation evidence](#validation-evidence).

| ID | Required rule | Enforcement | Existing test evidence and its limits |
| --- | --- | --- | --- |
| C01 | A note commitment binds both coordinates of `g_d` and `pk_d`, value, rho, psi, and rcm. | [Note gadget] `commit`, called by `spend_side` and `output_side`. | `wrong_new_commitment_fails`; `foreign_recipient_is_rejected` rebuilds a consistent commitment and tree. No local test was found that mutates each commitment field independently. |
| C02 | A nonzero spent note belongs to the supplied anchor. | [Merkle gadget] `root`; [note gadget] `enforce_membership_or_dummy` wires the gate `(root - anchor) * value = 0`. | `wrong_anchor_fails_for_a_real_spend`, `tampered_path_fails_for_a_real_spend`. |
| C03 | A zero-value dummy may bypass membership, but cannot use that exception to spend nonzero value. | The C02 gate, with note-value range checking; ownership, nullifier, and randomized-key construction still run. | `dummy_spend_accepts_any_anchor`, `dummy_spend_cannot_claim_nonzero_old_value`. This exception concerns circuit membership; node anchor admission still applies to a transaction. |
| C04 | Spend authority satisfies `pk_d = [Poseidon(ak.x, nk, rivk)] g_d`. | [Action circuit] `spend_side`; [note gadget] `ivk`; [ECC gadget] `mul_by_base`, followed by point equality. | `foreign_recipient_is_rejected`, `wrong_rivk_breaks_spend_authority`, `foreign_ak_breaks_spend_authority_and_rk`. The foreign-recipient test repairs dependent commitment/tree/public values. The December 1 `wrong_nullifier_key_breaks_spend_authority` also repairs output rho/commitment and requires successful synthesis followed by equality rejection; see G02. |
| C05 | The public nullifier is derived from the old note and nullifier key. | [Note gadget] `nullifier` hashes `nk`, rho, psi, and old commitment; `spend_side` binds the result to instance row `NULLIFIER`. | `wrong_nullifier_fails`; the corrected `wrong_nullifier_key_breaks_spend_authority` isolates foreign `nk` after repairing dependent fields. Freshness is N04 below. |
| C06 | `rk = ak + [alpha] G_spend`, with both coordinates bound to public inputs. | [Action circuit] `spend_side` and `constrain_point`. | `rk_matches_reddsa_randomization`, `wrong_rk_fails`. Spend signatures are verified outside the circuit in N02. |
| C07 | The new note's rho equals the old nullifier. | `output_side` uses the already constrained nullifier **cell** as the commitment's rho input, rather than trusting a separate `output.rho` assignment. | `new_note_must_chain_from_the_old_nullifier` changes rho and recomputes the public output commitment. |
| C08 | Each old/new note value lies in `[0, 2^64)`. | [Range gadget] `check_value`: six 10-bit words and a 4-bit remainder; called during action synthesis. | `gadgets::range::tests::{values_below_two_to_the_64_pass,negative_and_over_64_bit_values_fail,values_at_or_above_two_to_the_64_fail}` exercise `0`, `1`, `u64::MAX`, `2^64`, larger values, and field `-1`. |
| C09 | Each action commitment opens to `v_old - v_new` and its blinding. | [Note gadget] `net_value` constrains `old - new = magnitude * sign`; [ECC gadget] signed-short multiplication constrains a 64-bit magnitude and sign in `{+1,-1}`; `value_commitment` binds the point. | `wrong_value_commitment_fails`, `value_commitment_binds_the_values`, `value_commitment_handles_every_sign_of_the_net_value`. Rust witness constructors additionally use checked `i64` conversions; that host restriction is distinct from the circuit's magnitude/sign relation. |
| C10 | The aggregate point opens to a 64-bit magnitude with the public transfer/coinbase sign. | [Action circuit] `value_commitment` loads `NET_SIGN`, proves the signed aggregate opening, and binds `NET_TOTAL_X/Y`. | December 1 tests mutate every raw instance row (including both aggregate coordinates and sign), reject invalid/inconsistent public signs, and feed unrestricted magnitude/sign fields into the production ECC gadget. Real proofs reject changed aggregates/signs in both single and batch verification. The actual transaction sum and balance also require N01/N02. |
| C11 | Old/new recipient bases and keys, and `ak`, use the required nonidentity curve points. | `spend_side`/`output_side` call [ECC gadget] `witness_non_identity`; variable multiplication selects `CircuitVersion::AnchoredBase`. | December 1 `identity_points_are_rejected` covers all five roles as synthesis rejection. `point_roles_are_bound_by_ownership_or_output_commitment_constraints` separately tests valid-point substitutions after successful synthesis, with positive controls for legitimate new recipients. This is not a malicious coordinate-assignment generator bypassing the host point API. |
| C12 | Fixed-base tables match the native generator domains. | [ECC gadget] fixed-base configuration and committed tables. | [Fixed-base tests] `spend_auth_tables_match_the_generator`, `value_commit_r_tables_match_the_generator`, `value_commit_v_tables_match_the_generator`. A mismatch that rejects a valid proof is a correctness failure, not by itself a soundness break. |

## Protocol and state relation

These checks are necessary for accepting transactions even when the circuit
relation and low-level proof verification succeed.

| ID | Required rule | Enforcement | Existing test evidence and its limits |
| --- | --- | --- | --- |
| N01 | Every action uses the decoded transaction's anchor, action fields, actual aggregate commitment, and kind-specific sign. | [Transaction public inputs] `public_inputs` sums action value commitments and supplies the same total/sign to each action; [stateless validation] constructs inputs for both single and batch verification. | `transaction::tests::public_inputs_follow_actions`; `builder::tests::witness_and_body_agree_on_public_inputs`. Independent arbitrary low-level `PublicInputs` do not establish this transaction rule. |
| N02 | Spend authority and public balance are authorized for this transaction and branch. Transfer balance equals fee; coinbase balance equals negative validator-computed credit. | [Stateless validation] `queue_signatures` queues spend-auth and binding checks and derives a binding key from `sum(CV) - balance * V`; `verify_authorization_and_proof` or block `AuthorizationBatch::verify` runs batch verification. [Transaction public inputs] `sighash` binds effecting bytes and branch. | [Signature tests] `spend_auth_signature_verifies_and_rejects_tampering`, `binding_signature_verifies_only_for_the_true_net_value`, `batch_verifies_mixed_signatures_and_rejects_one_bad`; `validate::tests::signatures_over_the_wrong_message_fail`; builder payment test rejects the wrong branch. |
| N03 | Encoding/version/kind/action class/proof length are valid, fees are representable and sufficient, and nullifiers are unique within a transaction. | [Transaction public inputs] `precheck_bytes`, decoding, and `check_fee`; [stateless validation] `check_shape_and_kind`, `check_structure`, and coinbase shape/fee checks. | `validate::tests::{structure_accepts_every_class,structure_rejects_bad_action_counts,structure_rejects_wrong_proof_length,structure_rejects_unknown_version,structure_rejects_duplicate_nullifiers,structure_enforces_minimum_fee_and_native_transfer_kind,decoded_extreme_fees_are_rejected_before_authorization}`. Shape acceptance is not proof acceptance. |
| N04 | Nullifiers are unique across the block and unspent in the relevant state, including dummy coinbase nullifiers. | [Block validation] `block_shape`, `AuthorizationBatch::queue_nullifiers`, and `check_transactions`; storage state checks; [mempool admission] `check_state`. | [Chain integration tests] `a_coinbase_output_can_be_spent_once`, `coinbase_rho_cannot_be_reused_within_or_across_blocks`, `a_side_chain_block_repeating_a_transaction_is_not_stored`; mempool integration `conflicting_spends_are_refused`. |
| N05 | Anchors belong to the accepted chain state and remain within the allowed age. | [Block validation] `check_transactions` calls storage `check_block_state`; [mempool admission] `check_state`. Side-chain authorization does not substitute for branch-state checks when applying a fork. | [Storage tests] `anchor_lookup_finds_recent_roots_only`, `block_state_checks_many_anchors_and_nullifiers_together`; mempool integration `capacity_and_stale_anchors_are_enforced`; chain `boundary_reorg_retains_anchors_needed_before_the_fork`. |
| N06 | Only the first transaction is coinbase, with the required action count and validator-computed mint; fee arithmetic cannot wrap. | [Block validation] `block_shape` and `block_plan`; [fee rules] `total_fees`, `net_issuance`, `block_mint`. In the tail-offset regime payout is `max(tail subsidy, total fees)`, rather than unconditionally subsidy plus fees. | [Chain integration tests] `only_the_first_transaction_may_create_value`, `a_coinbase_claiming_the_wrong_credit_is_rejected`, `tail_fees_replace_subsidy_and_reject_legacy_additive_coinbases`; `fee::tests::total_fees_rejects_overflow`; builder real coinbase test accepts true credit and rejects wrong credit. |
| N07 | Authorization bytes and resulting roots are validated before canonical state changes; rejection leaves no partial state. | [Block validation] authorization, ordered output appends, and root checks; [storage tests] implementation uses an atomic DB write. | [Chain integration tests] `a_side_chain_block_with_a_bad_proof_is_not_stored_and_cannot_shadow_the_real_one`, `bad_blocks_are_rejected`, `a_failed_apply_leaves_no_partial_state`; storage `invalid_body_or_history_root_cannot_partially_apply_a_block`. |
| N08 | Reorg and restart restore nullifiers, commitment tree, and transaction indexes consistently. | [Chain implementation] `reorganize`, `recover_reorg`; storage rollback. | [Chain integration tests] `interrupted_reorg_restores_real_transaction_indexes_and_tree`, `failed_reorg_restores_original_chain_and_clears_journal`; chain unit `reopening_recovers_every_interrupted_reorg_phase`. |
| N09 | Cached/background authorization applies only to the checked object, network, rules, and current state. | [Chain implementation] `authorize_block`/`import_authorized` bind block hash, body root, chain ID, and rules digest, then recheck complete body roots and current import rules. [Mempool admission] authorization tokens recheck verifier, branch, and state. | Existing mempool token regressions plus four December 1 [background authorization tests] cover changed proof/signature/header bytes, different networks and same-genesis consensus profiles, nullifiers consumed after token creation, and a valid competing branch despite conflicting current-tip nullifiers. Failed imports preserve tip, trees, nullifier root and absent block/reorg records. |
| N10 | An incompatible verifier or consensus profile cannot silently reuse an existing chain database. | [Chain implementation] `rules_digest` includes verifier/profile inputs; `Chain::new` checks stored rules. | [Chain integration tests] `a_store_built_under_other_rules_is_refused`; chain unit `rules_digest_covers_the_branch_and_the_schedule`, `reopening_refuses_different_revisions_without_mutation`. Pins detect drift; they do not prove the pinned relation correct. |

## Proof verifier and encoding

| ID | Required rule | Enforcement | Existing test evidence and its limits |
| --- | --- | --- | --- |
| V01 | Proofs bind the ordered action inputs to the active circuit and VK. | [Proof implementation] `ProvingKey::prove`, `VerifyingKey::verify`, `with_instances`; [action circuit] `PublicInputs::to_instance` defines ten instance rows. Production uses `Blake2bRead/Write` with `Challenge255`. | December 1 [real-proof tests] add twelve typed public-input mutations covering every field, including point negations and invalid signs, with valid controls. Ten independent raw instance rows are also mutated under MockProver. These checks do not create a real proof from a malicious ownership/range witness. |
| V02 | Single and batch verification agree on valid and invalid transaction proofs. | [Proof implementation] `VerifyingKey::verify`, `ProofBatch::add`, and `ProofBatch::verify`; protocol derives public inputs for both. | The twelve December 1 mutations each fail single verification and a batch containing a valid control; a mixed-class 2/4/8/16 protocol batch also succeeds. This is bounded differential coverage, not a broad fuzz campaign. An empty batch succeeds by design, so shape rules must ensure required proofs are queued. |
| V03 | Only action classes 2/4/8/16 and their exact proof lengths are accepted. | [Proof implementation] `proof_len`; **existing local changes** add count enforcement in `ProvingKey::prove` and `check_canonical_proof_len` in single verification and batch enqueue. Protocol shape checks separately enforce classes and lengths. | `proof::tests::proof_len_covers_exactly_the_action_classes`; [real-proof tests] `mismatched_counts_are_rejected_before_proving`, including a local one-action rejection assertion. |
| V04 | Appending proof bytes cannot create another accepted encoding. | **Existing local changes** call `check_canonical_proof_len` before single verification and batch enqueue. | **Existing untracked** [suffix regression] `audit_real_proof_rejects_unconsumed_suffix_in_single_and_batch_verifiers` checks valid controls and a suffixed two-action proof. This is canonicality coverage; suffix acceptance alone would not prove false-statement acceptance. |
| V05 | The proof envelope uses the intended protocol marker. | [Proof implementation] `ACTION_PROOF_MAGIC` and `ActionProofEnvelope` select `KRYP`. The rules digest binds the marker. | G01 resolved after the explicit marker selection: `action_proof_envelope_rejects_old_markers` expects literal `KRYP` and rejects `RHA1`/other legacy markers. `transaction::tests::parser_accepts_kryp_and_rejects_legacy_proof_markers` covers transaction parsing across all four action classes. [Circuit protocol notes] describe the compatibility consequences. |

The feature-gated Poseidon transcript prototype is outside the production
transaction path. Its toy proof is not evidence for the active action relation.
The [CI workflow] runs normal workspace tests and portable/native proof tests;
ignored measurements are not run by those ordinary test commands.

## Prioritized follow-up tests

The unresolved items below are coverage gaps, **not demonstrated soundness
vulnerabilities**. Priorities order the next review work; they are not exploit
severity ratings. Status incorporates the bounded December 1 follow-up below;
covered regressions do not constitute an independent soundness review.

| ID / priority | Work item | Completion criterion |
| --- | --- | --- |
| G01 / resolved | Use the explicitly selected `KRYP` marker consistently. | Source, literal marker acceptance/rejection tests, transaction parser regression, and current protocol notes agree on `KRYP`. Legacy `RHA1` is rejected; the original failing test now passes. Historical restoration evidence retains its original format with a dated pointer to the current rule. Network activation still follows the independent-review requirements. |
| G02 / covered 2026-12-01 | Isolate the `nk` ownership attack. | The repaired test recomputes rho and public output commitment, preserves the originally owned note/path, has a passing control, and requires successful synthesis followed by equality-constraint rejection. |
| G03 / bounded coverage 2026-12-01 | Exercise aggregate/sign constraints and every public-input field with adversarial controls. | Twenty raw-row mutations cover ten rows over two seeds; twelve typed mutations reject in both real single/batch verification. Production ECC gadget tests bypass host `u64`/`bool` with raw field signs/magnitudes. A malicious full-action assignment generator and broad differential campaign remain beyond this bounded coverage. |
| G04 / covered 2026-12-01 | Add direct background block-authorization token regressions. | Four [background authorization tests] cover exact-body/header, network/profile binding, changed ancestry and failed-import atomicity, including a passing competing branch. These guard the existing implementation; no production authorization rule was changed. |
| G05 / covered 2026-12-01 | Confirm production transfers for every allowed action class with transaction-wide aggregates, especially 8 and 16 actions. | [All-class protocol tests] generate real 2/4/8/16-action transfers with shared aggregate totals and verify proof/spend/binding authorization, wrong aggregate/branch/balance/signature/anchor negatives, and a mixed-class batch. The ignored independent-action size fixture remains a separate measurement, not this acceptance evidence. |
| G06 / partial 2026-12-01 | Expand point-role and malicious-assignment coverage. | All five roles now have separate identity synthesis rejection and valid-point substitution checks. Full malicious coordinate/advice-assignment coverage and independent `AnchoredBase` review remain open. Valid new-recipient substitutions have explicit passing controls. |
| G07 / partial 2026-12-01 | Add circuit-specific property/fuzz tests and constraint-mutation checks. | Two deterministic seeds and six invalid raw-range assignments run in normal CI unit tests. A test-only omitted-range control accepts those invalid values, demonstrating sensitivity to that omission. This is not full action-circuit mutation, general circuit fuzzing, a minimized-counterexample corpus, or an `AnchoredBase` audit; those remain open. |

For each new attack test, record the invariant ID, values changed, dependent
values recomputed, the layer expected to reject, a valid positive control, and
the observed failure. For constraint-level tests, require synthesis to succeed
before checking constraint rejection; keep synthesis-only rejection separate.
Where feasible, confirm candidate underconstraints through the real prover and
verifier with the intended VK and exact public inputs. Tests which only corrupt
proof bytes or fail in a builder do not replace those checks.

## Validation evidence

### Initial map

Commands run for this map use the pinned Rust 1.100.0 toolchain, the lockfile,
vendored offline dependencies, two build/Rayon threads, and the existing local
proof changes described above. The test profile optimizes the Halo2/curve
dependencies. No release-profile, full workspace, chain/reorg, fuzz, mutation,
or formal-verification campaign is implied by these runs.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p circuit --lib --test fixed_bases --locked --offline -- --test-threads=2
```

Result: **32 unit tests passed; 1 failed**. The failure is
`proof::tests::action_proof_envelope_rejects_old_markers`, because the envelope
starts with local `KRYP` while its assertion expects `RHA1`. Cargo stopped
before running the fixed-base integration target. The source/VK and malicious
action/range tests completed, but this is a failed suite.

The fixed-base target was therefore run separately:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p circuit --test fixed_bases --locked --offline -- --test-threads=2
```

Result: **3 passed**, covering SpendAuth, value blinding, and value generator
tables.

The real proving targets were run separately from the failing unit suite:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p circuit --test prove --test audit_proof_canonicality --locked --offline -- --test-threads=1
```

Result: **3 passed, 2 ignored** across the two targets. The suffix regression
passed with a real valid proof control; `prove` passed its two-action
proof/public-input/batch checks and count checks. The all-class proof-size and
VK-extraction measurements remained ignored. This result includes the existing
untracked suffix test and local verifier hardening; it is working-tree evidence.

Stateless validation was checked independently:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p protocol --lib --locked --offline validate::tests -- --test-threads=1
```

Result: **10 passed**, including malformed shapes, duplicate nullifiers,
fee boundaries, wrong-message signatures, and zero-proof rejection.

The existing four-action protocol proof was also checked:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p protocol --lib --locked --offline builder::tests::three_outputs_pad_to_four_actions_and_verify -- --exact --test-threads=1
```

Result: **1 passed**, confirming the existing real four-action transaction
builds and verifies through protocol validation. Eight- and sixteen-action
transactions were not run in this review.

Across these original commands: **49 passed, 1 failed, 2 ignored**. At that point
the failure was the proof-marker inconsistency in V05/G01, resolved below.
These original totals do not include any of the source-inspected chain/storage
tests in the matrix.

### KRYP marker resolution

After the explicit `KRYP` selection, the envelope regression now asserts the
literal marker and rejects `RHA1` in addition to `RHA2`, `RHV1`, and `RHV2`.
A transaction parser regression covers the same markers in all action classes.
The circuit targets were rerun together:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p circuit --lib --test fixed_bases --test prove --test audit_proof_canonicality --locked --offline -- --test-threads=2
```

Result: **39 passed, 2 ignored**. This includes the formerly failing envelope
test, the unchanged VK/proof pins, and valid/invalid single and batch checks.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p protocol --lib --locked --offline -- --test-threads=2
```

Initial result: **161 passed, 1 failed**. The sole failure was the full-payment
serialization pin after successful transfer verification and wrong-branch
rejection (`payment_semantic_checks=passed`). The `KRYP` encoding digest is
`c6eb0730faa5100f508c2d8bfa4034043b5373bdddc487d23e145c76cb9f9762`;
only that full-transaction pin was updated. The new all-class parser test passed.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p protocol --lib --locked --offline builder::tests::payment_is_padded_to_two_actions_and_fully_verifies -- --exact --nocapture --test-threads=1
```

Result after updating the serialization pin: **1 passed**, including all
semantic checks and the new expected digest. Together with the unchanged 161
passing tests above, this covers **162 protocol tests**; the full suite was not
repeated after this single expected-vector update.

The production memory model's three source bindings were refreshed after review
of the host-side proof guards, marker, and test changes. Circuit shape and
polynomial counts are unchanged. Formatting and whitespace checks passed;
the downstream checks were:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p storage --lib --locked --offline pruned_body::tests -- --test-threads=2
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p chain --lib --locked --offline chain::tests::rules_digest -- --test-threads=1
python3 -B -m unittest discover -s scripts/tests -p test_production_proof_preflight.py
```

Results: **3 storage tests passed**, **4 rules-digest tests passed**, and
**23 Python helper tests passed with 6 skipped**. The Rust checks in this marker
follow-up cover **208 passing tests and 2 ignored measurements**, combining
the completed circuit/storage/chain runs with the protocol suite and its exact
payment rerun. The first protocol invocation failed before that rerun; no
single full workspace invocation is claimed.

A direct `verify_sources` call passed the current circuit, critical-input, and
overlay-file bindings, then stopped because the optional sibling dependency
checkout lacks `registry/halo2_proofs/.cargo-checksum.json`. Full guarded
production validation remains unavailable until that maintenance checkout is
prepared. No guard was bypassed and no fresh guarded proof or RSS result is
claimed; the direct Cargo proof checks above use the repository's vendor tree.

### Adversarial follow-up on 2026-12-01

The following commands exercised the current working tree. All new circuit
changes are test-only; the production relation, VK/proof pins, action classes,
and acceptance rules were not changed by this follow-up.

```sh
timeout 240s env CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p circuit --lib --locked --offline -- --test-threads=2
timeout 180s env CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p circuit --test fixed_bases --test prove --test audit_proof_canonicality --locked --offline -- --test-threads=1
timeout 600s env CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p protocol --test adversarial_action_classes --locked --offline -- --nocapture --test-threads=1
timeout 600s env CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p chain --test authorization --locked --offline -- --nocapture --test-threads=1
```

Results: **39 circuit unit tests passed**, **6 circuit integration tests passed
and 2 historical measurements ignored**, **1 all-class protocol test passed**,
and **4 background authorization tests passed**. These bounded commands total
**50 passed, 0 failed, 2 ignored**; they are not a full-workspace, release-mode,
portable/native, public-Tor, or resource-capacity campaign.

The all-class protocol test creates real, consistent transfers serially for
2/4/8/16 actions and verifies their proof/spend/binding authorization, shared
transaction-wide sum, canonical roundtrip, wrong aggregate/branch/balance/fee/
signature/anchor rejection, and a mixed-class batch. Proof lengths were
8,736 / 14,496 / 26,016 / 49,056 bytes. Builder rejection of one extra rawcoin
is recorded separately from the verifier-side negatives; it is not evidence
about a malicious prover by itself.

The four chain tests cover binding to exact proof/signature/header bytes,
network and same-genesis consensus profile separation, nullifiers consumed in
the applied ancestry after token creation, and a valid losing sibling after
the tip changes. The replay test requires the specific nullifier-state error
from both ordinary and authorized import, rather than counting an unrelated
transition-root error as success. Rejections preserve canonical tree size/root,
nullifier root and tip, without storing the invalid block or leaving a reorg
journal. Each group includes a passing valid control.

The point-role and range-omission tests retain the limitations listed in G06
and G07. Automated internal cross-review checked the tests and their dependency
repairs; it does not satisfy the independent-review requirements in
[the reviewer handoff](independent-cryptography-review.md).

An initial protocol/chain Clippy invocation failed at pre-existing denied
`arithmetic_side_effects` in `crates/protocol/src/block.rs` (division in
`max_block_transactions` and header-size addition in `max_block_actions`).
The follow-up made the header-size addition saturating and the transaction
bound division checked with a zero fallback. A subsequent Clippy pass exposed
the same pre-existing division lint in `ChainParams::randomx_key_at`; its
already nonzero-clamped interval now also uses checked division. The existing
constants/nonzero guards produce exactly the same allocation bounds and key
epochs; transaction encodings and validity rules are unchanged. No arithmetic
lint was suppressed to clear the errors.

Final validation after that equivalent arithmetic cleanup:

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p protocol --lib block::tests --locked --offline -- --test-threads=2
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p chain --lib params::tests --locked --offline -- --test-threads=2
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo clippy -p protocol -p chain --all-targets --locked --offline
cargo fmt --all -- --check
git diff --check
python3 -B -m unittest discover -s scripts/tests -p 'test_*.py'
python3 -B scripts/checks/check_tor_network.py
python3 -B scripts/checks/check_seed_vectors.py
```

Both focused unit suites passed **12 tests each**, including block-byte bounds
and pinned RandomX epoch vectors/boundaries. Protocol/chain all-target Clippy
exited 0; circuit all-target Clippy also exited 0. Warnings remain, including a
long serial integration-test function and pre-existing repository warnings;
no warning-free or full-workspace result is claimed. Formatting and whitespace
checks passed. The helper suite ran **89 tests with 7 skipped and no failures**;
Tor-only source and independent seed-vector checks passed. These are additional
checks, not extra unique adversarial cases in the 50-test total above.

The four test-only memory-model bindings were reviewed and refreshed. Preflight
again returned `not_ready` / exit 2 solely for the missing optional maintenance
checkout's Halo2 checksum file. The guard was preserved; there was no fresh
guarded memory measurement. The [source manifest](../reports/measurements/2026-12-01-security-review-sources.json)
records the final source bytes and the pre-existing local changes remain part
of the review scope.

The fresh
[December 1 dependency audit](../reports/dependency-audit-2026-12-01.md) also
failed its release gate. Successful adversarial tests do not clear that gate.

## Maintaining the map

For a change to the relation or acceptance path, update the affected invariant
and its rejecting test together. Keep a passing control, the exact command,
and its result with the review evidence. New pins or successful proof creation
alone are not substitutes for successful verification and rejection checks.
Changes to consensus or cryptography follow the proposal and independent-review
requirements in [CONTRIBUTING.md](../../CONTRIBUTING.md).

[action circuit]: ../../crates/circuit/src/action.rs
[note gadget]: ../../crates/circuit/src/gadgets/note.rs
[Merkle gadget]: ../../crates/circuit/src/gadgets/merkle.rs
[range gadget]: ../../crates/circuit/src/gadgets/range.rs
[ECC gadget]: ../../crates/circuit/src/gadgets/ecc.rs
[fixed-base tests]: ../../crates/circuit/tests/fixed_bases.rs
[transaction public inputs]: ../../crates/protocol/src/transaction.rs
[builder tests]: ../../crates/protocol/src/builder.rs
[stateless validation]: ../../crates/protocol/src/validate.rs
[block validation]: ../../crates/chain/src/validate.rs
[mempool admission]: ../../crates/chain/src/mempool.rs
[signature tests]: ../../crates/crypto/src/signature.rs
[chain integration tests]: ../../crates/chain/tests/chain.rs
[storage tests]: ../../crates/storage/src/store.rs
[fee rules]: ../../crates/protocol/src/fee.rs
[chain implementation]: ../../crates/chain/src/chain.rs
[proof implementation]: ../../crates/circuit/src/proof.rs
[real-proof tests]: ../../crates/circuit/tests/prove.rs
[suffix regression]: ../../crates/circuit/tests/audit_proof_canonicality.rs
[circuit protocol notes]: ../protocol/circuit.md
[CI workflow]: ../../.github/workflows/ci.yml
[fuzz target]: ../../fuzz/fuzz_targets/decode.rs
[all-class protocol tests]: ../../crates/protocol/tests/adversarial_action_classes.rs
[background authorization tests]: ../../crates/chain/tests/authorization.rs
