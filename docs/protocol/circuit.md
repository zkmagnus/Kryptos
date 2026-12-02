# Pallas ownership circuit

The active action circuit uses `K = 12`. Diversified Pallas keys identify the
recipient and establish spend authority. Separate Pallas encryption keys protect
note payloads outside the proof circuit; neither their derivation nor a hash
of an encryption key defines note ownership. See the
[composite-address design](../wallet/diversified-addresses.md).

For each spend the circuit constrains `pk_d = [ivk] g_d`, with
`ivk = Poseidon(ak.x, nk, rivk)`. The note commitment binds both coordinates
of `g_d` and `pk_d`, plus `value`, `rho`, `psi`, and `rcm`. Membership, nullifier,
randomized authorization, rho chaining and transaction balance remain proven.

| Actions | Proof bytes (excluding the `KRYP` envelope marker) |
| --- | ---: |
| 2 | 8,736 |
| 4 | 14,496 |
| 8 | 26,016 |
| 16 | 49,056 |

Transaction encodings retain their active versions; encrypted notes use version 1.
The legacy `RHA1`, `RHA2`, `RHV1`, and `RHV2` proof envelopes are rejected;
existing data must not be relabeled or reinterpreted as this format.
The withdrawn ownership experiment and
[K18 readiness audit](../reports/k18-runner-readiness.md) describe the former
relation, not the resource requirements of this circuit.

## Proof envelope marker (2026-11-30)

Proof bytes, the envelope, the action-class length table, and plain action
inputs live in the engine-independent `proof-types` crate. `protocol::proof`
and the existing `circuit::proof` paths re-export the format types. Constructing
or decoding these types does not verify a proof. The envelope parser retains
its existing framing checks; transaction shape and engine verification still
enforce the exact class length and cryptographic validity separately.

Key generation, proving, individual verification, and batch verification stay
in `circuit`. Proving uses `ProvingKey::prove` or `prove_envelope`; verification
uses `VerifyingKey::verify` or `verify_envelope`. These engine operations are
no longer methods on the byte containers. The circuit constraints, public-input
row order, transcript, marker, size table, and deterministic proof/VK pins are
unchanged by this separation.

`protocol` has no default proof-engine feature. Its parsing, transaction shape,
fee rules, and signature checks build without `circuit`, `halo2_proofs`, or
`halo2_gadgets`. The optional `proof-engine` feature provides the builder and
proof-verification adapters; `chain`, `wallet`, and `runtime` request it
explicitly. Standalone P2P and storage builds do not request it. Protocol tests
enable it through a development dependency. Run
`python3 scripts/checks/check_crate_boundaries.py` to check the isolated graphs;
a workspace build alone cannot detect feature leakage from the full node.

The selected action-proof envelope is `KRYP || action_proof`, using the four
ASCII bytes `4b 52 59 50`. This replaces the former `RHA1` marker with the
Kryptos marker. Envelope parsing rejects missing or incorrect markers and an
empty proof body. The action proof must still have the
exact length assigned to its action class and pass proof verification.

The marker changes serialized transactions and complete block-body commitments.
The circuit relation, public inputs, Halo2 proof bytes, VK, fees, nullifier
rules, and note encryption are unaffected. Transaction IDs and signature
messages exclude the proof envelope, so they are unaffected for the same
effecting data; a digest of the full transaction encoding changes.

The chain rules digest already binds the proof marker and refuses databases
created with the former marker. This selects a new launch profile for both
networks; it does not define a height-based conversion or activate a migration
on a running public network. Preserve old databases and backups with their
matching software rather than rewriting stored markers or rules metadata.
Independent reviews before network activation remain required by
[CONTRIBUTING.md](../../CONTRIBUTING.md).

## Generator domains and regression history

The native curve code derives the value commitment generator under
`kryptos:Generator` and diversified bases under `kryptos:DiversifiedBase`.
The circuit's committed value-generator multiplication tables must use that
same generator. SpendAuth and commitment randomness use the RedPallas bases
from `reddsa`; those tables are unchanged by the domain update.

Regenerate all tables into a temporary file using the existing tool:

```sh
FIXED_BASE_TABLES_OUT=/tmp/kryptos-tables.rs cargo test -p circuit --test gen_tables --offline -- --ignored --nocapture
```

Copy the result into `crates/circuit/src/constants/tables.rs`, format it with
rustfmt, and run `cargo test -p circuit --lib --test fixed_bases --test prove`.
The generator searches deterministic window constants; do not edit them by hand.
`fixed_bases` checks every window against the native generator.

After the domain update the verifying-key pin is
`c6c4a8a4fec27ed24f3ad709f2a9a1c4f118ce37efdfdafa98e3195fb00fe4b0`.
The deterministic proof and transaction vectors also change because their
witness points, commitments, and proof transcript depend on these domains.
Update their pins only alongside verified generator/table changes, retaining
proof verification and invalid-input rejection checks.

This change alters cryptographic consensus and generated addresses. Existing
proofs, commitments, and addresses made under the previous domains are not
converted by table regeneration. The chain rules digest includes the verifying
key and refuses databases created under incompatible rules; this is a launch
parameter change, not a scheduled migration of existing funds.

## Mining proof regression (2026-11-20)

A native/circuit generator mismatch was reproduced by
`value_commit_v_tables_match_the_generator`: native value commitments used
`kryptos:Generator`, while the committed value-base windows still described the
previous generator. A prover can emit a proof from this inconsistent witness,
but verification rejects it, including locally mined coinbases.

Regenerating the tables changes only `VALUE_COMMIT_V_Z` and `VALUE_COMMIT_V_U`;
SpendAuth and randomness tables remain unchanged. Proof and transaction vector
pins are updated only after successful verification. The mainnet mining
regression `mainnet_mined_coinbase_proof_is_accepted` uses an easy PoW target
and imports a mined block through normal chain validation.

Rebuild node binaries after this fix. The verifying key and chain rules digest
change; retain existing databases rather than editing their rules metadata to
bypass an incompatibility error.

## Ownership and proof validation

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p circuit --lib --test fixed_bases --test prove --locked --offline -- --test-threads=2
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p protocol --lib --locked --offline builder::tests::payment_is_padded_to_two_actions_and_fully_verifies -- --exact --nocapture --test-threads=1
```

The malicious ownership witnesses must synthesize before their constraints are
checked. Identity points have a separate synthesis-rejection test. A foreign
Pallas recipient is tested with a consistent commitment, tree and public inputs
so that its ownership relation is the failing condition.

See the [soundness invariant and test map](../development/soundness-invariants.md)
for the circuit, protocol, and state checks that jointly enforce transaction
validity, the existing adversarial tests, and the remaining coverage work.
