# Pallas ownership circuit

The active action circuit uses `K = 12`. Diversified Pallas keys identify the
recipient and establish spend authority. ML-KEM protects encrypted capsule
payloads outside the proof circuit; neither ML-KEM key generation nor a hash of
an encapsulation key defines capsule ownership. See the
[composite-address design](../wallet/diversified-ml-kem-addresses.md).

For each spend the circuit constrains `pk_d = [ivk] g_d`, with
`ivk = Poseidon(ak.x, nk, rivk)`. The capsule commitment binds both coordinates
of `g_d` and `pk_d`, plus `value`, `rho`, `psi`, and `rcm`. Membership, nullifier,
randomized authorization, rho chaining and transaction balance remain proven.

| Actions | Proof bytes (excluding the `RHA1` envelope marker) |
| --- | ---: |
| 2 | 8,736 |
| 4 | 14,496 |
| 8 | 26,016 |
| 16 | 49,056 |

Transaction and encrypted-capsule encodings use version 1. The abandoned ek-only
version 2 and `RHA2` proofs are rejected; existing data must not be relabeled or
reinterpreted as this format. The retained
[ek-only ownership report](../reports/ek-only-ownership-validation.md) and
[K18 readiness audit](../reports/k18-runner-readiness.md) describe the former
relation, not the resource requirements of this circuit.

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
but verification rejects it, including locally mined capsulebases.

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
