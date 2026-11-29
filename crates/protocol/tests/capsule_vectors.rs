//! Fixed consensus encodings and native/circuit agreement for capsules.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::Write;

use circuit::action::{
    ActionCircuit, ActionWitness, CapsuleWitness, PublicInputs, SpendWitness, K,
};
use crypto::keys::{Diversifier, FullViewingKey, SpendingKey};
use crypto::merkle::MerkleTree;
use crypto::pallas;
use halo2_proofs::dev::MockProver;
use protocol::amount::RawCoin;
use protocol::capsule::{Capsule, RandomSeed, Rho};
use protocol::nullifier::Nullifier;

const SPEND_VALUE: u64 = 1_234_567_890;
const OUTPUT_VALUE: u64 = 123_456_789;

fn viewing_key() -> FullViewingKey {
    FullViewingKey::derive(&SpendingKey::from_bytes([0x11; 32])).unwrap()
}

fn capsule(fvk: &FullViewingKey, value: u64, rho: Rho, seed: u8) -> Capsule {
    let diversifier = Diversifier::from_bytes([0x22; 11]);
    let pk_d = fvk
        .incoming_viewing_key()
        .unwrap()
        .transmission_key(&diversifier)
        .unwrap();
    Capsule::new(
        diversifier,
        pk_d,
        RawCoin::from_raw(value).unwrap(),
        rho,
        RandomSeed::from_bytes([seed; 32]),
    )
    .unwrap()
}

fn spend_capsule(fvk: &FullViewingKey) -> Capsule {
    let nf = Nullifier::from_base(&pallas::Base::from(0x3141_5926_5358_9793));
    capsule(fvk, SPEND_VALUE, Rho::from_nullifier(&nf).unwrap(), 0x44)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(&mut out, "{byte:02x}").unwrap();
        out
    })
}

#[test]
fn fixed_capsule_commitment_and_nullifier_encodings() {
    // Every input is fixed: spending key 0x11*32, diversifier 0x22*11,
    // value 1_234_567_890, rho 0x3141592653589793, and rseed 0x44*32.
    // Hex strings encode canonical little-endian field bytes, not integers.
    let fvk = viewing_key();
    let spend = spend_capsule(&fvk);
    assert_eq!(
        hex(&spend.commitment().to_bytes()),
        "61440019569754664859528138ae75bdd405c89d03dd16e2ce5293ffe9d28f15"
    );
    assert_eq!(
        hex(&spend.nullifier(fvk.nk()).to_bytes()),
        "ba0c46184a2a4e3c4ee3419058e569246d676396f05cd920a7bea4a70618fd13"
    );
}

fn witness(capsule: &Capsule) -> CapsuleWitness {
    CapsuleWitness {
        g_d: capsule.diversifier().base().unwrap(),
        pk_d: *capsule.pk_d().as_point(),
        value: capsule.value().raw(),
        rho: *capsule.rho().inner(),
        psi: capsule.psi(),
        rcm: capsule.rseed().rcm(capsule.rho()).expose(),
    }
}

fn action() -> (ActionCircuit, PublicInputs) {
    let fvk = viewing_key();
    let spend = spend_capsule(&fvk);
    let nf = spend.nullifier(fvk.nk());
    let output = capsule(&fvk, OUTPUT_VALUE, Rho::from_nullifier(&nf).unwrap(), 0x55);
    let mut tree = MerkleTree::new();
    tree.append(pallas::Base::from(7)).unwrap();
    let position = tree.append(*spend.commitment().inner()).unwrap();
    tree.append(pallas::Base::from(9)).unwrap();
    let rcv = pallas::Scalar::from(17);
    let action = ActionWitness {
        spend: SpendWitness {
            capsule: witness(&spend),
            path: tree.path(position).unwrap(),
            ak: fvk.ak().to_point().unwrap(),
            nk: fvk.nk().expose(),
            rivk: fvk.rivk().expose(),
            alpha: pallas::Scalar::from(19),
        },
        output: witness(&output),
        rcv,
        transaction_net: SPEND_VALUE.abs_diff(OUTPUT_VALUE),
        transaction_rcv: rcv,
        transaction_negative: false,
    };
    let public = PublicInputs {
        // The expected outputs come from protocol::Capsule, independently
        // of the circuit witness's convenience hash methods.
        nf_old: nf.to_base().unwrap(),
        cmx_new: *output.commitment().inner(),
        ..PublicInputs::from_witness(tree.root(), &action).unwrap()
    };
    (ActionCircuit::new(action), public)
}

#[test]
fn native_capsule_commitments_and_nullifier_satisfy_action_circuit() {
    // The spend commitment is also checked through its real Merkle path.
    // This covers the production gadgets' input order and length domains
    // together with output-rho chaining and diversified ownership.
    let (circuit, public) = action();
    MockProver::run(K, &circuit, public.to_instance())
        .unwrap()
        .assert_satisfied();
}

#[test]
#[allow(clippy::arithmetic_side_effects)] // Field additions are modular.
fn action_circuit_rejects_incorrect_native_commitment_and_nullifier() {
    let (circuit, public) = action();
    for bad_public in [
        PublicInputs {
            cmx_new: public.cmx_new + pallas::Base::from(1),
            ..public
        },
        PublicInputs {
            nf_old: public.nf_old + pallas::Base::from(1),
            ..public
        },
    ] {
        assert!(MockProver::run(K, &circuit, bad_public.to_instance())
            .expect("an altered public hash must synthesize before constraint rejection")
            .verify()
            .is_err());
    }
}
