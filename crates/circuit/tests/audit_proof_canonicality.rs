//! End-to-end proving and verifying with the real prover. Slow in debug
//! builds; run with `--release` for realistic timings.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use circuit::action::{ActionWitness, NoteWitness, PublicInputs, SpendWitness};
use circuit::proof::{Proof, ProofBatch, ProvingKey};
use circuit::{Error, Fp};
use crypto::keys::{Diversifier, FullViewingKey, SpendingKey};
use crypto::merkle::MerkleTree;
use crypto::pallas;
use ff::Field;
use group::Group;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

/// A real spend of `value` by a fresh key, with its public inputs.
fn action(rng: &mut ChaCha20Rng, value: u64) -> (ActionWitness, PublicInputs) {
    let fvk = FullViewingKey::derive(&SpendingKey::random(rng)).unwrap();
    let d = Diversifier::random(rng);
    let note = NoteWitness {
        g_d: d.base().unwrap(),
        pk_d: *fvk
            .incoming_viewing_key()
            .unwrap()
            .transmission_key(&d)
            .unwrap()
            .as_point(),
        value,
        rho: Fp::random(&mut *rng),
        psi: Fp::random(&mut *rng),
        rcm: Fp::random(&mut *rng),
    };
    let mut tree = MerkleTree::new();
    let position = tree.append(note.commitment()).unwrap();
    let spend = SpendWitness {
        note,
        path: tree.path(position).unwrap(),
        ak: fvk.ak().to_point().unwrap(),
        nk: fvk.nk().expose(),
        rivk: fvk.rivk().expose(),
        alpha: pallas::Scalar::random(&mut *rng),
    };
    let mut output = NoteWitness {
        g_d: pallas::Point::random(&mut *rng),
        pk_d: pallas::Point::random(&mut *rng),
        value: value / 2,
        rho: Fp::zero(),
        psi: Fp::random(&mut *rng),
        rcm: Fp::random(&mut *rng),
    };
    output.rho = spend.nullifier();
    let rcv = pallas::Scalar::random(&mut *rng);
    let transaction_net = value - output.value;
    let witness = ActionWitness {
        spend,
        output,
        rcv,
        transaction_net,
        transaction_rcv: rcv,
        transaction_negative: false,
    };
    let public = PublicInputs::from_witness(tree.root(), &witness).unwrap();
    (witness, public)
}

#[test]
fn audit_real_proof_rejects_unconsumed_suffix_in_single_and_batch_verifiers() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xA0D17);
    let pk = ProvingKey::build().unwrap();
    let vk = pk.verifying_key();
    let (mut w1, _) = action(&mut rng, 1000);
    let (mut w2, _) = action(&mut rng, 0);
    let net = w1.transaction_net + w2.transaction_net;
    let rcv = w1.rcv + w2.rcv;
    for w in [&mut w1, &mut w2] {
        w.transaction_net = net;
        w.transaction_rcv = rcv;
    }
    let p1 = PublicInputs::from_witness(Fp::zero(), &w1).unwrap();
    let p2 = PublicInputs::from_witness(Fp::zero(), &w2).unwrap();
    // The first path must reach its actual tree root for a nonzero note.
    let p1 = PublicInputs {
        anchor: w1.spend.path.root(&w1.spend.note.commitment()),
        ..p1
    };
    let proof = pk.prove(&[w1, w2], &[p1, p2], &mut rng).unwrap();
    assert!(vk.verify(&proof, &[p1, p2]).is_ok());
    let original_len = proof.as_bytes().len();
    let mut bytes = proof.as_bytes().to_vec();
    bytes.extend_from_slice(b"unconsumed audit suffix");
    let suffixed = Proof::from_bytes(bytes);
    assert!(suffixed.as_bytes().len() > original_len);
    assert!(matches!(
        vk.verify(&suffixed, &[p1, p2]),
        Err(Error::InvalidProof)
    ));
    assert!(vk.verify(&proof, &[p1, p2]).is_ok());
    let mut batch = ProofBatch::new();
    assert!(matches!(
        batch.add(&suffixed, &[p1, p2]),
        Err(Error::InvalidProof)
    ));
    assert!(batch.is_empty());
    batch.add(&proof, &[p1, p2]).unwrap();
    batch
        .verify(&vk)
        .expect("canonical proof verifies in batch");
    println!(
        "audit_canonicality original_bytes={original_len} suffixed_bytes={} single=rejected batch=rejected",
        suffixed.as_bytes().len()
    );
}
