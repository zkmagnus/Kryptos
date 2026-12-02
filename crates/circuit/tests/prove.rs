//! End-to-end proving and verifying with the real prover. Slow in debug
//! builds; run with `--release` for realistic timings.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Instant;

use circuit::action::{ActionWitness, NoteWitness, PublicInputs, SpendWitness};
use circuit::proof::{proof_len, ActionProofEnvelope, Proof, ProofBatch, ProvingKey};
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

/// Typed, on-curve public-input mutations. Raw independent x/y changes are
/// covered by the action circuit's `MockProver` regression.
#[allow(clippy::arithmetic_side_effects)] // field and curve operations are modular
fn public_input_mutations(public: &PublicInputs) -> [(&'static str, PublicInputs); 12] {
    let generator = pallas::Point::generator();
    let mut mutated = [*public; 12];
    mutated[0].anchor += Fp::one();
    mutated[1].nf_old += Fp::one();
    mutated[2].rk += generator;
    mutated[3].rk = -public.rk;
    mutated[4].cmx_new += Fp::one();
    mutated[5].cv_net += generator;
    mutated[6].cv_net = -public.cv_net;
    mutated[7].cv_net_total += generator;
    mutated[8].cv_net_total = -public.cv_net_total;
    mutated[9].net_sign = Fp::zero();
    mutated[10].net_sign = Fp::from(2);
    mutated[11].net_sign = -public.net_sign;
    let labels = [
        "anchor",
        "nullifier",
        "rk",
        "rk y",
        "output commitment",
        "cv_net",
        "cv_net y",
        "aggregate",
        "aggregate y",
        "sign zero",
        "sign two",
        "sign flipped",
    ];
    core::array::from_fn(|i| (labels[i], mutated[i]))
}

#[test]
fn two_action_proof_roundtrips_and_rejects_wrong_inputs() {
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let started = Instant::now();
    let pk = ProvingKey::build().unwrap();
    let vk = pk.verifying_key();
    eprintln!("keygen: {:?}", started.elapsed());
    eprintln!(
        "verifying key vector: {}",
        crypto::encoding::to_hex(&crypto::hash::blake2b_short(
            crypto::hash::PIN,
            &[vk.pinned_description().as_bytes()],
        ))
    );

    let (mut w1, p1) = action(&mut rng, 1_000);
    let (mut w2, p2) = action(&mut rng, 0);
    let total_net = w1.transaction_net + w2.transaction_net;
    let total_rcv = w1.rcv + w2.rcv;
    for witness in [&mut w1, &mut w2] {
        witness.transaction_net = total_net;
        witness.transaction_rcv = total_rcv;
        witness.transaction_negative = false;
    }
    let p1 = PublicInputs::from_witness(p1.anchor, &w1).unwrap();
    let p2 = PublicInputs::from_witness(p2.anchor, &w2).unwrap();

    let started = Instant::now();
    let proof = pk.prove(&[w1, w2], &[p1, p2], &mut rng).unwrap();
    let proved = started.elapsed();
    let proof_digest = crypto::encoding::to_hex(&crypto::hash::blake2b_short(
        crypto::hash::PIN,
        &[proof.as_bytes()],
    ));
    eprintln!("proof vector: {}", proof_digest);
    eprintln!(
        "prove 2 actions: {:?}, {} bytes",
        proved,
        proof.as_bytes().len()
    );

    let started = Instant::now();
    assert!(vk.verify(&proof, &[p1, p2]).is_ok());
    let envelope = ActionProofEnvelope::new(&proof).unwrap();
    assert_eq!(envelope.proof().unwrap(), proof);
    assert!(vk.verify_envelope(&envelope, &[p1, p2]).is_ok());
    eprintln!("verify: {:?}", started.elapsed());
    assert_eq!(proof_len(2), Some(proof.as_bytes().len()));

    let mut batch = ProofBatch::new();
    batch.add(&proof, &[p1, p2]).unwrap();
    batch.add(&proof, &[p1, p2]).unwrap();
    assert_eq!(batch.len(), 2);
    let started = Instant::now();
    assert!(batch.verify(&vk).is_ok());
    eprintln!("batch verify x2: {:?}", started.elapsed());

    let mut bad = ProofBatch::new();
    bad.add(&proof, &[p1, p2]).unwrap();
    bad.add(&proof, &[p2, p1]).unwrap();
    assert!(matches!(bad.verify(&vk), Err(Error::InvalidProof)));

    let wrong = PublicInputs {
        nf_old: p1.nf_old + Fp::one(),
        ..p1
    };
    assert!(matches!(
        vk.verify(&proof, &[wrong, p2]),
        Err(Error::InvalidProof)
    ));
    assert!(matches!(
        vk.verify(&proof, &[p2, p1]),
        Err(Error::InvalidProof)
    ));
    assert!(matches!(vk.verify(&proof, &[]), Err(Error::CountMismatch)));

    // Reuse one genuine proof for bounded single/batch differential checks.
    for (label, mutated) in public_input_mutations(&p1) {
        assert_ne!(mutated, p1, "mutation must change {label}");
        assert!(
            matches!(vk.verify(&proof, &[mutated, p2]), Err(Error::InvalidProof)),
            "single verifier must reject changed {label}"
        );
        let mut batch = ProofBatch::new();
        batch.add(&proof, &[p1, p2]).unwrap();
        batch.add(&proof, &[mutated, p2]).unwrap();
        assert!(
            matches!(batch.verify(&vk), Err(Error::InvalidProof)),
            "batch verifier must reject changed {label} alongside a valid proof"
        );
    }
    assert!(vk.verify(&proof, &[p1, p2]).is_ok());

    let tampered = Proof::from_bytes({
        let mut bytes = proof.as_bytes().to_vec();
        bytes[10] ^= 1;
        bytes
    });
    assert!(vk.verify(&tampered, &[p1, p2]).is_err());

    let truncated = Proof::from_bytes(proof.as_bytes()[..proof.as_bytes().len() - 1].to_vec());
    assert!(vk.verify(&truncated, &[p1, p2]).is_err());
    eprintln!("two_action_semantic_checks=passed");
    assert_eq!(
        proof_digest,
        "12f8934b1853e45986335ca546262da261ac856e2cae7497f93e82d183e17e8d"
    );
}

#[test]
fn mismatched_counts_are_rejected_before_proving() {
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    let pk = ProvingKey::build().unwrap();
    let (w, p) = action(&mut rng, 7);
    assert!(matches!(
        pk.prove(std::slice::from_ref(&w), &[p, p], &mut rng),
        Err(Error::CountMismatch)
    ));
    assert!(matches!(
        pk.prove(&[], &[], &mut rng),
        Err(Error::CountMismatch)
    ));
    assert!(matches!(
        pk.prove(std::slice::from_ref(&w), std::slice::from_ref(&p), &mut rng),
        Err(Error::CountMismatch)
    ));
}

/// Measures extracting a verifying key from an already-built proving key.
/// Run with `cargo test --release -p circuit --test prove verifying_key_extraction_cost -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, not a check"]
fn verifying_key_extraction_cost() {
    let pk = ProvingKey::build().unwrap();
    let mut samples = Vec::new();
    let mut expected = None;
    for _ in 0..7 {
        let started = Instant::now();
        let vk = std::hint::black_box(pk.verifying_key());
        samples.push(started.elapsed());
        let description = vk.pinned_description();
        if let Some(expected) = &expected {
            assert_eq!(&description, expected);
        } else {
            expected = Some(description);
        }
    }
    samples.sort_unstable();
    eprintln!(
        "verifying key extraction: median {:?}; samples {samples:?}",
        samples[3]
    );
}

/// Prints proof size and timing per action class. Run with
/// `cargo test --release -p circuit --test prove -- --ignored --nocapture`.
#[test]
#[ignore = "measurement, not a check"]
fn proof_size_per_action_class() {
    let mut rng = ChaCha20Rng::seed_from_u64(3);
    let pk = ProvingKey::build().unwrap();
    let vk = pk.verifying_key();
    for class in [2usize, 4, 8, 16] {
        let (witnesses, public): (Vec<_>, Vec<_>) =
            (0..class).map(|_| action(&mut rng, 10)).unzip();
        let started = Instant::now();
        let proof = pk.prove(&witnesses, &public, &mut rng).unwrap();
        let proved = started.elapsed();
        let started = Instant::now();
        vk.verify(&proof, &public).unwrap();
        eprintln!(
            "class {class:>2}: {} bytes, prove {proved:?}, verify {:?}",
            proof.as_bytes().len(),
            started.elapsed()
        );
        assert_eq!(proof_len(class), Some(proof.as_bytes().len()));
    }
}
