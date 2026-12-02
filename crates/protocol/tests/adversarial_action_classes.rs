//! Real protocol transfers bind every supported action class to the whole
//! transaction aggregate, its public fee, and both signature classes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Instant;

use circuit::proof::{proof_len, ProofBatch, ProvingKey, VerifyingKey};
use crypto::commitment::ValueCommitment;
use crypto::keys::{Diversifier, FullViewingKey, SpendingKey};
use crypto::merkle::MerkleTree;
use crypto::signature::{
    BatchVerifier, BindingSignature, BindingVerificationKey, SpendAuthSignature,
};
use protocol::address::KryptosAddress;
use protocol::amount::RawCoin;
use protocol::builder::{Builder, OutputInfo, SpendInfo};
use protocol::bytes::Encodable;
use protocol::consensus::BranchId;
use protocol::note::{Note, RandomSeed, Rho};
use protocol::transaction::{Anchor, Transaction};
use protocol::{validate, Error};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

const BRANCH: BranchId = BranchId::new(1);
const WRONG_BRANCH: BranchId = BranchId::new(2);
const FUNDING: u64 = 10_000_000;

fn amount(value: u64) -> RawCoin {
    RawCoin::from_raw(value).unwrap()
}

/// More than half a class of nonzero outputs forces that class while still
/// exercising padding. The sole real spend and every dummy spend share the
/// final anchor. Output values differ so this is not a repeated dummy fixture.
fn transfer_builder(class: usize, extra_output: u64, rng: &mut ChaCha20Rng) -> Builder {
    let sk = SpendingKey::random(rng);
    let fvk = FullViewingKey::derive(&sk).unwrap();
    let address = KryptosAddress::derive(&fvk, Diversifier::random(rng)).unwrap();
    let note = Note::new(
        *address.diversifier(),
        *address.pk_d(),
        amount(FUNDING),
        Rho::random(rng),
        RandomSeed::random(rng),
    )
    .unwrap();
    let mut tree = MerkleTree::new();
    let position = tree.append(*note.commitment().inner()).unwrap();
    let mut builder = Builder::new(Anchor::from_base(tree.root()));
    builder
        .add_spend(SpendInfo::new(sk, note, tree.path(position).unwrap()))
        .unwrap();

    let outputs = class.checked_div(2).unwrap().checked_add(1).unwrap();
    let fee = Transaction::default_fee_for_actions(class).unwrap();
    let mut remaining = FUNDING.checked_sub(fee.raw()).unwrap();
    for index in 0..outputs {
        let value = if index.checked_add(1).unwrap() == outputs {
            remaining.checked_add(extra_output).unwrap()
        } else {
            let value = 1_000u64.checked_add(u64::try_from(index).unwrap()).unwrap();
            remaining = remaining.checked_sub(value).unwrap();
            value
        };
        builder
            .add_output(OutputInfo::new(address.clone(), amount(value)))
            .unwrap();
    }
    builder
}

fn assert_invalid_proof(tx: &Transaction, vk: &VerifyingKey) {
    assert_eq!(
        validate::verify_proof(tx, vk),
        Err(Error::Circuit(circuit::Error::InvalidProof))
    );
}

fn assert_invalid_authorization(tx: &Transaction, vk: &VerifyingKey, rng: &mut ChaCha20Rng) {
    // Shape remains valid and proof acceptance isolates signature rejection.
    validate::check_structure(tx).unwrap();
    validate::verify_proof(tx, vk).unwrap();
    assert_eq!(
        validate::verify_transfer(tx, BRANCH, vk, rng),
        Err(Error::Crypto(crypto::Error::InvalidSignature))
    );
}

// Keep the classes in one test so an ordinary parallel test harness cannot
// accidentally run all four production provers at once.
#[test]
fn production_transfer_classes_bind_aggregate_balance_and_authorization() {
    let pk = ProvingKey::build().unwrap();
    let vk = pk.verifying_key();
    let mut all_signatures = BatchVerifier::new();
    let mut all_proofs = ProofBatch::new();
    let mut rng = ChaCha20Rng::seed_from_u64(0x4730_3500);

    for class in [2, 4, 8, 16] {
        let started = Instant::now();
        let fee = Transaction::default_fee_for_actions(class).unwrap();
        let unbalanced = transfer_builder(class, 1, &mut rng);
        assert_eq!(
            unbalanced.build_with_fee(fee, &pk, BRANCH, &mut rng),
            Err(Error::Unbalanced),
            "class {class}: an extra rawcoin must be rejected before proving"
        );

        let tx = transfer_builder(class, 0, &mut rng)
            .build_with_fee(fee, &pk, BRANCH, &mut rng)
            .unwrap();
        assert_eq!(tx.actions().len(), class);
        assert_eq!(tx.proof().as_bytes().len(), proof_len(class).unwrap());
        assert_eq!(Transaction::from_slice(&tx.to_vec()).unwrap(), tx);
        validate::verify_transfer(&tx, BRANCH, &vk, &mut rng).unwrap();

        let total = ValueCommitment::sum(tx.value_commitments());
        let public = tx.public_inputs(false).unwrap();
        assert!(public.iter().all(|p| p.cv_net_total == *total.as_point()));
        assert!(public
            .iter()
            .all(|p| p.net_sign == crypto::pallas::Base::one()));
        assert!(public.iter().any(|p| p.cv_net != p.cv_net_total));

        // A valid production proof cannot be reinterpreted as per-action
        // aggregate commitments, nor with only one action's aggregate changed.
        let mut local_aggregates = public.clone();
        for p in &mut local_aggregates {
            p.cv_net_total = p.cv_net;
        }
        assert_eq!(
            vk.verify(tx.proof(), &local_aggregates),
            Err(circuit::Error::InvalidProof)
        );
        let mut inconsistent_aggregate = public.clone();
        let first = inconsistent_aggregate.first_mut().unwrap();
        first.cv_net_total = first.cv_net;
        assert_ne!(first.cv_net_total, *total.as_point());
        assert_eq!(
            vk.verify(tx.proof(), &inconsistent_aggregate),
            Err(circuit::Error::InvalidProof)
        );

        // Every real/dummy action authorizes the complete transaction, and
        // the binding signature opens the sum at the declared fee only.
        let sighash = tx.sighash(BRANCH);
        let wrong_sighash = tx.sighash(WRONG_BRANCH);
        assert_ne!(sighash, wrong_sighash);
        for action in tx.actions() {
            action
                .body()
                .rk()
                .verify(&sighash, action.spend_auth_sig())
                .unwrap();
            assert_eq!(
                action
                    .body()
                    .rk()
                    .verify(&wrong_sighash, action.spend_auth_sig()),
                Err(crypto::Error::InvalidSignature)
            );
        }
        let bvk =
            BindingVerificationKey::from_commitments(tx.value_commitments(), fee.to_i64().unwrap())
                .unwrap();
        bvk.verify(&sighash, tx.binding_signature()).unwrap();
        assert_eq!(
            bvk.verify(&wrong_sighash, tx.binding_signature()),
            Err(crypto::Error::InvalidSignature)
        );
        let wrong_fee = amount(fee.raw().checked_add(1).unwrap());
        let wrong_bvk = BindingVerificationKey::from_commitments(
            tx.value_commitments(),
            wrong_fee.to_i64().unwrap(),
        )
        .unwrap();
        assert_eq!(
            wrong_bvk.verify(&sighash, tx.binding_signature()),
            Err(crypto::Error::InvalidSignature)
        );
        assert_eq!(
            validate::verify_transfer(&tx, WRONG_BRANCH, &vk, &mut rng),
            Err(Error::Crypto(crypto::Error::InvalidSignature))
        );

        let envelope = tx.action_proof_envelope().unwrap();
        let wrong_fee_tx = Transaction::new(
            *tx.anchor(),
            wrong_fee,
            tx.actions().to_vec(),
            envelope.clone(),
            *tx.binding_signature(),
        )
        .unwrap();
        assert_invalid_authorization(&wrong_fee_tx, &vk, &mut rng);

        let mut bad_actions = tx.actions().to_vec();
        let first = bad_actions.first_mut().unwrap();
        *first = first
            .body()
            .clone()
            .sign(SpendAuthSignature::from_bytes([0; 64]));
        let bad_spend_signature = Transaction::new(
            *tx.anchor(),
            fee,
            bad_actions,
            envelope.clone(),
            *tx.binding_signature(),
        )
        .unwrap();
        assert_invalid_authorization(&bad_spend_signature, &vk, &mut rng);
        let bad_binding_signature = Transaction::new(
            *tx.anchor(),
            fee,
            tx.actions().to_vec(),
            envelope.clone(),
            BindingSignature::from_bytes([0; 64]),
        )
        .unwrap();
        assert_invalid_authorization(&bad_binding_signature, &vk, &mut rng);

        let wrong_anchor = Transaction::new(
            Anchor::from_base(crypto::pallas::Base::from(99u64)),
            fee,
            tx.actions().to_vec(),
            envelope,
            *tx.binding_signature(),
        )
        .unwrap();
        validate::check_structure(&wrong_anchor).unwrap();
        assert_invalid_proof(&wrong_anchor, &vk);

        // Exercise the production block-style batching path as well as
        // standalone verification; mixed classes must coexist in one batch.
        validate::queue_transfer(&tx, BRANCH, &mut all_signatures, &mut all_proofs).unwrap();
        eprintln!(
            "protocol_action_class={class} semantic_checks=passed proof_bytes={} elapsed_seconds={:.3}",
            tx.proof().as_bytes().len(),
            started.elapsed().as_secs_f64()
        );
    }
    assert_eq!(all_proofs.len(), 4);
    all_signatures.verify(&mut rng).unwrap();
    all_proofs.verify(&vk).unwrap();
    eprintln!("protocol_action_classes=2,4,8,16 mixed_batch=passed");
}
