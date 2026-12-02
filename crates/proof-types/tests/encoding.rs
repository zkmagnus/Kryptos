//! Format regressions that run without the proof engine.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use crypto::curve::Generator;
use crypto::poseidon::affine_coords;
use proof_types::action::{rows, PublicInputs};
use proof_types::{proof_len, ActionProofEnvelope, Error, Fp, Proof, ACTION_PROOF_MAGIC};

#[test]
fn envelope_has_the_exact_existing_marker_and_payload() {
    let proof = Proof::from_bytes(vec![0x00, 0x80, 0xff]);
    let envelope = ActionProofEnvelope::new(&proof).unwrap();
    assert_eq!(envelope.as_bytes(), b"KRYP\x00\x80\xff");
    assert_eq!(envelope.proof().unwrap(), proof);
    assert_eq!(
        ActionProofEnvelope::from_bytes(envelope.as_bytes().to_vec()).unwrap(),
        envelope
    );
}

#[test]
fn decoding_checks_framing_without_claiming_to_verify_a_proof() {
    // Existing framing accepts every nonempty payload. Action-class lengths
    // and cryptographic validity remain separate transaction/engine checks.
    for length in [1, 3, 8_735, 8_736, 8_737] {
        let proof = Proof::from_bytes(vec![0xa5; length]);
        let envelope = ActionProofEnvelope::new(&proof).unwrap();
        assert_eq!(envelope.as_bytes().len(), 4 + length);
        assert_eq!(
            ActionProofEnvelope::from_bytes(envelope.as_bytes().to_vec())
                .unwrap()
                .proof()
                .unwrap(),
            proof
        );
    }
    assert_eq!(
        ActionProofEnvelope::new(&Proof::from_bytes(vec![])),
        Err(Error::CountMismatch)
    );
}

#[test]
fn empty_truncated_and_legacy_envelopes_are_rejected() {
    for length in 0..=ACTION_PROOF_MAGIC.len() {
        assert_eq!(
            ActionProofEnvelope::from_bytes(ACTION_PROOF_MAGIC[..length].to_vec()),
            Err(Error::InvalidProof)
        );
    }
    for marker in [b"RHA1", b"RHA2", b"RHV1", b"RHV2", b"kryp", b"KRYP"] {
        let mut bytes = marker.to_vec();
        bytes.push(1);
        assert_eq!(
            ActionProofEnvelope::from_bytes(bytes).is_ok(),
            marker == b"KRYP"
        );
    }
}

#[test]
fn proof_lengths_preserve_exactly_the_four_consensus_classes() {
    for (actions, expected) in [(2, 8_736), (4, 14_496), (8, 26_016), (16, 49_056)] {
        assert_eq!(proof_len(actions), Some(expected));
        let raw = Proof::from_bytes(vec![0x80; expected]);
        let envelope = ActionProofEnvelope::new(&raw).unwrap();
        assert_eq!(envelope.as_bytes().len(), expected + 4);
        assert_eq!(envelope.proof().unwrap().as_bytes(), raw.as_bytes());
    }
    for actions in [0, 1, 3, 5, 15, 17, usize::MAX] {
        assert_eq!(proof_len(actions), None);
    }
}

#[test]
fn public_input_rows_keep_the_existing_statement_order() {
    let public = PublicInputs {
        anchor: Fp::from(11),
        nf_old: Fp::from(12),
        rk: Generator::SpendAuth.point(),
        cmx_new: Fp::from(13),
        cv_net: Generator::ValueCommitValue.point(),
        cv_net_total: Generator::ValueCommitRandom.point(),
        net_sign: -Fp::one(),
    };
    let (rk_x, rk_y) = affine_coords(&public.rk);
    let (cv_x, cv_y) = affine_coords(&public.cv_net);
    let (total_x, total_y) = affine_coords(&public.cv_net_total);
    let instance = public.to_instance();
    assert_eq!(instance.len(), 1);
    assert_eq!(instance[0].len(), rows::COUNT);
    assert_eq!(
        instance[0],
        vec![
            Fp::from(11),
            Fp::from(12),
            rk_x,
            rk_y,
            Fp::from(13),
            cv_x,
            cv_y,
            total_x,
            total_y,
            -Fp::one(),
        ]
    );
}
