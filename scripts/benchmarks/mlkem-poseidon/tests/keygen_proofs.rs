use kryptos_mlkem_poseidon_research::{
    cbd_circuit::CbdCircuit,
    crypto::{poseidon_bytes, ROLE_G, ROLE_PRF, ROLE_XOF},
    encoding_circuit::KEY_BYTES,
    expansion::ExpansionCircuit,
    keygen_chain::KeygenFixture,
    keygen_proofs::{
        prove_keygen_chain, ComponentProof, KeygenProofBundle, KeygenVerifier, COMPONENTS, SUITE,
    },
    ntt_circuit::NttCircuit,
    sample_ntt::TRACE_BYTES,
    sample_ntt_circuit::SampleNttDecodeCircuit,
};
use pasta_curves::pallas::Base as Fp;

/// Genuine native-derived public instances with deliberately absent proofs.
/// Passing all graph links must never substitute for cryptographic verification.
fn unproved_bundle(fixture: &KeygenFixture) -> KeygenProofBundle {
    let mut instances = Vec::with_capacity(COMPONENTS);
    instances.push(ExpansionCircuit::new(fixture.seed, ROLE_G, 3, 4).public_instances());
    for row in 0..3 {
        for column in 0..3 {
            let nonce = column as u64 + ((row as u64) << 8);
            let expansion =
                ExpansionCircuit::new_seed_bound(fixture.rho, ROLE_XOF, nonce, TRACE_BYTES / 16)
                    .public_instances();
            let bytes = poseidon_bytes(&fixture.rho, ROLE_XOF, nonce, TRACE_BYTES)
                .try_into()
                .unwrap();
            let sampler = SampleNttDecodeCircuit::new_linked(bytes, expansion[4..].to_vec());
            instances.push(expansion);
            instances.push(sampler.public_instances());
        }
    }
    for nonce in 0..6 {
        let expansion =
            ExpansionCircuit::new_seed_bound(fixture.sigma, ROLE_PRF, 512 + nonce as u64, 8)
                .public_instances();
        let bytes = poseidon_bytes(&fixture.sigma, ROLE_PRF, 512 + nonce as u64, 128)
            .try_into()
            .unwrap();
        let cbd = CbdCircuit::new(bytes, expansion[4..].to_vec());
        instances.push(expansion);
        instances.push(cbd.public_instances());
        instances.push(NttCircuit::new(fixture.noise[nonce]).public_instances());
    }
    instances.push(fixture.matvec().public_instances());
    instances.push(fixture.encoding().public_instances());
    KeygenProofBundle {
        suite: SUITE.into(),
        components: instances
            .into_iter()
            .map(|instances| ComponentProof {
                instances,
                proof: Vec::new(),
            })
            .collect(),
    }
}

#[test]
fn verifier_rejects_malformed_bundles_and_linked_instances_without_proofs() {
    let verifier = KeygenVerifier::new().unwrap();
    let fixture = KeygenFixture::new([0x42; 32]).unwrap();
    let bundle = unproved_bundle(&fixture);
    assert_eq!(bundle.components.len(), COMPONENTS);
    assert_eq!(fixture.ek.len(), KEY_BYTES);

    // This reaches the actual G verifier, demonstrating that correct native
    // instances and equality links alone are insufficient.
    let error = verifier.verify(SUITE, &fixture.ek, &bundle).unwrap_err();
    assert!(error.starts_with("component 0 G:"), "{error}");

    let empty = KeygenProofBundle {
        suite: SUITE.into(),
        components: Vec::new(),
    };
    assert!(verifier.verify(SUITE, &fixture.ek, &empty).is_err());

    let mut missing = bundle.clone();
    missing.components.pop();
    assert!(verifier.verify(SUITE, &fixture.ek, &missing).is_err());
    let mut extra = bundle.clone();
    extra.components.push(ComponentProof::default());
    assert!(verifier.verify(SUITE, &fixture.ek, &extra).is_err());

    let mut wrong_suite = bundle.clone();
    wrong_suite.suite.push_str("-other");
    assert!(verifier.verify(SUITE, &fixture.ek, &wrong_suite).is_err());
    assert!(verifier
        .verify("other-suite", &fixture.ek, &bundle)
        .is_err());
    assert!(verifier
        .verify(SUITE, &fixture.ek[..KEY_BYTES - 1], &bundle)
        .is_err());
    let mut long_key = fixture.ek.clone();
    long_key.push(0);
    assert!(verifier.verify(SUITE, &long_key, &bundle).is_err());

    // Exercise every relation position, including the slicing boundaries used
    // by the graph verifier. Malformed shapes must return errors, never panic.
    for slot in 0..COMPONENTS {
        let mut truncated = bundle.clone();
        truncated.components[slot].instances.pop();
        let error = verifier.verify(SUITE, &fixture.ek, &truncated).unwrap_err();
        assert_eq!(
            error,
            format!("component {slot}: wrong public instance count")
        );

        let mut extended = bundle.clone();
        extended.components[slot].instances.push(Fp::from(0));
        let error = verifier.verify(SUITE, &fixture.ek, &extended).unwrap_err();
        assert_eq!(
            error,
            format!("component {slot}: wrong public instance count")
        );
    }
}

#[test]
#[ignore = "expensive: generates and verifies all 39 real component proofs"]
fn all_39_real_proofs_link_to_the_native_candidate_public_key() {
    let report = prove_keygen_chain([0x42; 32]).unwrap();
    assert_eq!(report.suite, SUITE);
    assert_eq!(report.real_proofs_verified, COMPONENTS);
    assert_eq!(report.verification.real_proofs_verified, COMPONENTS);
    assert_eq!(report.verification.public_instance_links_checked, 53);
    assert!(report.verification.expected_public_key_checked);
    assert_eq!(report.components.len(), COMPONENTS);
    assert_eq!(report.matrix_polynomials, 9);
    assert_eq!(report.noise_polynomials, 6);
    assert_eq!(report.ntt_polynomials, 6);
    assert_eq!(report.ek_bytes, KEY_BYTES);
    assert_eq!(report.bounded_sampler_bytes, TRACE_BYTES);
    assert!(report.native_candidate_ek_matches);
    assert!(report.bounded_seed_to_ek_real_proof);
    assert!(report.public_intermediates);
    assert!(!report.complete_hiding_keygen_proof);
    for (slot, component) in report.components.iter().enumerate() {
        assert_eq!(component.slot, slot);
        assert!(component.proof_bytes > 0);
        assert!(component.changed_input_rejected);
        assert!(component.changed_output_rejected);
    }
    assert_eq!(
        report.total_component_proof_bytes,
        report
            .components
            .iter()
            .map(|c| c.proof_bytes)
            .sum::<usize>()
    );
    assert!(report.rejections.valid_foreign_seed_component_verified);
    assert!(report.rejections.foreign_seed_component_rejected_by_chain);
    assert!(report.rejections.swapped_noise_nonce_rejected_by_key);
    assert!(report.rejections.swapped_matrix_coordinate_rejected_by_key);
    assert!(
        report
            .rejections
            .replaced_link_with_equal_endpoints_rejected
    );
    assert!(report.rejections.changed_proof_rejected);
    assert!(report.rejections.changed_expected_key_rejected);
    assert!(report.rejections.changed_suite_rejected);
    assert!(
        report
            .rejections
            .missing_extra_and_truncated_components_rejected
    );
}
