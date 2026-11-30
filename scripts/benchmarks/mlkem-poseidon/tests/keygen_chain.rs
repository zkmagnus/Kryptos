use ff::Field;
use kryptos_mlkem_poseidon_research::keygen_chain::{
    require_link, verify_mock_chain, KeygenFixture,
};
use kryptos_mlkem_poseidon_research::{encoding_circuit::EncodingCircuit, ntt_circuit::NttCircuit};
use pasta_curves::pallas::Base as Fp;

#[test]
fn all_matrix_and_noise_polynomials_chain_through_ntt_to_encoded_key() {
    let report = verify_mock_chain([0x42; 32]).unwrap();
    assert_eq!(report.component_relations_checked, 39);
    assert_eq!(report.ek_bytes, 1184);
    assert!(report.native_candidate_ek_matches);
    assert!(!report.complete_hiding_keygen_proof);
}

#[test]
fn full_candidate_assembly_matches_vendor_for_distinct_seeds() {
    for seed in [[0; 32], [0xff; 32], std::array::from_fn(|i| i as u8)] {
        let fixture = KeygenFixture::new(seed).unwrap();
        assert_eq!(fixture.ek.len(), 1184);
        // Distinct row/column matrix addressing is checked by independent native
        // keygen in the constructor, rather than only a symmetric (0,0) entry.
        assert_ne!(fixture.matrix[0][1], fixture.matrix[1][0]);
    }
}

#[test]
fn composition_rejects_foreign_reordered_and_truncated_public_links() {
    let a = [Fp::from(1), Fp::from(2), Fp::from(3)];
    assert!(require_link("same", &a, &a).is_ok());
    assert!(require_link("foreign", &a, &[a[0], a[1], a[2] + Fp::ONE]).is_err());
    assert!(require_link("reordered", &a, &[a[1], a[0], a[2]]).is_err());
    assert!(require_link("truncated", &a, &a[..2]).is_err());
}

#[test]
fn real_component_interfaces_reject_foreign_seeds_nonces_and_matrix_coordinates() {
    let fixture = KeygenFixture::new([0x42; 32]).unwrap();
    let foreign = KeygenFixture::new([0x24; 32]).unwrap();
    let matvec = fixture.matvec().public_instances();
    let ntt = NttCircuit::new(fixture.noise[0]).public_instances();
    let wrong_nonce = NttCircuit::new(fixture.noise[1]).public_instances();
    let foreign_ntt = NttCircuit::new(foreign.noise[0]).public_instances();
    assert!(require_link("noise0", &ntt[256..], &matvec[2304..2560]).is_ok());
    assert!(require_link(
        "swapped noise nonce",
        &wrong_nonce[256..],
        &matvec[2304..2560]
    )
    .is_err());
    assert!(require_link("foreign seed NTT", &foreign_ntt[256..], &matvec[2304..2560]).is_err());
    // A[0][1] and A[1][0] must not be interchangeable at the verifier link.
    let transposed: Vec<_> = fixture.matrix[1][0]
        .iter()
        .map(|&v| Fp::from(u64::from(v)))
        .collect();
    assert!(require_link("swapped matrix coordinate", &transposed, &matvec[256..512]).is_err());
    let encoded = fixture.encoding().public_instances();
    let foreign_rho = EncodingCircuit::new(fixture.public_hat, foreign.rho).public_instances();
    assert!(require_link(
        "foreign rho suffix",
        &encoded[768..772],
        &foreign_rho[768..772]
    )
    .is_err());
    assert!(require_link("wrong t_hat offset", &matvec[3072..3840], &encoded[..768]).is_err());
}
