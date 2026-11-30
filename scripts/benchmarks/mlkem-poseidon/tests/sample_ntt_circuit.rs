use ff::Field;
use halo2_proofs::dev::MockProver;
use kryptos_mlkem_poseidon_research::{
    crypto::{poseidon_bytes, ROLE_XOF},
    expansion::ExpansionCircuit,
    sample_ntt::{fixture_seed, TRACE_BYTES},
    sample_ntt_circuit::{metrics, verify_fixture, SampleNttDecodeCircuit},
};
use pasta_curves::pallas::Base as Fp;

#[test]
fn fixed_trace_decoder_circuit_binds_bytes_candidates_and_acceptance() {
    let mut bytes = [0u8; TRACE_BYTES];
    bytes[..3].copy_from_slice(&[1, 0x0d, 0xd0]);
    bytes[3..6].copy_from_slice(&[0, 0x1d, 0xd0]);
    verify_fixture(bytes).unwrap();

    let circuit = SampleNttDecodeCircuit::new(bytes);
    let expected = circuit.public_instances();
    assert_eq!(expected[768], Fp::from(3329));
    assert_eq!(expected[768 + 1], Fp::from(3328));
    assert_eq!(expected[768 + 512], Fp::ZERO);
    assert_eq!(expected[768 + 512 + 1], Fp::ONE);
    assert_eq!(expected[1792], Fp::from(3328));
    assert_eq!(expected[1793], Fp::from(3328));
    for changed_instance in [0, 768, 768 + 512 + 7, 1792] {
        let mut public = expected.clone();
        public[changed_instance] += Fp::ONE;
        let prover = MockProver::run(16, &circuit, vec![public]).unwrap();
        assert!(
            prover.verify().is_err(),
            "instance {changed_instance} accepted"
        );
    }
}

#[test]
fn fixed_trace_decoder_rejects_exhaustion_before_256_coefficients() {
    let circuit = SampleNttDecodeCircuit::new([0xff; TRACE_BYTES]);
    let instances = circuit.public_instances();
    let prover = MockProver::run(16, &circuit, vec![instances]).unwrap();
    assert!(prover.verify().is_err());
}

#[test]
fn expansion_limbs_bind_decoder_bytes_and_selected_order() {
    let seed = fixture_seed(17);
    let nonce = 0x0100;
    let stream: [u8; TRACE_BYTES] = poseidon_bytes(&seed, ROLE_XOF, nonce, TRACE_BYTES)
        .try_into()
        .unwrap();
    let expansion = ExpansionCircuit::new(seed, ROLE_XOF, nonce, TRACE_BYTES / 16);
    let limbs = expansion.public_instances();
    let expansion_prover = MockProver::run(18, &expansion, vec![limbs.clone()]).unwrap();
    assert!(expansion_prover.verify().is_ok());

    let circuit = SampleNttDecodeCircuit::new_linked(stream, limbs.clone());
    let instances = circuit.public_instances();
    assert_eq!(instances.len(), 96 + 512 + 512 + 256);
    let decoder_prover = MockProver::run(16, &circuit, vec![instances.clone()]).unwrap();
    assert!(decoder_prover.verify().is_ok());

    let mut changed_stream = stream;
    changed_stream[37] ^= 1;
    let changed =
        SampleNttDecodeCircuit::new_linked(stream, limbs).with_byte_override(changed_stream);
    let changed_prover = MockProver::run(16, &changed, vec![instances]).unwrap();
    assert!(changed_prover.verify().is_err());
}

#[test]
fn fixed_trace_decoder_layout_has_explicit_scope_and_cost() {
    let metrics = metrics().unwrap();
    assert!(metrics.scope.contains("ordered_first_256_selection"));
    assert!(metrics
        .linked_scope
        .contains("shared_poseidon_output_limbs"));
    assert_eq!(metrics.triples, 256);
    assert_eq!(metrics.candidates, 512);
    assert_eq!(metrics.public_instances, 2048);
    assert_eq!(metrics.linked_public_instances, 1376);
    assert!(metrics.rows > 20_000);
    assert!(metrics.rows < (1 << metrics.k));
    assert!(metrics.linked_rows >= metrics.rows);
    assert!(metrics.rows < (1 << metrics.k));
    assert_eq!(metrics.lookups, 0);
}
