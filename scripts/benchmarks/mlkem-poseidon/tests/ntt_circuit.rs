use ff::Field;
use halo2_proofs::{dev::MockProver, plonk::Circuit};
use kryptos_mlkem_poseidon_research::ntt_circuit::{
    metrics, vendor_ntt, NttCircuit, Polynomial, MODULUS, PARAMETER_K,
};
use pasta_curves::pallas::Base as Fp;

fn fixture() -> Polynomial {
    std::array::from_fn(|index| {
        ((index * index * 17 + index * 397 + 41) % usize::from(MODULUS)) as u16
    })
}

fn accepted(circuit: &NttCircuit) -> bool {
    MockProver::run(PARAMETER_K, circuit, vec![circuit.public_instances()])
        .unwrap()
        .verify()
        .is_ok()
}

#[test]
fn forward_ntt_matches_vendor_for_boundaries_impulses_and_patterns() {
    let mut origin = [0; 256];
    origin[0] = 1;
    let mut tail = [0; 256];
    tail[255] = MODULUS - 1;
    for input in [[0; 256], [MODULUS - 1; 256], origin, tail, fixture()] {
        let circuit = NttCircuit::new(input);
        assert_eq!(circuit.output(), vendor_ntt(&input));
        let instances = circuit.public_instances();
        assert_eq!(instances.len(), 512);
        assert_eq!(instances[255], Fp::from(u64::from(input[255])));
        assert_eq!(instances[256], Fp::from(u64::from(circuit.output()[0])));
        assert!(accepted(&circuit));
    }
}

#[test]
fn forward_ntt_rejects_changed_public_input_and_output() {
    let circuit = NttCircuit::new(fixture());
    for index in [0, 127, 255, 256, 383, 511] {
        let mut changed = circuit.public_instances();
        changed[index] += Fp::ONE;
        assert!(MockProver::run(PARAMETER_K, &circuit, vec![changed])
            .unwrap()
            .verify()
            .is_err());
    }
    let mut wrong = circuit.output();
    wrong[173] = (wrong[173] + 1) % MODULUS;
    assert!(!accepted(&circuit.with_output_override(wrong)));
}

#[test]
fn forward_ntt_rejects_noncanonical_input_and_output_aliases() {
    for value in [MODULUS, MODULUS + 1, 4095, u16::MAX] {
        let mut input = fixture();
        input[19] = value;
        assert!(!accepted(&NttCircuit::new(input)));
    }
    let circuit = NttCircuit::new(fixture());
    let mut output = circuit.output();
    output[71] += MODULUS;
    assert!(!accepted(&circuit.with_output_override(output)));
}

#[test]
fn forward_ntt_rejects_intermediate_butterfly_and_quotient_mutations() {
    let circuit = NttCircuit::new(fixture());
    // Corrupt both an early and a final-layer butterfly. Later witnesses are
    // recomputed from the altered values, so detection requires constrained
    // local arithmetic or its fixed final output, not an unlinked host trace.
    for ordinal in [0, 382, 895] {
        assert!(!accepted(
            &circuit.clone().with_butterfly_override(ordinal, [42, 73])
        ));
    }
    for quotients in [[0, 0], [-1, 0], [4096, 0], [i64::MAX, 0]] {
        assert!(!accepted(
            &circuit.clone().with_quotient_override(0, quotients)
        ));
    }
}

#[test]
fn forward_ntt_layout_is_fixed_and_reports_bounded_arithmetic() {
    let layout = metrics().unwrap();
    assert_eq!(layout.k, PARAMETER_K);
    assert_eq!(layout.coefficients, 256);
    assert_eq!(layout.stages, 7);
    assert_eq!(layout.butterflies, 896);
    assert_eq!(layout.public_instances, 512);
    assert_eq!(layout.rows, 4736);
    assert_eq!(layout.advice_columns, 26);
    assert_eq!(layout.lookups, 0);
    assert_eq!(layout.degree, 3);
    assert!(layout.rows < 1 << layout.k);
    // Unknown witnesses preserve all selectors, constants and copy wiring.
    let blank = NttCircuit::new(fixture()).without_witnesses();
    let blank_cost = halo2_proofs::dev::CircuitCost::<pasta_curves::vesta::Point, _>::measure(
        PARAMETER_K,
        &blank,
    );
    assert_eq!(
        usize::from(blank_cost.proof_size(1)),
        layout.calculated_proof_bytes
    );
}
