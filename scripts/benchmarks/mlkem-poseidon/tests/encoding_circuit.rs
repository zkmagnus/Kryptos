use ff::Field;
use halo2_proofs::{dev::MockProver, plonk::Circuit};
use kryptos_mlkem_poseidon_research::encoding_circuit::{
    metrics, vendor_encode, EncodingCircuit, COEFFICIENTS, ENCODED_COEFFICIENT_BYTES, KEY_BYTES,
    PARAMETER_K, RHO_LIMBS,
};
use pasta_curves::pallas::Base as Fp;

fn fixture() -> ([[u16; 256]; 3], [u8; 32]) {
    (
        std::array::from_fn(|poly| {
            std::array::from_fn(|index| ((poly * 997 + index * 67) % 3329) as u16)
        }),
        std::array::from_fn(|index| (index * 7 + 1) as u8),
    )
}

fn verifies(circuit: &EncodingCircuit) -> bool {
    MockProver::run(PARAMETER_K, circuit, vec![circuit.public_instances()])
        .unwrap()
        .verify()
        .is_ok()
}

#[test]
fn public_key_encoding_matches_vendored_u12_and_rho_order() {
    let (coefficients, rho) = fixture();
    for (coefficients, rho) in [
        (coefficients, rho),
        ([[0; 256]; 3], [0; 32]),
        ([[3328; 256]; 3], [0xff; 32]),
        (
            std::array::from_fn(|poly| {
                std::array::from_fn(|index| {
                    [0, 1, 15, 16, 255, 256, 3327, 3328][(poly + index) % 8]
                })
            }),
            [0x80; 32],
        ),
    ] {
        let circuit = EncodingCircuit::new(coefficients, rho);
        assert_eq!(circuit.output(), vendor_encode(&coefficients, &rho));
        assert_eq!(&circuit.output()[ENCODED_COEFFICIENT_BYTES..], &rho);
        assert_eq!(
            circuit.public_instances().len(),
            COEFFICIENTS + RHO_LIMBS + KEY_BYTES
        );
        assert!(verifies(&circuit));
    }
}

#[test]
fn public_key_encoding_rejects_changed_public_inputs_and_outputs() {
    let (coefficients, rho) = fixture();
    let circuit = EncodingCircuit::new(coefficients, rho);
    let expected = circuit.public_instances();
    for index in [
        0,
        255,
        COEFFICIENTS - 1,
        COEFFICIENTS,
        COEFFICIENTS + 3,
        COEFFICIENTS + RHO_LIMBS,
        COEFFICIENTS + RHO_LIMBS + KEY_BYTES - 1,
    ] {
        let mut changed = expected.clone();
        changed[index] += Fp::ONE;
        assert!(
            MockProver::run(PARAMETER_K, &circuit, vec![changed])
                .unwrap()
                .verify()
                .is_err(),
            "accepted changed instance {index}"
        );
    }
}

#[test]
fn public_key_encoding_rejects_coordinated_noncanonical_coefficient_and_bytes() {
    let (mut coefficients, rho) = fixture();
    for value in [3329, 3330, 4095, 4096, u16::MAX] {
        coefficients[0][0] = value;
        let circuit = EncodingCircuit::new(coefficients, rho);
        assert!(
            !verifies(&circuit),
            "accepted noncanonical coefficient {value}"
        );
    }
}

#[test]
fn public_key_encoding_rejects_mutated_output_witness_and_reversed_nibbles() {
    let (coefficients, rho) = fixture();
    let circuit = EncodingCircuit::new(coefficients, rho);
    for byte_index in [0, 1, 2, ENCODED_COEFFICIENT_BYTES, KEY_BYTES - 1] {
        let mut bytes = circuit.output();
        bytes[byte_index] ^= 1;
        assert!(!verifies(&circuit.clone().with_bytes_override(bytes)));
    }
    let mut bytes = circuit.output();
    // The middle byte holds high nibble(c0) in its low half, low nibble(c1)
    // in its high half. Swapping the halves must not be accepted.
    bytes[1] = bytes[1].rotate_left(4);
    assert_ne!(bytes, circuit.output());
    assert!(!verifies(&circuit.with_bytes_override(bytes)));
}

#[test]
fn public_key_encoding_rejects_nonbyte_public_alias() {
    let (coefficients, rho) = fixture();
    let circuit = EncodingCircuit::new(coefficients, rho);
    let mut instances = circuit.public_instances();
    instances[COEFFICIENTS + RHO_LIMBS] = Fp::from(256);
    assert!(MockProver::run(PARAMETER_K, &circuit, vec![instances])
        .unwrap()
        .verify()
        .is_err());
}

#[test]
fn public_key_encoding_has_fixed_witness_free_layout() {
    let result = metrics().unwrap();
    assert_eq!(result.coefficients, 768);
    assert_eq!(result.key_bytes, 1184);
    assert_eq!(result.public_instances, 1956);
    assert_eq!(result.k, 12);
    assert_eq!(result.advice_columns, 13);
    assert_eq!(result.lookups, 0);
    assert_eq!(result.degree, 3);
    assert!(result.rows < 1 << result.k);
    let (coefficients, rho) = fixture();
    let blank = EncodingCircuit::new(coefficients, rho).without_witnesses();
    let blank_cost = halo2_proofs::dev::CircuitCost::<pasta_curves::vesta::Point, _>::measure(
        PARAMETER_K,
        &blank,
    );
    assert_eq!(
        usize::from(blank_cost.proof_size(1)),
        result.calculated_proof_bytes
    );
}
