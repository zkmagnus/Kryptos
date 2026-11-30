use ff::Field;
use halo2_proofs::dev::MockProver;
use kryptos_mlkem_poseidon_research::matvec_circuit::{
    gamma, metrics, vendor_matvec, MatVecCircuit, Matrix, Vector, MATRIX_COEFFICIENTS,
    OUTPUT_OFFSET, PARAMETER_K, PUBLIC_INSTANCES, VECTOR_COEFFICIENTS,
};
use pasta_curves::pallas::Base as Fp;

fn fixture() -> (Matrix, Vector, Vector) {
    let matrix = std::array::from_fn(|row| {
        std::array::from_fn(|column| {
            std::array::from_fn(|index| {
                ((row * 701 + column * 311 + index * 19 + 13) % 3329) as u16
            })
        })
    });
    let secret = std::array::from_fn(|column| {
        std::array::from_fn(|index| ((column * 911 + index * 13 + 7) % 3329) as u16)
    });
    let error = std::array::from_fn(|row| {
        std::array::from_fn(|index| ((row * 17 + index * 73 + 3328) % 3329) as u16)
    });
    (matrix, secret, error)
}

fn accepts(circuit: &MatVecCircuit, instances: Vec<Fp>) -> bool {
    MockProver::run(PARAMETER_K, circuit, vec![instances])
        .unwrap()
        .verify()
        .is_ok()
}

#[test]
fn complete_matvec_matches_unchanged_vendor_and_zero_boundary_fixtures() {
    for (matrix, secret, error) in [
        fixture(),
        ([[[0; 256]; 3]; 3], [[0; 256]; 3], [[0; 256]; 3]),
        ([[[3328; 256]; 3]; 3], [[3328; 256]; 3], [[3328; 256]; 3]),
    ] {
        let expected = vendor_matvec(&matrix, &secret, &error);
        let circuit = MatVecCircuit::new(matrix, secret, error);
        assert_eq!(circuit.output(), expected);
        let public = circuit.public_instances();
        assert_eq!(public.len(), PUBLIC_INSTANCES);
        assert_eq!(public[OUTPUT_OFFSET], Fp::from(u64::from(expected[0][0])));
        assert!(accepts(&circuit, public));
    }
}

#[test]
fn matvec_rejects_changed_public_matrix_secret_error_and_result() {
    let (matrix, secret, error) = fixture();
    let circuit = MatVecCircuit::new(matrix, secret, error);
    let expected = circuit.public_instances();
    for index in [
        0,
        MATRIX_COEFFICIENTS,
        MATRIX_COEFFICIENTS + VECTOR_COEFFICIENTS,
        OUTPUT_OFFSET + 767,
    ] {
        let mut altered = expected.clone();
        altered[index] += Fp::ONE;
        assert!(
            !accepts(&circuit, altered),
            "changed public index {index} accepted"
        );
    }
}

#[test]
fn matvec_rejects_noncanonical_aliases_in_every_operand_class() {
    for operand in 0..4 {
        let (mut matrix, mut secret, mut error) = fixture();
        match operand {
            0 => matrix[0][0][0] += 3329,
            1 => secret[0][0] += 3329,
            2 => error[0][0] = 3329,
            _ => (),
        }
        let mut circuit = MatVecCircuit::new(matrix, secret, error);
        if operand == 3 {
            let mut result = circuit.output();
            result[0][0] += 3329;
            circuit = circuit.with_output_override(result);
        }
        assert!(
            !accepts(&circuit, circuit.public_instances()),
            "operand class {operand} admitted q alias"
        );
    }
}

#[test]
fn matvec_rejects_transposition_wrong_gamma_and_changed_quotients() {
    let (matrix, secret, error) = fixture();
    let transposed = std::array::from_fn(|row| std::array::from_fn(|column| matrix[column][row]));
    let wrong_output = vendor_matvec(&transposed, &secret, &error);
    assert_ne!(wrong_output, vendor_matvec(&matrix, &secret, &error));
    let circuit = MatVecCircuit::new(matrix, secret, error).with_output_override(wrong_output);
    assert!(!accepts(&circuit, circuit.public_instances()));

    // Swap one pair's gamma to another valid field element. A host computation
    // using the wrong constant must not satisfy the fixed-gamma relation.
    assert_eq!(gamma(0), 17);
    assert_eq!(gamma(1), 3312);
    let correct = MatVecCircuit::new(matrix, secret, error);
    let mut wrong_gamma = correct.output();
    let mut even = u64::from(error[0][0]);
    for column in 0..3 {
        even += u64::from(matrix[0][column][0]) * u64::from(secret[column][0])
            + u64::from(gamma(1)) * u64::from(matrix[0][column][1]) * u64::from(secret[column][1]);
    }
    wrong_gamma[0][0] = (even % 3329) as u16;
    assert_ne!(wrong_gamma, correct.output());
    let circuit = correct.with_output_override(wrong_gamma);
    assert!(!accepts(&circuit, circuit.public_instances()));

    let circuit = MatVecCircuit::new(matrix, secret, error).with_quotient_override(0, 0);
    assert!(!accepts(&circuit, circuit.public_instances()));
    let circuit = MatVecCircuit::new(matrix, secret, error).with_quotient_override(0, 1 << 25);
    assert!(!accepts(&circuit, circuit.public_instances()));
}

#[test]
fn matvec_layout_is_bounded_and_has_no_lookup_dependency() {
    let layout = metrics().unwrap();
    assert_eq!(layout.k, PARAMETER_K);
    assert_eq!(layout.public_instances, 4608);
    assert_eq!(layout.matrix_polynomials, 9);
    assert_eq!(layout.secret_polynomials, 3);
    assert_eq!(layout.error_polynomials, 3);
    assert_eq!(layout.quotient_bits, 25);
    assert_eq!(layout.lookups, 0);
    assert_eq!(layout.degree, 4);
    assert!(layout.rows > 0 && layout.rows < (1 << layout.k));
}
