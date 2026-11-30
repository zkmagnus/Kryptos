use ff::{Field, PrimeField};
use halo2_proofs::dev::MockProver;
use kryptos_mlkem_poseidon_research::expansion::{
    expansion_metrics, prove_expansion, ExpansionCircuit,
};
use pasta_curves::pallas::Base as Fp;

fn checked(circuit: &ExpansionCircuit) -> Result<(), String> {
    let instances = circuit.public_instances();
    let prover = MockProver::run(12, circuit, vec![instances]).map_err(|e| format!("{e:?}"))?;
    prover.verify().map_err(|e| format!("{e:?}"))
}

#[test]
fn seed_boundaries_and_each_expansion_role_match_native() {
    for seed in [[0; 32], [0xff; 32], [0x80; 32]] {
        for (role, nonce) in [(1, 0x0201), (2, 2 << 8 | 5), (3, 3)] {
            checked(&ExpansionCircuit::new(seed, role, nonce, 1)).unwrap();
        }
    }
}

#[test]
fn full_eta2_prf_output_is_constrained() {
    checked(&ExpansionCircuit::new([0x51; 32], 2, 2 << 8 | 5, 8)).unwrap();
}

#[test]
fn wrong_public_limb_and_foreign_seed_are_rejected() {
    let circuit = ExpansionCircuit::new([7; 32], 2, 2 << 8, 1);
    let mut wrong = circuit.public_instances();
    wrong[0] += Fp::ONE;
    assert!(MockProver::run(10, &circuit, vec![wrong])
        .unwrap()
        .verify()
        .is_err());
    let foreign = ExpansionCircuit::new([8; 32], 2, 2 << 8, 1).public_instances();
    assert!(MockProver::run(10, &circuit, vec![foreign])
        .unwrap()
        .verify()
        .is_err());
}

#[test]
fn adding_the_modulus_to_a_digest_encoding_is_rejected() {
    let seed = [7; 32];
    let mut encoding =
        kryptos_mlkem_poseidon_research::crypto::poseidon_block(&seed, 2, 2 << 8, 0).to_repr();
    let modulus = [
        0x01u8, 0, 0, 0, 0xed, 0x30, 0x2d, 0x99, 0x1b, 0xf9, 0x4c, 0x09, 0xfc, 0x98, 0x46, 0x22, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40,
    ];
    let mut carry = 0u16;
    for (byte, modulus_byte) in encoding.iter_mut().zip(modulus) {
        let sum = u16::from(*byte) + u16::from(modulus_byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        encoding[31] >> 7,
        0,
        "alias fits in the same 255-bit decomposition"
    );
    let original = kryptos_mlkem_poseidon_research::crypto::poseidon_block(&seed, 2, 2 << 8, 0);
    let recomposed = encoding.iter().rev().fold(Fp::ZERO, |acc, byte| {
        acc * Fp::from(256) + Fp::from(u64::from(*byte))
    });
    assert_eq!(recomposed, original, "the attack preserves the field hash");
    assert_ne!(&encoding[..16], &original.to_repr()[..16]);
    let attack =
        ExpansionCircuit::new(seed, 2, 2 << 8, 1).with_digest_encoding_override(0, encoding);
    // The public limbs agree with the malicious encoding. Rejection therefore
    // comes from the canonicality check, not an output-instance mismatch.
    let error = checked(&attack).unwrap_err();
    assert!(error.contains("Permutation"), "{error}");
}

#[test]
fn layout_scope_and_resource_numbers_are_explicit() {
    let metrics = expansion_metrics(2, 2 << 8, 8).unwrap();
    assert!(metrics.scope.contains("encoding_only"));
    assert_eq!(metrics.output_bytes, 128);
    assert_eq!(metrics.advice_columns, 5);
    assert_eq!(metrics.lookups, 0);
    assert!(metrics.rows > 2_000);
    assert!(metrics.k <= 13);
    assert!(expansion_metrics(2, 0, 0).is_err());
}

#[test]
#[ignore = "actual proof benchmark; run explicitly in release mode"]
fn actual_expansion_proof_verifies_and_rejects_wrong_output() {
    let result = prove_expansion(2, 2 << 8, 8).unwrap();
    assert!(result.proof_verified && result.wrong_instance_rejected);
    assert_eq!(
        result.proof_bytes + result.proof_size_estimate_overhead_bytes,
        result.layout.calculated_proof_bytes
    );
    println!("{}", serde_json::to_string_pretty(&result).unwrap());
}
