use ff::Field;
use halo2_proofs::dev::MockProver;
use kryptos_mlkem_poseidon_research::{
    cbd_circuit::{vendor_sample_cbd, CbdCircuit},
    crypto::{poseidon_bytes, ROLE_PRF},
    expansion::ExpansionCircuit,
};
use pasta_curves::pallas::Base as Fp;

const PRF_BYTES: usize = 128;
const LIMBS: usize = 16;
const COEFFICIENTS: usize = 256;

fn fixture() -> ([u8; PRF_BYTES], Vec<Fp>) {
    let seed = [0x39; 32];
    let nonce = (2 << 8) | 7;
    let bytes: [u8; PRF_BYTES] = poseidon_bytes(&seed, ROLE_PRF, nonce, PRF_BYTES)
        .try_into()
        .unwrap();
    let limbs = ExpansionCircuit::new(seed, ROLE_PRF, nonce, 8).public_instances();
    (bytes, limbs)
}

#[test]
fn eta2_cbd_binds_expansion_limbs_and_matches_vendored_sampler() {
    let (bytes, limbs) = fixture();
    let expected = vendor_sample_cbd(&bytes);
    let circuit = CbdCircuit::new(bytes, limbs.clone());
    let instances = circuit.public_instances();

    assert_eq!(instances.len(), LIMBS + COEFFICIENTS);
    assert_eq!(&instances[..LIMBS], limbs.as_slice());
    assert_eq!(
        &instances[LIMBS..],
        expected
            .iter()
            .map(|coefficient| Fp::from(u64::from(*coefficient)))
            .collect::<Vec<_>>()
            .as_slice()
    );
    assert!(MockProver::run(12, &circuit, vec![instances])
        .unwrap()
        .verify()
        .is_ok());
}

#[test]
fn eta2_cbd_rejects_mutated_limbs_and_coefficients() {
    let (bytes, limbs) = fixture();
    let circuit = CbdCircuit::new(bytes, limbs);
    let expected = circuit.public_instances();

    let mut wrong_limb = expected.clone();
    wrong_limb[3] += Fp::ONE;
    assert!(MockProver::run(12, &circuit, vec![wrong_limb])
        .unwrap()
        .verify()
        .is_err());

    let mut wrong_coefficient = expected;
    wrong_coefficient[LIMBS + 17] += Fp::ONE;
    assert!(MockProver::run(12, &circuit, vec![wrong_coefficient])
        .unwrap()
        .verify()
        .is_err());

    let (mut changed_bytes, limbs) = fixture();
    changed_bytes[41] ^= 1;
    let changed_witness = CbdCircuit::new(changed_bytes, limbs);
    assert!(MockProver::run(
        12,
        &changed_witness,
        vec![changed_witness.public_instances()]
    )
    .unwrap()
    .verify()
    .is_err());

    let (bytes, limbs) = fixture();
    let mut noncanonical = vendor_sample_cbd(&bytes);
    noncanonical[0] += 3329;
    let alias = CbdCircuit::new(bytes, limbs).with_coefficients_override(noncanonical);
    assert!(MockProver::run(12, &alias, vec![alias.public_instances()])
        .unwrap()
        .verify()
        .is_err());
}

#[test]
fn eta2_cbd_rejects_high_nibble_before_low_nibble_order() {
    let bytes = [0xd2; PRF_BYTES];
    let limbs = bytes
        .chunks_exact(8)
        .map(|chunk| Fp::from(u64::from_le_bytes(chunk.try_into().unwrap())))
        .collect();
    let mut reversed = vendor_sample_cbd(&bytes);
    for pair in reversed.chunks_exact_mut(2) {
        pair.swap(0, 1);
    }
    assert_ne!(reversed, vendor_sample_cbd(&bytes));

    let circuit = CbdCircuit::new(bytes, limbs).with_coefficients_override(reversed);
    let instances = circuit.public_instances();
    assert!(MockProver::run(12, &circuit, vec![instances])
        .unwrap()
        .verify()
        .is_err());
}

#[test]
fn eta2_cbd_covers_all_sixteen_nibble_values() {
    let bytes = std::array::from_fn(|index| {
        let low = (index % 16) as u8;
        let high = 15 - low;
        low | (high << 4)
    });
    let limbs = bytes
        .chunks_exact(8)
        .map(|chunk| Fp::from(u64::from_le_bytes(chunk.try_into().unwrap())))
        .collect::<Vec<_>>();
    let circuit = CbdCircuit::new(bytes, limbs);
    let instances = circuit.public_instances();
    assert!(MockProver::run(12, &circuit, vec![instances])
        .unwrap()
        .verify()
        .is_ok());
}

#[test]
fn eta2_cbd_layout_reports_a_fixed_bounded_relation() {
    let metrics = kryptos_mlkem_poseidon_research::cbd_circuit::metrics().unwrap();
    assert_eq!(metrics.bytes, 128);
    assert_eq!(metrics.coefficients, 256);
    assert_eq!(metrics.public_instances, 272);
    assert!(metrics.rows > 0 && metrics.rows < (1 << metrics.k));
    assert_eq!(metrics.lookups, 0);
    assert_eq!(metrics.degree, 6);
}
