use ff::Field;
use halo2_proofs::dev::MockProver;
use kryptos_mlkem_poseidon_research::{
    cbd_circuit::{vendor_sample_cbd, CbdCircuit},
    crypto::{poseidon_bytes, ROLE_G, ROLE_PRF, ROLE_XOF},
    expansion::ExpansionCircuit,
    sample_ntt::{trace, TRACE_BYTES},
    sample_ntt_circuit::SampleNttDecodeCircuit,
};
use pasta_curves::pallas::Base as Fp;

#[test]
fn candidate_g_proof_chains_through_rho_to_one_matrix_polynomial() {
    let d = [0x42; 32];
    let k = 3u64;
    let g_bytes = poseidon_bytes(&d, ROLE_G, k, 64);
    let rho: [u8; 32] = g_bytes[..32].try_into().unwrap();

    // Proof 1: private d -> public rho || sigma. The first four output limbs
    // are rho and become the public seed limbs of the next relation.
    let g = ExpansionCircuit::new(d, ROLE_G, k, 4);
    let g_instances = g.public_instances();
    assert_eq!(g_instances.len(), 8);
    assert!(MockProver::run(12, &g, vec![g_instances.clone()])
        .unwrap()
        .verify()
        .is_ok());

    // Proof 2: public rho -> the fixed-budget Poseidon matrix stream. The
    // expansion relation constrains its seed bytes to those same four limbs.
    let nonce = 0u64; // matrix coordinate (0, 0)
    let stream: [u8; TRACE_BYTES] = poseidon_bytes(&rho, ROLE_XOF, nonce, TRACE_BYTES)
        .try_into()
        .unwrap();
    let xof = ExpansionCircuit::new_seed_bound(rho, ROLE_XOF, nonce, TRACE_BYTES / 16);
    let xof_instances = xof.public_instances();
    assert_eq!(&xof_instances[..4], &g_instances[..4]);
    assert!(MockProver::run(16, &xof, vec![xof_instances.clone()])
        .unwrap()
        .verify()
        .is_ok());

    // Proof 3: the linked decoder turns that exact stream into the ordered
    // first 256 accepted SampleNTT values.
    let matrix = trace(rho, 0, 0).unwrap();
    let decoder = SampleNttDecodeCircuit::new_linked(stream, xof_instances[4..].to_vec());
    let decoder_instances = decoder.public_instances();
    assert_eq!(&decoder_instances[..96], &xof_instances[4..]);
    assert_eq!(
        decoder_instances[1120..],
        matrix
            .selected_coefficients
            .iter()
            .map(|value| Fp::from(u64::from(*value)))
            .collect::<Vec<_>>()
    );
    assert!(
        MockProver::run(16, &decoder, vec![decoder_instances.clone()])
            .unwrap()
            .verify()
            .is_ok()
    );

    // A verifier must use the G proof's rho limbs when checking the expansion
    // proof. A foreign seed's limbs cannot be substituted under that link.
    let foreign_rho = [0x24; 32];
    let foreign_xof =
        ExpansionCircuit::new_seed_bound(foreign_rho, ROLE_XOF, nonce, TRACE_BYTES / 16);
    let mut foreign_instances = foreign_xof.public_instances();
    foreign_instances[..4].copy_from_slice(&g_instances[..4]);
    assert!(MockProver::run(16, &foreign_xof, vec![foreign_instances])
        .unwrap()
        .verify()
        .is_err());

    let mut changed_decoder = decoder_instances;
    changed_decoder[0] += Fp::ONE;
    assert!(MockProver::run(16, &decoder, vec![changed_decoder])
        .unwrap()
        .verify()
        .is_err());
}

#[test]
fn candidate_g_proof_chains_through_sigma_to_one_eta2_noise_polynomial() {
    let d = [0x42; 32];
    let k = 3u64;
    let g_bytes = poseidon_bytes(&d, ROLE_G, k, 64);
    let sigma: [u8; 32] = g_bytes[32..].try_into().unwrap();

    // The public G output includes sigma only in this synthetic component
    // experiment. A private key-generation proof must keep this intermediate
    // value hidden while linking it inside the relation.
    let g = ExpansionCircuit::new(d, ROLE_G, k, 4);
    let g_instances = g.public_instances();
    assert!(MockProver::run(12, &g, vec![g_instances.clone()])
        .unwrap()
        .verify()
        .is_ok());

    // K-PKE.KeyGen's first eta-2 sample uses PRF nonce byte zero, with eta=2
    // encoded in the high nonce byte by the experiment's domain convention.
    let nonce = 2u64 << 8;
    let prf_bytes: [u8; 128] = poseidon_bytes(&sigma, ROLE_PRF, nonce, 128)
        .try_into()
        .unwrap();
    let prf = ExpansionCircuit::new_seed_bound(sigma, ROLE_PRF, nonce, 8);
    let prf_instances = prf.public_instances();
    assert_eq!(&prf_instances[..4], &g_instances[4..]);
    assert!(MockProver::run(12, &prf, vec![prf_instances.clone()])
        .unwrap()
        .verify()
        .is_ok());

    let foreign_sigma = [0x24; 32];
    let foreign_prf = ExpansionCircuit::new_seed_bound(foreign_sigma, ROLE_PRF, nonce, 8);
    let mut foreign_instances = foreign_prf.public_instances();
    foreign_instances[..4].copy_from_slice(&g_instances[4..]);
    assert!(MockProver::run(12, &foreign_prf, vec![foreign_instances])
        .unwrap()
        .verify()
        .is_err());

    let cbd = CbdCircuit::new(prf_bytes, prf_instances[4..].to_vec());
    let cbd_instances = cbd.public_instances();
    assert_eq!(
        &cbd_instances[16..],
        vendor_sample_cbd(&prf_bytes)
            .iter()
            .map(|value| Fp::from(u64::from(*value)))
            .collect::<Vec<_>>()
            .as_slice()
    );
    assert!(MockProver::run(12, &cbd, vec![cbd_instances])
        .unwrap()
        .verify()
        .is_ok());
}
