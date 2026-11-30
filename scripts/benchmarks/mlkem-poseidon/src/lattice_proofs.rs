//! Real proofs of the arithmetic tail, on unfunded synthetic fixtures only.
//!
//! The six NTTs, full matrix-vector relation, and encoding are separately proved
//! with exactly linked public instances. Expansion/sampling are covered by the
//! separate MockProver chain; this command is NOT a real full seed-to-key proof.

use std::time::Instant;

use ff::Field;
use halo2_proofs::{
    plonk::{create_proof, keygen_pk, keygen_vk, verify_proof, Circuit, SingleVerifier},
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::{pallas::Base as Fp, vesta};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use serde::Serialize;

use crate::{
    keygen_chain::{instances_digest, require_link, KeygenFixture},
    ntt_circuit::NttCircuit,
};

#[derive(Debug, Serialize)]
pub struct ProofMeasurement {
    pub public_instances: usize,
    pub public_instances_sha3_256: String,
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
    pub proof_verified: bool,
    pub changed_input_rejected: bool,
    pub changed_output_rejected: bool,
}

#[derive(Debug, Serialize)]
pub struct BatchMeasurement {
    pub relation: &'static str,
    pub k: u32,
    pub parameters_ms: f64,
    pub keygen_ms: f64,
    pub verification_key_reused: bool,
    pub proofs: Vec<ProofMeasurement>,
}

/// All entries must share one circuit shape AND all fixed constants. This is
/// used for the six NTTs, whose twiddle schedule does not depend on witnesses.
fn prove_batch<C: Circuit<Fp> + Clone>(
    label: &'static str,
    k: u32,
    circuits: Vec<C>,
    public: Vec<Vec<Fp>>,
) -> Result<BatchMeasurement, String> {
    if circuits.is_empty() || circuits.len() != public.len() || public.iter().any(Vec::is_empty) {
        return Err(format!("{label}: invalid proof batch"));
    }
    let start = Instant::now();
    let params = Params::<vesta::Affine>::new(k);
    let parameters_ms = start.elapsed().as_secs_f64() * 1000.0;
    let start = Instant::now();
    let blank = circuits[0].without_witnesses();
    let vk = keygen_vk(&params, &blank).map_err(|e| format!("{label} vk: {e:?}"))?;
    let pk = keygen_pk(&params, vk.clone(), &blank).map_err(|e| format!("{label} pk: {e:?}"))?;
    let keygen_ms = start.elapsed().as_secs_f64() * 1000.0;
    // Deterministic randomness is restricted to these public synthetic fixtures.
    let mut rng = ChaCha20Rng::from_seed([0x73; 32]);
    let mut proofs = Vec::with_capacity(circuits.len());
    for (circuit, instances) in circuits.into_iter().zip(public) {
        let columns = [instances.as_slice()];
        let batch = [columns.as_slice()];
        let start = Instant::now();
        let mut writer = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(Vec::new());
        create_proof(&params, &pk, &[circuit], &batch, &mut rng, &mut writer)
            .map_err(|e| format!("{label} create: {e:?}"))?;
        let proof = writer.finalize();
        let prove_ms = start.elapsed().as_secs_f64() * 1000.0;
        let start = Instant::now();
        let mut reader = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(proof.as_slice());
        verify_proof(
            &params,
            &vk,
            SingleVerifier::new(&params),
            &batch,
            &mut reader,
        )
        .map_err(|e| format!("{label} verify: {e:?}"))?;
        let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
        let mut rejected = [false; 2];
        for (slot, index) in [0, instances.len() - 1].into_iter().enumerate() {
            let mut wrong = instances.clone();
            wrong[index] += Fp::ONE;
            let columns = [wrong.as_slice()];
            let batch = [columns.as_slice()];
            let mut reader =
                Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(proof.as_slice());
            rejected[slot] = verify_proof(
                &params,
                &vk,
                SingleVerifier::new(&params),
                &batch,
                &mut reader,
            )
            .is_err();
        }
        if !rejected.iter().all(|value| *value) {
            return Err(format!("{label}: altered public input/output accepted"));
        }
        proofs.push(ProofMeasurement {
            public_instances: instances.len(),
            public_instances_sha3_256: instances_digest(&instances),
            prove_ms,
            verify_ms,
            proof_bytes: proof.len(),
            proof_verified: true,
            changed_input_rejected: rejected[0],
            changed_output_rejected: rejected[1],
        });
    }
    Ok(BatchMeasurement {
        relation: label,
        k,
        parameters_ms,
        keygen_ms,
        verification_key_reused: proofs.len() > 1,
        proofs,
    })
}

#[derive(Debug, Serialize)]
pub struct LatticeProofChain {
    pub scope: &'static str,
    pub ntt: BatchMeasurement,
    pub matvec: BatchMeasurement,
    pub encoding: BatchMeasurement,
    pub public_instance_links_checked: usize,
    pub real_proofs_verified: usize,
    pub full_seed_to_ek_real_proof: bool,
    pub public_intermediates: bool,
}

pub fn prove_lattice_chain(seed: [u8; 32]) -> Result<LatticeProofChain, String> {
    let fixture = KeygenFixture::new(seed)?;
    let matvec = fixture.matvec();
    let mp = matvec.public_instances();
    let ntts: Vec<_> = fixture
        .noise
        .iter()
        .map(|noise| NttCircuit::new(*noise))
        .collect();
    let np: Vec<_> = ntts.iter().map(NttCircuit::public_instances).collect();
    for (index, public) in np.iter().enumerate() {
        require_link(
            "real NTT -> matvec",
            &public[256..],
            &mp[2304 + index * 256..2304 + (index + 1) * 256],
        )?;
    }
    let encoding = fixture.encoding();
    let ep = encoding.public_instances();
    require_link("real matvec -> encoding", &mp[3840..], &ep[..768])?;
    let rho_limbs: Vec<_> = fixture
        .rho
        .chunks_exact(8)
        .map(|chunk| Fp::from(u64::from_le_bytes(chunk.try_into().unwrap())))
        .collect();
    require_link("public rho -> encoding", &rho_limbs, &ep[768..772])?;
    Ok(LatticeProofChain {
        scope: "six_noise_NTTs_to_full_matrix_vector_plus_error_and_U12_key_encoding_only",
        ntt: prove_batch(
            "six forward NTT polynomials",
            crate::ntt_circuit::metrics()?.k,
            ntts,
            np,
        )?,
        matvec: prove_batch(
            "A_hat times s_hat plus e_hat",
            crate::matvec_circuit::metrics()?.k,
            vec![matvec],
            vec![mp],
        )?,
        encoding: prove_batch(
            "canonical U12 t_hat concatenated with rho",
            crate::encoding_circuit::metrics()?.k,
            vec![encoding],
            vec![ep],
        )?,
        public_instance_links_checked: 8,
        real_proofs_verified: 8,
        full_seed_to_ek_real_proof: false,
        public_intermediates: true,
    })
}
