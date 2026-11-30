//! Bounded, public-intermediate candidate keygen composition for synthetic seeds.
//!
//! Covers all nine matrix and six noise polynomials. This is a verifier-level
//! composition of component relations, not a single hiding key-generation proof.
//! The matrix sampler still has its explicit 768-byte successful-trace budget.

use ff::PrimeField;
use halo2_proofs::{dev::MockProver, plonk::Circuit};
use pasta_curves::pallas::Base as Fp;
use serde::Serialize;
use sha3::{Digest, Sha3_256};

use crate::{
    cbd_circuit::{vendor_sample_cbd, CbdCircuit},
    crypto::{poseidon_bytes, ROLE_G, ROLE_PRF, ROLE_XOF},
    encoding_circuit::{vendor_encode, EncodingCircuit},
    expansion::ExpansionCircuit,
    matvec_circuit::{vendor_matvec, MatVecCircuit},
    ntt_circuit::{vendor_ntt, NttCircuit},
    sample_ntt::{trace, TRACE_BYTES},
    sample_ntt_circuit::SampleNttDecodeCircuit,
    Backend,
};

pub type Polynomial = [u16; 256];
pub type Vector = [Polynomial; 3];
pub type Matrix = [Vector; 3];

/// Every value is a public, unfunded experiment fixture. Never use wallet seeds.
#[derive(Clone, Debug)]
pub struct KeygenFixture {
    pub seed: [u8; 32],
    pub rho: [u8; 32],
    pub sigma: [u8; 32],
    pub matrix: Matrix,
    pub noise: [Polynomial; 6],
    pub secret_hat: Vector,
    pub error_hat: Vector,
    pub public_hat: Vector,
    pub ek: Vec<u8>,
}

impl KeygenFixture {
    pub fn new(seed: [u8; 32]) -> Result<Self, String> {
        let g = poseidon_bytes(&seed, ROLE_G, 3, 64);
        let rho = g[..32].try_into().unwrap();
        let sigma = g[32..].try_into().unwrap();
        let mut matrix = [[[0; 256]; 3]; 3];
        for (row, entries) in matrix.iter_mut().enumerate() {
            for (column, polynomial) in entries.iter_mut().enumerate() {
                // Vendor sample_uniform(false) calls XOF(rho, column, row).
                let sampled =
                    trace(rho, column as u8, row as u8).map_err(|error| error.to_string())?;
                polynomial.copy_from_slice(&sampled.selected_coefficients);
            }
        }
        let noise = std::array::from_fn(|nonce| {
            let bytes = poseidon_bytes(&sigma, ROLE_PRF, 512 + nonce as u64, 128);
            vendor_sample_cbd(&bytes.try_into().unwrap())
        });
        let secret_hat = std::array::from_fn(|i| vendor_ntt(&noise[i]));
        let error_hat = std::array::from_fn(|i| vendor_ntt(&noise[i + 3]));
        let public_hat = vendor_matvec(&matrix, &secret_hat, &error_hat);
        let ek = vendor_encode(&public_hat, &rho);
        let native = crate::keygen(Backend::PoseidonKeygenSharedPrefix, seed);
        if ek != native.ek || rho != native.rho || sigma != native.sigma {
            return Err(
                "assembled candidate key differs from unchanged vendor K-PKE keygen".into(),
            );
        }
        Ok(Self {
            seed,
            rho,
            sigma,
            matrix,
            noise,
            secret_hat,
            error_hat,
            public_hat,
            ek,
        })
    }

    pub fn matvec(&self) -> MatVecCircuit {
        MatVecCircuit::new(self.matrix, self.secret_hat, self.error_hat)
    }

    pub fn encoding(&self) -> EncodingCircuit {
        EncodingCircuit::new(self.public_hat, self.rho)
    }
}

fn verify<C: Circuit<Fp>>(label: &str, k: u32, circuit: &C, public: Vec<Fp>) -> Result<(), String> {
    MockProver::run(k, circuit, vec![public])
        .map_err(|error| format!("{label}: {error:?}"))?
        .verify()
        .map_err(|errors| format!("{label}: constraint failure {errors:?}"))
}

/// Equality belongs to the composition verifier, not to an unauthenticated host
/// assertion that the private witnesses of separate circuits happened to match.
pub fn require_link(label: &str, left: &[Fp], right: &[Fp]) -> Result<(), String> {
    if left != right {
        return Err(format!("{label}: component public instances do not match"));
    }
    Ok(())
}

pub fn instances_digest(public: &[Fp]) -> String {
    let mut hash = Sha3_256::new();
    for value in public {
        hash.update(value.to_repr());
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Serialize)]
pub struct ChainCheck {
    pub scope: &'static str,
    pub matrix_polynomials: usize,
    pub noise_polynomials: usize,
    pub ntt_polynomials: usize,
    pub component_relations_checked: usize,
    pub verification: &'static str,
    pub public_intermediates: bool,
    pub bounded_sampler_bytes: usize,
    pub native_candidate_ek_matches: bool,
    pub ek_bytes: usize,
    pub ek_sha3_256: String,
    pub elapsed_seconds: f64,
    pub complete_hiding_keygen_proof: bool,
}

/// Check every component and every public-instance link for all k=3 key material.
pub fn verify_mock_chain(seed: [u8; 32]) -> Result<ChainCheck, String> {
    let start = std::time::Instant::now();
    let fixture = KeygenFixture::new(seed)?;
    let g = ExpansionCircuit::new(seed, ROLE_G, 3, 4);
    let gp = g.public_instances();
    verify("candidate G", 12, &g, gp.clone())?;
    let matvec = fixture.matvec();
    let mp = matvec.public_instances();
    for row in 0..3 {
        for column in 0..3 {
            let nonce = column as u64 + ((row as u64) << 8);
            let stream: [u8; TRACE_BYTES] =
                poseidon_bytes(&fixture.rho, ROLE_XOF, nonce, TRACE_BYTES)
                    .try_into()
                    .unwrap();
            let expansion =
                ExpansionCircuit::new_seed_bound(fixture.rho, ROLE_XOF, nonce, TRACE_BYTES / 16);
            let ep = expansion.public_instances();
            require_link("G rho -> matrix seed", &gp[..4], &ep[..4])?;
            verify("matrix expansion", 16, &expansion, ep.clone())?;
            let decoder = SampleNttDecodeCircuit::new_linked(stream, ep[4..].to_vec());
            let dp = decoder.public_instances();
            require_link("matrix expansion -> sampler", &ep[4..], &dp[..96])?;
            let offset = (row * 3 + column) * 256;
            require_link(
                "matrix sampler -> matvec",
                &dp[dp.len() - 256..],
                &mp[offset..offset + 256],
            )?;
            verify("ordered matrix sampler", 16, &decoder, dp)?;
        }
    }
    let ntt_k = crate::ntt_circuit::metrics()?.k;
    for nonce in 0..6 {
        let bytes: [u8; 128] = poseidon_bytes(&fixture.sigma, ROLE_PRF, 512 + nonce as u64, 128)
            .try_into()
            .unwrap();
        let expansion =
            ExpansionCircuit::new_seed_bound(fixture.sigma, ROLE_PRF, 512 + nonce as u64, 8);
        let ep = expansion.public_instances();
        require_link("G sigma -> noise seed", &gp[4..], &ep[..4])?;
        verify("noise expansion", 12, &expansion, ep.clone())?;
        let cbd = CbdCircuit::new(bytes, ep[4..].to_vec());
        let cp = cbd.public_instances();
        require_link("noise expansion -> CBD", &ep[4..], &cp[..16])?;
        let ntt = NttCircuit::new(fixture.noise[nonce]);
        let np = ntt.public_instances();
        require_link("CBD -> NTT", &cp[16..], &np[..256])?;
        verify("canonical CBD", 12, &cbd, cp)?;
        let offset = 2304 + nonce * 256;
        require_link("NTT -> matvec", &np[256..], &mp[offset..offset + 256])?;
        verify("forward NTT", ntt_k, &ntt, np)?;
    }
    verify(
        "NTT matrix-vector plus error",
        crate::matvec_circuit::metrics()?.k,
        &matvec,
        mp.clone(),
    )?;
    let encoding = fixture.encoding();
    let ep = encoding.public_instances();
    require_link("matvec -> U12 encoding", &mp[3840..], &ep[..768])?;
    require_link("G rho -> key suffix", &gp[..4], &ep[768..772])?;
    require_link(
        "encoding -> native ek",
        &ep[772..],
        &fixture
            .ek
            .iter()
            .map(|&v| Fp::from(u64::from(v)))
            .collect::<Vec<_>>(),
    )?;
    verify(
        "canonical public key encoding",
        crate::encoding_circuit::metrics()?.k,
        &encoding,
        ep,
    )?;
    let hash = Sha3_256::digest(&fixture.ek);
    Ok(ChainCheck {
        scope: "bounded_candidate_seed_to_ek_separate_public_intermediate_relations",
        matrix_polynomials: 9,
        noise_polynomials: 6,
        ntt_polynomials: 6,
        component_relations_checked: 39,
        verification: "MockProver plus exact public-instance linkage",
        public_intermediates: true,
        bounded_sampler_bytes: TRACE_BYTES,
        native_candidate_ek_matches: true,
        ek_bytes: fixture.ek.len(),
        ek_sha3_256: hash.iter().map(|b| format!("{b:02x}")).collect(),
        elapsed_seconds: start.elapsed().as_secs_f64(),
        complete_hiding_keygen_proof: false,
    })
}
