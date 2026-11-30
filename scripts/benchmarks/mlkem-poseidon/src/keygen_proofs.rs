//! Real, separately linked proofs of the bounded candidate seed-to-key relation.
//!
//! This suite deliberately exposes intermediate values. It is neither a hiding
//! proof nor standard ML-KEM. Verification keys, component positions and every
//! edge are chosen by the verifier, never supplied by the proof bundle.

use std::{collections::BTreeMap, time::Instant};

use ff::Field;
use halo2_proofs::{
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Circuit, SingleVerifier, VerifyingKey,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::{pallas::Base as Fp, vesta};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use serde::Serialize;
use sha3::{Digest, Sha3_256};

use crate::{
    cbd_circuit::CbdCircuit,
    crypto::{poseidon_bytes, ROLE_G, ROLE_PRF, ROLE_XOF},
    encoding_circuit::{EncodingCircuit, KEY_BYTES},
    expansion::ExpansionCircuit,
    keygen_chain::{instances_digest, require_link, KeygenFixture},
    matvec_circuit::MatVecCircuit,
    ntt_circuit::NttCircuit,
    sample_ntt::TRACE_BYTES,
    sample_ntt_circuit::SampleNttDecodeCircuit,
};

/// Identifies this exact public-intermediate, 768-byte, k=3 research relation.
pub const SUITE: &str = "kryptos-poseidon-keygen-v1-k3-eta2-sample768-public-chain";
pub const COMPONENTS: usize = 39;
const MATVEC: usize = 37;
const ENCODING: usize = 38;

#[derive(Clone, Debug, Default)]
pub struct ComponentProof {
    pub instances: Vec<Fp>,
    pub proof: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct KeygenProofBundle {
    pub suite: String,
    /// Fixed order: G, nine (expansion, SampleNTT) pairs, six
    /// (PRF, CBD, NTT) triples, matrix-vector plus error, encoding.
    pub components: Vec<ComponentProof>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Relation {
    G,
    MatrixExpansion(usize),
    SampleNtt,
    NoiseExpansion(usize),
    Cbd,
    Ntt,
    Matvec,
    Encoding,
}

impl Relation {
    fn at(slot: usize) -> Self {
        match slot {
            0 => Self::G,
            1..=18 if slot % 2 == 1 => Self::MatrixExpansion((slot - 1) / 2),
            1..=18 => Self::SampleNtt,
            19..=36 => match (slot - 19) % 3 {
                0 => Self::NoiseExpansion((slot - 19) / 3),
                1 => Self::Cbd,
                _ => Self::Ntt,
            },
            MATVEC => Self::Matvec,
            ENCODING => Self::Encoding,
            _ => unreachable!("component count checked before indexing"),
        }
    }

    fn k(self) -> u32 {
        match self {
            Self::MatrixExpansion(_) | Self::SampleNtt => 16,
            Self::Ntt => crate::ntt_circuit::PARAMETER_K,
            Self::Matvec => crate::matvec_circuit::PARAMETER_K,
            _ => 12,
        }
    }

    fn instances(self) -> usize {
        match self {
            Self::G => 8,
            Self::MatrixExpansion(_) => 100,
            Self::SampleNtt => 1376,
            Self::NoiseExpansion(_) => 20,
            Self::Cbd => 272,
            Self::Ntt => 512,
            Self::Matvec => 4608,
            Self::Encoding => 1956,
        }
    }
}

fn matrix_nonce(index: usize) -> u64 {
    // Vendor XOF(rho, column, row), not XOF(rho, row, column).
    (index % 3) as u64 + (((index / 3) as u64) << 8)
}

fn public_shape(suite: &str, ek: &[u8], bundle: &KeygenProofBundle) -> Result<(), String> {
    if suite != SUITE || bundle.suite != suite {
        return Err("unsupported or mismatched keygen suite".into());
    }
    if ek.len() != KEY_BYTES || bundle.components.len() != COMPONENTS {
        return Err("wrong public key length or component count".into());
    }
    for (slot, component) in bundle.components.iter().enumerate() {
        if component.instances.len() != Relation::at(slot).instances() {
            return Err(format!("component {slot}: wrong public instance count"));
        }
    }
    Ok(())
}

/// Check the graph only; this helper is NOT a proof verifier. The real verifier
/// below also authenticates every public-instance vector with its pinned key.
fn check_links(suite: &str, ek: &[u8], bundle: &KeygenProofBundle) -> Result<usize, String> {
    public_shape(suite, ek, bundle)?;
    let p = |slot: usize| bundle.components[slot].instances.as_slice();
    let g = p(0);
    let m = p(MATVEC);
    for i in 0..9 {
        let expansion = p(1 + i * 2);
        let sampler = p(2 + i * 2);
        require_link("G rho -> matrix seed", &g[..4], &expansion[..4])?;
        require_link(
            "matrix expansion -> SampleNTT",
            &expansion[4..],
            &sampler[..96],
        )?;
        require_link(
            "SampleNTT -> matvec",
            &sampler[1120..],
            &m[i * 256..(i + 1) * 256],
        )?;
    }
    for i in 0..6 {
        let expansion = p(19 + i * 3);
        let cbd = p(20 + i * 3);
        let ntt = p(21 + i * 3);
        require_link("G sigma -> PRF seed", &g[4..], &expansion[..4])?;
        require_link("PRF expansion -> CBD", &expansion[4..], &cbd[..16])?;
        require_link("CBD -> NTT", &cbd[16..], &ntt[..256])?;
        require_link(
            "NTT -> matvec",
            &ntt[256..],
            &m[2304 + i * 256..2560 + i * 256],
        )?;
    }
    let encoding = p(ENCODING);
    require_link("matvec -> encoding", &m[3840..], &encoding[..768])?;
    require_link("G rho -> encoding suffix", &g[..4], &encoding[768..772])?;
    let expected: Vec<_> = ek.iter().map(|&byte| Fp::from(u64::from(byte))).collect();
    require_link(
        "encoding -> expected public key",
        &encoding[772..],
        &expected,
    )?;
    Ok(53)
}

/// Trusted verifier state constructed independently of any seed or proof bundle.
/// Expansion keys are distinct for each fixed role/nonce. Sampler, CBD and NTT
/// keys are reused only across identical witness-independent circuit shapes.
pub struct KeygenVerifier {
    params: BTreeMap<u32, Params<vesta::Affine>>,
    keys: BTreeMap<Relation, VerifyingKey<vesta::Affine>>,
}

impl KeygenVerifier {
    pub fn new() -> Result<Self, String> {
        let mut verifier = Self {
            params: BTreeMap::new(),
            keys: BTreeMap::new(),
        };
        for k in [12, 13, 16] {
            verifier.params.insert(k, Params::new(k));
        }
        verifier.add_key(Relation::G, ExpansionCircuit::new([0; 32], ROLE_G, 3, 4))?;
        for i in 0..9 {
            verifier.add_key(
                Relation::MatrixExpansion(i),
                ExpansionCircuit::new_seed_bound(
                    [0; 32],
                    ROLE_XOF,
                    matrix_nonce(i),
                    TRACE_BYTES / 16,
                ),
            )?;
        }
        verifier.add_key(
            Relation::SampleNtt,
            SampleNttDecodeCircuit::new_linked([0; TRACE_BYTES], vec![Fp::ZERO; 96]),
        )?;
        for i in 0..6 {
            verifier.add_key(
                Relation::NoiseExpansion(i),
                ExpansionCircuit::new_seed_bound([0; 32], ROLE_PRF, 512 + i as u64, 8),
            )?;
        }
        verifier.add_key(Relation::Cbd, CbdCircuit::new([0; 128], vec![Fp::ZERO; 16]))?;
        verifier.add_key(Relation::Ntt, NttCircuit::new([0; 256]))?;
        verifier.add_key(
            Relation::Matvec,
            MatVecCircuit::new([[[0; 256]; 3]; 3], [[0; 256]; 3], [[0; 256]; 3]),
        )?;
        verifier.add_key(
            Relation::Encoding,
            EncodingCircuit::new([[0; 256]; 3], [0; 32]),
        )?;
        Ok(verifier)
    }

    fn add_key<C: Circuit<Fp>>(&mut self, relation: Relation, circuit: C) -> Result<(), String> {
        let vk = keygen_vk(&self.params[&relation.k()], &circuit.without_witnesses())
            .map_err(|e| format!("{relation:?} verification key: {e:?}"))?;
        self.keys.insert(relation, vk);
        Ok(())
    }

    fn verify_component(&self, slot: usize, component: &ComponentProof) -> Result<(), String> {
        if slot >= COMPONENTS || component.instances.len() != Relation::at(slot).instances() {
            return Err("invalid component position or public instance count".into());
        }
        let relation = Relation::at(slot);
        let params = &self.params[&relation.k()];
        let columns = [component.instances.as_slice()];
        let batch = [columns.as_slice()];
        let mut reader =
            Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(component.proof.as_slice());
        verify_proof(
            params,
            &self.keys[&relation],
            SingleVerifier::new(params),
            &batch,
            &mut reader,
        )
        .map_err(|e| format!("component {slot} {relation:?}: {e:?}"))
    }

    /// The statement is the expected public key and the exact research suite.
    /// Intermediates remain public in the component bundle in this milestone.
    pub fn verify(
        &self,
        suite: &str,
        expected_ek: &[u8],
        bundle: &KeygenProofBundle,
    ) -> Result<ChainVerification, String> {
        let public_instance_links_checked = check_links(suite, expected_ek, bundle)?;
        for (slot, component) in bundle.components.iter().enumerate() {
            self.verify_component(slot, component)?;
        }
        Ok(ChainVerification {
            real_proofs_verified: COMPONENTS,
            public_instance_links_checked,
            expected_public_key_checked: true,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct ChainVerification {
    pub real_proofs_verified: usize,
    pub public_instance_links_checked: usize,
    pub expected_public_key_checked: bool,
}

#[derive(Debug, Serialize)]
pub struct ComponentMeasurement {
    pub slot: usize,
    pub relation: String,
    pub k: u32,
    pub public_instances: usize,
    pub public_instances_sha3_256: String,
    pub proving_key_ms: f64,
    pub proving_key_reused: bool,
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
    pub changed_input_rejected: bool,
    pub changed_output_rejected: bool,
}

fn prove_group<C: Circuit<Fp> + Clone>(
    verifier: &KeygenVerifier,
    bundle: &mut KeygenProofBundle,
    measurements: &mut Vec<ComponentMeasurement>,
    circuits: Vec<(usize, C, Vec<Fp>)>,
) -> Result<(), String> {
    let relation = Relation::at(circuits[0].0);
    if circuits
        .iter()
        .any(|(slot, _, _)| Relation::at(*slot) != relation)
    {
        return Err("attempted to reuse key across different fixed relations".into());
    }
    let params = &verifier.params[&relation.k()];
    let start = Instant::now();
    let pk = keygen_pk(
        params,
        verifier.keys[&relation].clone(),
        &circuits[0].1.without_witnesses(),
    )
    .map_err(|e| format!("{relation:?} proving key: {e:?}"))?;
    let keygen_ms = start.elapsed().as_secs_f64() * 1000.0;
    // Only public, unfunded synthetic fixtures may use this deterministic RNG.
    let mut rng = ChaCha20Rng::from_seed([0x73; 32]);
    for (index, (slot, circuit, instances)) in circuits.into_iter().enumerate() {
        let columns = [instances.as_slice()];
        let batch = [columns.as_slice()];
        let mut writer = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(Vec::new());
        let start = Instant::now();
        create_proof(params, &pk, &[circuit], &batch, &mut rng, &mut writer)
            .map_err(|e| format!("component {slot} create: {e:?}"))?;
        let prove_ms = start.elapsed().as_secs_f64() * 1000.0;
        let component = ComponentProof {
            instances,
            proof: writer.finalize(),
        };
        let start = Instant::now();
        verifier.verify_component(slot, &component)?;
        let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
        for offset in [0, component.instances.len() - 1] {
            let mut changed = component.clone();
            changed.instances[offset] += Fp::ONE;
            if verifier.verify_component(slot, &changed).is_ok() {
                return Err(format!(
                    "component {slot}: changed public instance accepted"
                ));
            }
        }
        measurements.push(ComponentMeasurement {
            slot,
            relation: format!("{relation:?}"),
            k: relation.k(),
            public_instances: component.instances.len(),
            public_instances_sha3_256: instances_digest(&component.instances),
            proving_key_ms: if index == 0 { keygen_ms } else { 0.0 },
            proving_key_reused: index != 0,
            prove_ms,
            verify_ms,
            proof_bytes: component.proof.len(),
            changed_input_rejected: true,
            changed_output_rejected: true,
        });
        bundle.components[slot] = component;
    }
    Ok(())
}

/// Builds proofs using independently selected verifier keys. No native fixture
/// or seed is passed to the verifier's `verify` method.
pub fn prove_fixture(
    verifier: &KeygenVerifier,
    seed: [u8; 32],
) -> Result<(KeygenProofBundle, Vec<ComponentMeasurement>), String> {
    let fixture = KeygenFixture::new(seed)?;
    let mut bundle = KeygenProofBundle {
        suite: SUITE.into(),
        components: vec![ComponentProof::default(); COMPONENTS],
    };
    let mut reports = Vec::new();
    let g = ExpansionCircuit::new(seed, ROLE_G, 3, 4);
    let gp = g.public_instances();
    prove_group(verifier, &mut bundle, &mut reports, vec![(0, g, gp)])?;
    let mut samplers = Vec::new();
    for i in 0..9 {
        let nonce = matrix_nonce(i);
        let expansion =
            ExpansionCircuit::new_seed_bound(fixture.rho, ROLE_XOF, nonce, TRACE_BYTES / 16);
        let ep = expansion.public_instances();
        let bytes = poseidon_bytes(&fixture.rho, ROLE_XOF, nonce, TRACE_BYTES)
            .try_into()
            .unwrap();
        let sampler = SampleNttDecodeCircuit::new_linked(bytes, ep[4..].to_vec());
        let sp = sampler.public_instances();
        samplers.push((2 + i * 2, sampler, sp));
        prove_group(
            verifier,
            &mut bundle,
            &mut reports,
            vec![(1 + i * 2, expansion, ep)],
        )?;
    }
    prove_group(verifier, &mut bundle, &mut reports, samplers)?;
    let mut cbds = Vec::new();
    let mut ntts = Vec::new();
    for i in 0..6 {
        let expansion =
            ExpansionCircuit::new_seed_bound(fixture.sigma, ROLE_PRF, 512 + i as u64, 8);
        let ep = expansion.public_instances();
        let bytes = poseidon_bytes(&fixture.sigma, ROLE_PRF, 512 + i as u64, 128)
            .try_into()
            .unwrap();
        let cbd = CbdCircuit::new(bytes, ep[4..].to_vec());
        let cp = cbd.public_instances();
        cbds.push((20 + i * 3, cbd, cp));
        let ntt = NttCircuit::new(fixture.noise[i]);
        let np = ntt.public_instances();
        ntts.push((21 + i * 3, ntt, np));
        prove_group(
            verifier,
            &mut bundle,
            &mut reports,
            vec![(19 + i * 3, expansion, ep)],
        )?;
    }
    prove_group(verifier, &mut bundle, &mut reports, cbds)?;
    prove_group(verifier, &mut bundle, &mut reports, ntts)?;
    let matvec = fixture.matvec();
    let mp = matvec.public_instances();
    prove_group(
        verifier,
        &mut bundle,
        &mut reports,
        vec![(MATVEC, matvec, mp)],
    )?;
    let encoding = fixture.encoding();
    let ep = encoding.public_instances();
    prove_group(
        verifier,
        &mut bundle,
        &mut reports,
        vec![(ENCODING, encoding, ep)],
    )?;
    reports.sort_by_key(|report| report.slot);
    Ok((bundle, reports))
}

#[derive(Debug, Serialize)]
pub struct RejectionChecks {
    pub valid_foreign_seed_component_verified: bool,
    pub foreign_seed_component_rejected_by_chain: bool,
    pub swapped_noise_nonce_rejected_by_key: bool,
    pub swapped_matrix_coordinate_rejected_by_key: bool,
    pub replaced_link_with_equal_endpoints_rejected: bool,
    pub changed_proof_rejected: bool,
    pub changed_expected_key_rejected: bool,
    pub changed_suite_rejected: bool,
    pub missing_extra_and_truncated_components_rejected: bool,
}

fn rejection_checks(
    verifier: &KeygenVerifier,
    seed: [u8; 32],
    ek: &[u8],
    bundle: &KeygenProofBundle,
) -> Result<RejectionChecks, String> {
    // A foreign component is a VALID proof under the correct nonce key. Only
    // cross-component verification can detect that it came from another seed.
    let mut foreign_seed = seed;
    foreign_seed[0] ^= 1;
    let foreign = KeygenFixture::new(foreign_seed)?;
    let circuit = ExpansionCircuit::new_seed_bound(foreign.sigma, ROLE_PRF, 512, 8);
    let public = circuit.public_instances();
    let mut changed = bundle.clone();
    prove_group(
        verifier,
        &mut changed,
        &mut Vec::new(),
        vec![(19, circuit, public)],
    )?;
    let valid_foreign_seed_component_verified = verifier
        .verify_component(19, &changed.components[19])
        .is_ok();
    let foreign_seed_component_rejected_by_chain = verifier.verify(SUITE, ek, &changed).is_err();
    let swapped_noise_nonce_rejected_by_key = verifier
        .verify_component(19, &bundle.components[22])
        .is_err();
    let swapped_matrix_coordinate_rejected_by_key =
        verifier.verify_component(3, &bundle.components[7]).is_err();
    changed = bundle.clone();
    // Keep BOTH endpoints equal, defeating an equality-only graph check.
    changed.components[1].instances[4] += Fp::ONE;
    changed.components[2].instances[0] += Fp::ONE;
    let replaced_link_with_equal_endpoints_rejected =
        check_links(SUITE, ek, &changed).is_ok() && verifier.verify(SUITE, ek, &changed).is_err();
    changed = bundle.clone();
    changed.components[0].proof[0] ^= 1;
    let changed_proof_rejected = verifier.verify(SUITE, ek, &changed).is_err();
    let mut wrong_ek = ek.to_vec();
    wrong_ek[0] ^= 1;
    let changed_expected_key_rejected = verifier.verify(SUITE, &wrong_ek, bundle).is_err();
    changed = bundle.clone();
    changed.suite.push_str("-other");
    let changed_suite_rejected = verifier.verify(SUITE, ek, &changed).is_err()
        && verifier.verify("other-suite", ek, bundle).is_err();
    changed = bundle.clone();
    changed.components.pop();
    let missing = verifier.verify(SUITE, ek, &changed).is_err();
    changed = bundle.clone();
    changed.components.push(bundle.components[0].clone());
    let extra = verifier.verify(SUITE, ek, &changed).is_err();
    changed = bundle.clone();
    changed.components[1].instances.pop();
    let truncated = verifier.verify(SUITE, ek, &changed).is_err();
    let checks = RejectionChecks {
        valid_foreign_seed_component_verified,
        foreign_seed_component_rejected_by_chain,
        swapped_noise_nonce_rejected_by_key,
        swapped_matrix_coordinate_rejected_by_key,
        replaced_link_with_equal_endpoints_rejected,
        changed_proof_rejected,
        changed_expected_key_rejected,
        changed_suite_rejected,
        missing_extra_and_truncated_components_rejected: missing && extra && truncated,
    };
    if serde_json::to_value(&checks)
        .unwrap()
        .as_object()
        .unwrap()
        .values()
        .any(|v| v != true)
    {
        return Err(format!("chain adversarial check failed: {checks:?}"));
    }
    Ok(checks)
}

#[derive(Debug, Serialize)]
pub struct KeygenProofChain {
    pub scope: &'static str,
    pub suite: &'static str,
    pub verification: ChainVerification,
    pub components: Vec<ComponentMeasurement>,
    pub rejections: RejectionChecks,
    pub matrix_polynomials: usize,
    pub noise_polynomials: usize,
    pub ntt_polynomials: usize,
    pub real_proofs_verified: usize,
    pub bounded_seed_to_ek_real_proof: bool,
    pub complete_hiding_keygen_proof: bool,
    pub public_intermediates: bool,
    pub bounded_sampler_bytes: usize,
    pub native_candidate_ek_matches: bool,
    pub ek_bytes: usize,
    pub ek_sha3_256: String,
    pub verifier_setup_ms: f64,
    pub chain_verify_ms: f64,
    pub total_component_proof_bytes: usize,
    pub elapsed_seconds: f64,
}

pub fn prove_keygen_chain(seed: [u8; 32]) -> Result<KeygenProofChain, String> {
    let start = Instant::now();
    let fixture = KeygenFixture::new(seed)?;
    let setup_start = Instant::now();
    let verifier = KeygenVerifier::new()?;
    let verifier_setup_ms = setup_start.elapsed().as_secs_f64() * 1000.0;
    let (bundle, components) = prove_fixture(&verifier, seed)?;
    let verification_start = Instant::now();
    let verification = verifier.verify(SUITE, &fixture.ek, &bundle)?;
    let chain_verify_ms = verification_start.elapsed().as_secs_f64() * 1000.0;
    let rejections = rejection_checks(&verifier, seed, &fixture.ek, &bundle)?;
    Ok(KeygenProofChain {
        scope: "bounded_candidate_seed_to_ek_39_separate_real_public_intermediate_proofs",
        suite: SUITE,
        verification,
        components,
        rejections,
        matrix_polynomials: 9,
        noise_polynomials: 6,
        ntt_polynomials: 6,
        real_proofs_verified: COMPONENTS,
        bounded_seed_to_ek_real_proof: true,
        complete_hiding_keygen_proof: false,
        public_intermediates: true,
        bounded_sampler_bytes: TRACE_BYTES,
        native_candidate_ek_matches: true,
        ek_bytes: fixture.ek.len(),
        ek_sha3_256: Sha3_256::digest(&fixture.ek)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        verifier_setup_ms,
        chain_verify_ms,
        total_component_proof_bytes: bundle.components.iter().map(|c| c.proof.len()).sum(),
        elapsed_seconds: start.elapsed().as_secs_f64(),
    })
}
