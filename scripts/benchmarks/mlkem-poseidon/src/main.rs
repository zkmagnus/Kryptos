//! Measurements for public, synthetic research fixtures only.

use std::{env, hint::black_box, process, time::Instant};

use kryptos_mlkem_poseidon_research::{
    cbd_circuit::{metrics as cbd_metrics, prove_cbd},
    crypto::{poseidon_bytes, ROLE_G, ROLE_PRF},
    expansion::{expansion_metrics, prove_expansion, prove_seed_bound_expansion, ExpansionCircuit},
    keygen,
    sample_ntt::{
        fixture_seed, trace as trace_sample_ntt, TRACE_BLOCKS, TRACE_BYTES, TRACE_TRIPLES,
    },
    sample_ntt_circuit::metrics as sample_ntt_decode_metrics,
    shake_baseline::{prove_shake, shake_metrics},
    Backend,
};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;

fn number<T: std::str::FromStr>(argument: Option<String>, default: T) -> Result<T, String> {
    argument.map_or(Ok(default), |value| {
        value
            .parse()
            .map_err(|_| format!("Invalid number: {value}"))
    })
}

fn fixture(index: usize) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"Kryptos ML-KEM Poseidon research public fixture v1");
    hash.update((index as u64).to_le_bytes());
    hash.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn native(iterations: usize, order: usize) -> Result<Value, String> {
    if !(1..=100_000).contains(&iterations) {
        return Err("iterations must be in 1..=100000".into());
    }
    if order > 4 {
        return Err("backend order rotation must be 0..=4".into());
    }
    // Prepare identical inputs before either timer. Warm up each implementation.
    let inputs: Vec<_> = (0..iterations).map(fixture).collect();
    let mut measurements = Vec::new();
    let mut backends = [
        ("standard", Backend::Standard),
        ("poseidon-expand", Backend::PoseidonExpand),
        (
            "poseidon-expand-shared-prefix",
            Backend::PoseidonExpandSharedPrefix,
        ),
        ("poseidon-keygen", Backend::PoseidonKeygen),
        (
            "poseidon-keygen-shared-prefix",
            Backend::PoseidonKeygenSharedPrefix,
        ),
    ];
    backends.rotate_left(order);
    for (label, backend) in backends {
        for index in 0..4 {
            black_box(keygen(backend, fixture(index)));
        }
        let mut samples = Vec::with_capacity(iterations);
        let mut last = None;
        for seed in &inputs {
            let started = Instant::now();
            let output = black_box(keygen(backend, black_box(*seed)));
            samples.push(started.elapsed().as_nanos() as u64);
            last = Some(output);
        }
        let last = last.ok_or("No measurement samples")?;
        let total: u128 = samples.iter().map(|sample| u128::from(*sample)).sum();
        samples.sort_unstable();
        let median_ns = if iterations % 2 == 0 {
            (samples[iterations / 2 - 1] as f64 + samples[iterations / 2] as f64) / 2.0
        } else {
            samples[iterations / 2] as f64
        };
        let digest = Sha3_256::digest(&last.ek);
        measurements.push(json!({
            "backend": label,
            "iterations": iterations,
            "total_seconds": total as f64 / 1e9,
            "mean_microseconds": total as f64 / iterations as f64 / 1e3,
            "median_microseconds": median_ns / 1e3,
            "min_microseconds": samples[0] as f64 / 1e3,
            "encapsulation_key_bytes": last.ek.len(),
            "pke_decryption_key_bytes": last.dk_pke.len(),
            "last_ek_sha3_256": hex(&digest),
            "last_keygen_diagnostics": last.diagnostics,
        }));
    }
    Ok(json!({
        "scope": "native K-PKE.KeyGen; excludes KEM H/J and encapsulation/decapsulation",
        "inputs": "identical unfunded deterministic public fixtures, precomputed outside timer",
        "backend_order": backends.map(|(label, _)| label),
        "measurements": measurements,
    }))
}

fn sample_ntt_trace(seed_count: usize) -> Result<Value, String> {
    if !(1..=256).contains(&seed_count) {
        return Err("trace seed count must be 1..=256".into());
    }
    let mut accepted_histogram = BTreeMap::<usize, usize>::new();
    let mut selected_prefix_bytes = Vec::with_capacity(seed_count * 9);
    let mut exhausted = Vec::new();
    for seed_index in 0..seed_count {
        let seed = fixture_seed(seed_index as u8);
        for i in 0..3u8 {
            for j in 0..3u8 {
                match trace_sample_ntt(seed, i, j) {
                    Ok(trace) => {
                        *accepted_histogram
                            .entry(trace.accepted_in_budget)
                            .or_default() += 1;
                        selected_prefix_bytes.push(trace.bytes_through_last_selected);
                    }
                    Err(error) => exhausted.push(json!({
                        "seed_index": seed_index,
                        "i": i,
                        "j": j,
                        "nonce": error.nonce,
                        "accepted": error.accepted,
                        "budget": error.budget,
                    })),
                }
            }
        }
    }
    let trace_count = seed_count * 9;
    selected_prefix_bytes.sort_unstable();
    let median_prefix_bytes = if selected_prefix_bytes.is_empty() {
        None
    } else {
        Some(selected_prefix_bytes[selected_prefix_bytes.len() / 2])
    };
    Ok(json!({
        "scope": "native_fixed_budget_sample_ntt_trace; not a circuit proof",
        "seed_fixtures": seed_count,
        "matrix_polynomial_streams": trace_count,
        "triples_per_stream": TRACE_TRIPLES,
        "candidates_per_stream": TRACE_TRIPLES * 2,
        "bytes_per_stream": TRACE_BYTES,
        "poseidon_blocks_per_stream": TRACE_BLOCKS,
        "required_coefficients": 256,
        "exhausted_streams": exhausted,
        "accepted_candidate_histogram": accepted_histogram,
        "median_bytes_through_256th_accepted_candidate": median_prefix_bytes,
        "maximum_bytes_through_256th_accepted_candidate": selected_prefix_bytes.last(),
    }))
}

fn run() -> Result<Value, String> {
    let mut arguments = env::args().skip(1);
    let mode = arguments.next().unwrap_or_else(|| "native".into());
    let result = match mode.as_str() {
        "native" => native(
            number(arguments.next(), 32usize)?,
            number(arguments.next(), 0usize)?,
        )?,
        "layout" | "proof" => {
            let blocks = number(arguments.next(), 8usize)?;
            let role = number(arguments.next(), 2u64)?;
            let nonce = number(arguments.next(), 512u64)?;
            if !(1..=64).contains(&blocks) || !(1..=3).contains(&role) {
                return Err("blocks must be 1..=64 and role must be 1..=3".into());
            }
            if mode == "layout" {
                serde_json::to_value(expansion_metrics(role, nonce, blocks)?)
                    .map_err(|error| error.to_string())?
            } else {
                serde_json::to_value(prove_expansion(role, nonce, blocks)?)
                    .map_err(|error| error.to_string())?
            }
        }
        "shake-layout" | "shake-proof" => {
            let nonce = number(arguments.next(), 0u8)?;
            if mode == "shake-layout" {
                serde_json::to_value(shake_metrics(nonce)?)
                    .map_err(|error| error.to_string())?
            } else {
                serde_json::to_value(prove_shake(nonce)?)
                    .map_err(|error| error.to_string())?
            }
        }
        "sample-ntt-trace" => serde_json::to_value(sample_ntt_trace(number(
            arguments.next(),
            32usize,
        )?)?)
        .map_err(|error| error.to_string())?,
        "sample-ntt-decode-layout" => {
            serde_json::to_value(sample_ntt_decode_metrics()?).map_err(|error| error.to_string())?
        }
        "cbd-layout" => serde_json::to_value(cbd_metrics()?).map_err(|error| error.to_string())?,
        "keygen-chain-check" => serde_json::to_value(
            kryptos_mlkem_poseidon_research::keygen_chain::verify_mock_chain([0x42; 32])?
        ).map_err(|error| error.to_string())?,
        "keygen-proof-chain" => serde_json::to_value(
            kryptos_mlkem_poseidon_research::keygen_proofs::prove_keygen_chain([0x42; 32])?
        ).map_err(|error| error.to_string())?,
        "lattice-layout" => json!({
            "ntt": kryptos_mlkem_poseidon_research::ntt_circuit::metrics()?,
            "matvec": kryptos_mlkem_poseidon_research::matvec_circuit::metrics()?,
            "encoding": kryptos_mlkem_poseidon_research::encoding_circuit::metrics()?,
            "full_keygen_proof": false
        }),
        "lattice-proof-chain" => serde_json::to_value(
            kryptos_mlkem_poseidon_research::lattice_proofs::prove_lattice_chain([0x42; 32])?
        ).map_err(|error| error.to_string())?,
        "cbd-proof-chain" => {
            let seed = [0x42; 32];
            let dimension = 3u64;
            let g_bytes = poseidon_bytes(&seed, ROLE_G, dimension, 64);
            let sigma: [u8; 32] = g_bytes[32..].try_into().unwrap();
            let g_circuit = ExpansionCircuit::new(seed, ROLE_G, dimension, 4);
            let g_instances = g_circuit.public_instances();
            let g_proof = prove_expansion(ROLE_G, dimension, 4)?;

            let eta2_nonce = 2u64 << 8;
            let prf_circuit = ExpansionCircuit::new_seed_bound(sigma, ROLE_PRF, eta2_nonce, 8);
            let prf_instances = prf_circuit.public_instances();
            if prf_instances[..4] != g_instances[4..8] {
                return Err("G sigma limbs do not match the PRF seed limbs".into());
            }
            let prf_proof = prove_seed_bound_expansion(sigma, ROLE_PRF, eta2_nonce, 8)?;
            let prf_bytes: [u8; 128] = poseidon_bytes(&sigma, ROLE_PRF, eta2_nonce, 128)
                .try_into()
                .unwrap();
            let cbd_proof = prove_cbd(prf_bytes, prf_instances[4..].to_vec())?;
            json!({
                "scope": "candidate_keygen_G_to_one_eta2_CBD_polynomial_component_proof_chain",
                "dimension": dimension,
                "proof_chain": [
                    {"relation": "private_d_to_rho_sigma", "proof": g_proof},
                    {"relation": "public_sigma_to_eta2_prf_limbs", "proof": prf_proof},
                    {"relation": "public_prf_limbs_to_canonical_CBD_polynomial", "proof": cbd_proof}
                ],
                "links": {
                    "g_sigma_to_prf_seed_limbs_equal": true,
                    "prf_output_limbs_to_cbd_input_limbs_equal": true
                },
                "complete_seed_to_ek_proof": false
            })
        }
        _ => return Err("usage: research [native ITERATIONS ORDER | layout BLOCKS ROLE NONCE | proof BLOCKS ROLE NONCE | shake-layout NONCE | shake-proof NONCE | cbd-layout | cbd-proof-chain | keygen-chain-check | keygen-proof-chain | lattice-layout | lattice-proof-chain]".into()),
    };
    if arguments.next().is_some() {
        return Err("Unexpected extra argument".into());
    }
    Ok(result)
}

fn main() {
    match run() {
        Ok(value) => println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("JSON output")
        ),
        Err(error) => {
            eprintln!("{error}");
            process::exit(1);
        }
    }
}
