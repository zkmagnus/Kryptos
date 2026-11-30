//! Boolean SHAKE256 baseline for one eta=2 PRF (32-byte seed, one-byte nonce).
//!
//! All 24 Keccak-f rounds and all 128 output bytes are constrained. This is a
//! deliberately simple baseline, not an optimized Keccak chip or full keygen.

use ff::Field;
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    dev::CircuitCost,
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column,
        ConstraintSystem, Error, Fixed, Instance, Selector, SingleVerifier,
    },
    poly::{commitment::Params, Rotation},
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::{pallas::Base as Fp, vesta};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use serde::Serialize;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use std::time::Instant;

type Bit = AssignedCell<Fp, Fp>;

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
const RHO: [[usize; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

#[derive(Clone, Debug)]
pub struct ShakeCircuit {
    seed: Option<[u8; 32]>,
    nonce: u8,
}

impl ShakeCircuit {
    pub fn new(seed: [u8; 32], nonce: u8) -> Self {
        Self {
            seed: Some(seed),
            nonce,
        }
    }
    pub fn public_instances(&self) -> Vec<Fp> {
        let mut hash = Shake256::default();
        hash.update(&self.seed.expect("concrete seed"));
        hash.update(&[self.nonce]);
        let mut output = [0u8; 128];
        hash.finalize_xof().read(&mut output);
        output
            .chunks_exact(8)
            .map(|bytes| Fp::from(u64::from_le_bytes(bytes.try_into().unwrap())))
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct ShakeConfig {
    advice: [Column<Advice>; 4],
    instance: Column<Instance>,
    boolean: Selector,
    xor: Selector,
    chi: Selector,
    pack: Selector,
}

#[derive(Clone, Copy)]
enum Operation {
    Xor,
    Chi,
}

fn operations(
    config: &ShakeConfig,
    mut layouter: impl Layouter<Fp>,
    op: Operation,
    inputs: Vec<[Bit; 3]>,
) -> Result<Vec<Bit>, Error> {
    let mut outputs = Vec::with_capacity(inputs.len());
    // Bound region sizes: upstream MockProver scans region cells linearly.
    for chunk in inputs.chunks(64) {
        let assigned = layouter.assign_region(
            || "bounded Boolean operations",
            |mut region| {
                chunk
                    .iter()
                    .enumerate()
                    .map(|(row, input)| {
                        let a = input[0].copy_advice(|| "a", &mut region, config.advice[0], row)?;
                        let b = input[1].copy_advice(|| "b", &mut region, config.advice[1], row)?;
                        let value = match op {
                            Operation::Xor => {
                                config.xor.enable(&mut region, row)?;
                                a.value()
                                    .copied()
                                    .zip(b.value().copied())
                                    .map(|(a, b)| a + b - Fp::from(2) * a * b)
                            }
                            Operation::Chi => {
                                config.chi.enable(&mut region, row)?;
                                let c = input[2].copy_advice(
                                    || "c",
                                    &mut region,
                                    config.advice[2],
                                    row,
                                )?;
                                a.value()
                                    .copied()
                                    .zip(b.value().copied())
                                    .zip(c.value().copied())
                                    .map(|((a, b), c)| {
                                        a + (Fp::ONE - b) * c - Fp::from(2) * a * (Fp::ONE - b) * c
                                    })
                            }
                        };
                        region.assign_advice(|| "output", config.advice[3], row, || value)
                    })
                    .collect::<Result<Vec<_>, _>>()
            },
        )?;
        outputs.extend(assigned);
    }
    Ok(outputs)
}

impl Circuit<Fp> for ShakeCircuit {
    type Config = ShakeConfig;
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        Self {
            seed: None,
            nonce: self.nonce,
        }
    }
    fn configure(meta: &mut ConstraintSystem<Fp>) -> ShakeConfig {
        let advice = std::array::from_fn(|_| meta.advice_column());
        for col in advice {
            meta.enable_equality(col);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let constant: Column<Fixed> = meta.fixed_column();
        meta.enable_constant(constant);
        let boolean = meta.selector();
        let xor = meta.selector();
        let chi = meta.selector();
        let pack = meta.selector();
        meta.create_gate("input bit is boolean", |m| {
            let q = m.query_selector(boolean);
            let a = m.query_advice(advice[0], Rotation::cur());
            vec![q * a.clone() * (a - halo2_proofs::plonk::Expression::Constant(Fp::ONE))]
        });
        meta.create_gate("Boolean xor", |m| {
            let q = m.query_selector(xor);
            let a = m.query_advice(advice[0], Rotation::cur());
            let b = m.query_advice(advice[1], Rotation::cur());
            let out = m.query_advice(advice[3], Rotation::cur());
            vec![q * (out - a.clone() - b.clone() + a * b * Fp::from(2))]
        });
        meta.create_gate("Keccak chi", |m| {
            let q = m.query_selector(chi);
            let a = m.query_advice(advice[0], Rotation::cur());
            let b = m.query_advice(advice[1], Rotation::cur());
            let c = m.query_advice(advice[2], Rotation::cur());
            let out = m.query_advice(advice[3], Rotation::cur());
            let term = (halo2_proofs::plonk::Expression::Constant(Fp::ONE) - b) * c;
            vec![q * (out - a.clone() - term.clone() + a * term * Fp::from(2))]
        });
        meta.create_gate("pack output limb", |m| {
            let q = m.query_selector(pack);
            let a = m.query_advice(advice[0], Rotation::cur());
            let b = m.query_advice(advice[1], Rotation::cur());
            let out = m.query_advice(advice[3], Rotation::cur());
            vec![q * (out - a * Fp::from(2) - b)]
        });
        ShakeConfig {
            advice,
            instance,
            boolean,
            xor,
            chi,
            pack,
        }
    }
    fn synthesize(
        &self,
        config: ShakeConfig,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let (zero, one, seed) = layouter.assign_region(
            || "seed and constants",
            |mut region| {
                let zero =
                    region.assign_advice_from_constant(|| "zero", config.advice[0], 0, Fp::ZERO)?;
                let one =
                    region.assign_advice_from_constant(|| "one", config.advice[0], 1, Fp::ONE)?;
                let seed = (0..256)
                    .map(|bit| {
                        config.boolean.enable(&mut region, bit + 2)?;
                        region.assign_advice(
                            || "seed bit",
                            config.advice[0],
                            bit + 2,
                            || {
                                self.seed.map_or(Value::unknown(), |seed| {
                                    Value::known(Fp::from(u64::from(
                                        (seed[bit / 8] >> (bit % 8)) & 1,
                                    )))
                                })
                            },
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((zero, one, seed))
            },
        )?;
        let mut state = vec![zero.clone(); 1600];
        state[..256].clone_from_slice(&seed);
        for bit in 0..8 {
            state[256 + bit] = if (self.nonce >> bit) & 1 == 1 {
                one.clone()
            } else {
                zero.clone()
            };
        }
        // SHAKE domain suffix 0x1f and pad10*1 in the 136-byte rate block.
        for bit in 0..5 {
            state[264 + bit] = one.clone();
        }
        state[135 * 8 + 7] = one.clone();
        for (round, rc) in RC.into_iter().enumerate() {
            let mut c: Vec<Bit> = (0..320)
                .map(|i| state[(i / 64) * 64 + i % 64].clone())
                .collect();
            for y in 1..5 {
                let inputs = (0..320)
                    .map(|i| {
                        [
                            c[i].clone(),
                            state[((i / 64) + 5 * y) * 64 + i % 64].clone(),
                            zero.clone(),
                        ]
                    })
                    .collect();
                c = operations(
                    &config,
                    layouter.namespace(|| format!("round {round} theta parity {y}")),
                    Operation::Xor,
                    inputs,
                )?;
            }
            let d = operations(
                &config,
                layouter.namespace(|| format!("round {round} theta offsets")),
                Operation::Xor,
                (0..320)
                    .map(|i| {
                        let x = i / 64;
                        let z = i % 64;
                        [
                            c[((x + 4) % 5) * 64 + z].clone(),
                            c[((x + 1) % 5) * 64 + (z + 63) % 64].clone(),
                            zero.clone(),
                        ]
                    })
                    .collect(),
            )?;
            state = operations(
                &config,
                layouter.namespace(|| format!("round {round} theta apply")),
                Operation::Xor,
                (0..1600)
                    .map(|i| {
                        [
                            state[i].clone(),
                            d[((i / 64) % 5) * 64 + i % 64].clone(),
                            zero.clone(),
                        ]
                    })
                    .collect(),
            )?;
            let mut b = vec![zero.clone(); 1600];
            for x in 0..5 {
                for y in 0..5 {
                    for z in 0..64 {
                        b[(y + 5 * ((2 * x + 3 * y) % 5)) * 64 + (z + RHO[x][y]) % 64] =
                            state[(x + 5 * y) * 64 + z].clone();
                    }
                }
            }
            state = operations(
                &config,
                layouter.namespace(|| format!("round {round} chi")),
                Operation::Chi,
                (0..1600)
                    .map(|i| {
                        let lane = i / 64;
                        let x = lane % 5;
                        let y = lane / 5;
                        let z = i % 64;
                        [
                            b[i].clone(),
                            b[((x + 1) % 5 + 5 * y) * 64 + z].clone(),
                            b[((x + 2) % 5 + 5 * y) * 64 + z].clone(),
                        ]
                    })
                    .collect(),
            )?;
            let set_bits: Vec<_> = (0..64).filter(|z| rc >> z & 1 == 1).collect();
            let changed = operations(
                &config,
                layouter.namespace(|| format!("round {round} iota")),
                Operation::Xor,
                set_bits
                    .iter()
                    .map(|&z| [state[z].clone(), one.clone(), zero.clone()])
                    .collect(),
            )?;
            for (z, cell) in set_bits.into_iter().zip(changed) {
                state[z] = cell;
            }
        }
        for limb in 0..16 {
            let output = layouter.assign_region(
                || "pack 64 output bits",
                |mut region| {
                    let mut acc = zero.clone();
                    for (row, z) in (0..64).rev().enumerate() {
                        config.pack.enable(&mut region, row)?;
                        let a = acc.copy_advice(|| "prefix", &mut region, config.advice[0], row)?;
                        let b = state[limb * 64 + z].copy_advice(
                            || "bit",
                            &mut region,
                            config.advice[1],
                            row,
                        )?;
                        let next = a
                            .value()
                            .copied()
                            .zip(b.value().copied())
                            .map(|(a, b)| a.double() + b);
                        acc = region.assign_advice(
                            || "next prefix",
                            config.advice[3],
                            row,
                            || next,
                        )?;
                    }
                    Ok(acc)
                },
            )?;
            layouter.constrain_instance(output.cell(), config.instance, limb)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ShakeMetrics {
    pub scope: &'static str,
    pub nonce: u8,
    pub output_bytes: usize,
    pub k: u32,
    pub rows: usize,
    pub advice_columns: usize,
    pub fixed_columns: usize,
    pub instance_columns: usize,
    pub lookups: usize,
    pub degree: usize,
    pub calculated_proof_bytes: usize,
}
fn cost_number(debug: &str, name: &str) -> Result<usize, String> {
    let marker = format!("{name}: ");
    let suffix = debug
        .split_once(&marker)
        .ok_or_else(|| format!("missing cost field {name}"))?
        .1;
    suffix
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .map_err(|_| format!("invalid cost field {name}"))
}
pub fn shake_metrics(nonce: u8) -> Result<ShakeMetrics, String> {
    let circuit = ShakeCircuit::new([0x42; 32], nonce).without_witnesses();
    let first = CircuitCost::<vesta::Point, _>::measure(18, &circuit);
    let debug = format!("{first:?}");
    let rows = cost_number(&debug, "max_rows")?;
    let k = (rows + 64).next_power_of_two().ilog2().max(5);
    let cost = CircuitCost::<vesta::Point, _>::measure(k, &circuit);
    Ok(ShakeMetrics {
        scope: "boolean_shake256_eta2_prf_and_output_encoding_only",
        nonce,
        output_bytes: 128,
        k,
        rows,
        advice_columns: cost_number(&debug, "num_advice_columns")?,
        fixed_columns: cost_number(&debug, "num_fixed_columns")?,
        instance_columns: cost_number(&debug, "num_instance_columns")?,
        lookups: cost_number(&debug, "lookups")?,
        degree: cost_number(&debug, "max_deg")?,
        calculated_proof_bytes: usize::from(cost.proof_size(1)),
    })
}
#[derive(Clone, Debug, Serialize)]
pub struct ShakeProofMetrics {
    pub layout: ShakeMetrics,
    pub parameters_ms: f64,
    pub keygen_ms: f64,
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
    pub proof_size_estimate_overhead_bytes: usize,
    pub proof_verified: bool,
    pub wrong_instance_rejected: bool,
}
pub fn prove_shake(nonce: u8) -> Result<ShakeProofMetrics, String> {
    let layout = shake_metrics(nonce)?;
    let circuit = ShakeCircuit::new([0x42; 32], nonce);
    let public = circuit.public_instances();
    let columns = [public.as_slice()];
    let instances = [columns.as_slice()];
    let start = Instant::now();
    let params = Params::<vesta::Affine>::new(layout.k);
    let parameters_ms = start.elapsed().as_secs_f64() * 1000.;
    let start = Instant::now();
    let blank = circuit.without_witnesses();
    let vk = keygen_vk(&params, &blank).map_err(|e| format!("keygen_vk: {e:?}"))?;
    let pk = keygen_pk(&params, vk.clone(), &blank).map_err(|e| format!("keygen_pk: {e:?}"))?;
    let keygen_ms = start.elapsed().as_secs_f64() * 1000.;
    let mut writer = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(Vec::new());
    let mut rng = ChaCha20Rng::from_seed([0x75; 32]);
    let start = Instant::now();
    create_proof(&params, &pk, &[circuit], &instances, &mut rng, &mut writer)
        .map_err(|e| format!("create_proof: {e:?}"))?;
    let proof = writer.finalize();
    let prove_ms = start.elapsed().as_secs_f64() * 1000.;
    // CircuitCost includes a lookup-only [-1, 0] query set even for this
    // lookup-free circuit with no previous-row queries (dev/cost.rs:305-307).
    let proof_size_estimate_overhead_bytes = 32;
    if proof.len() + proof_size_estimate_overhead_bytes != layout.calculated_proof_bytes {
        return Err(format!(
            "proof-size mismatch: actual {}, calculated {}",
            proof.len(),
            layout.calculated_proof_bytes
        ));
    }
    let start = Instant::now();
    let mut reader = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(proof.as_slice());
    verify_proof(
        &params,
        &vk,
        SingleVerifier::new(&params),
        &instances,
        &mut reader,
    )
    .map_err(|e| format!("verify_proof: {e:?}"))?;
    let verify_ms = start.elapsed().as_secs_f64() * 1000.;
    let mut wrong = public;
    wrong[0] += Fp::ONE;
    let wrong_columns = [wrong.as_slice()];
    let wrong_instances = [wrong_columns.as_slice()];
    let mut reader = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(proof.as_slice());
    let wrong_instance_rejected = verify_proof(
        &params,
        &vk,
        SingleVerifier::new(&params),
        &wrong_instances,
        &mut reader,
    )
    .is_err();
    if !wrong_instance_rejected {
        return Err("wrong public SHAKE output accepted".into());
    }
    Ok(ShakeProofMetrics {
        layout,
        parameters_ms,
        keygen_ms,
        prove_ms,
        verify_ms,
        proof_bytes: proof.len(),
        proof_size_estimate_overhead_bytes,
        proof_verified: true,
        wrong_instance_rejected,
    })
}
