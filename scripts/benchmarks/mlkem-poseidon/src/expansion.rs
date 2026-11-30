//! Constrained counter-mode Poseidon expansion for the isolated keygen experiment.
//!
//! This relation proves only seed packing, the specified Poseidon hashes, and
//! canonical low-128-bit output extraction. It does not prove sampling, NTT,
//! matrix multiplication, SHA3 seed expansion, or an entire ML-KEM keygen.

use std::time::Instant;

use ff::{Field, PrimeField};
use halo2_gadgets::poseidon::{
    primitives::{ConstantLength, P128Pow5T3},
    Hash, Pow5Chip, Pow5Config,
};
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

const SUITE_TAG: u64 = 0x4b50_5f4b_454d_5f31;
// Pallas base-field modulus, encoded as little-endian integer bytes.
const MODULUS: [u8; 32] = [
    0x01, 0x00, 0x00, 0x00, 0xed, 0x30, 0x2d, 0x99, 0x1b, 0xf9, 0x4c, 0x09, 0xfc, 0x98, 0x46, 0x22,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
];

/// A private 32-byte seed expanded into public 128-bit blocks.
///
/// Role, nonce, suite tag and sequential counters are fixed by the verification
/// key. Instances contain two little-endian 64-bit limbs per output block.
#[derive(Clone, Debug)]
pub struct ExpansionCircuit {
    seed: Option<[u8; 32]>,
    role: u64,
    nonce: u64,
    blocks: usize,
    bind_seed: bool,
    digest_overrides: Vec<Option<[u8; 32]>>,
}

/// Columns shared between Poseidon and the binary encoding checks.
#[derive(Clone, Debug)]
pub struct ExpansionConfig {
    advice: [Column<Advice>; 5],
    fixed: [Column<Fixed>; 6],
    instance: Column<Instance>,
    encoding: Selector,
    canonical: Selector,
    poseidon: Pow5Config<Fp, 3, 2>,
}

impl ExpansionCircuit {
    /// Constructs a bounded research circuit. Each block emits sixteen bytes.
    pub fn new(seed: [u8; 32], role: u64, nonce: u64, blocks: usize) -> Self {
        assert!((1..=128).contains(&blocks), "block count must be 1..=128");
        Self {
            seed: Some(seed),
            role,
            nonce,
            blocks,
            bind_seed: false,
            digest_overrides: vec![None; blocks],
        }
    }

    /// Constructs an expansion relation whose 32-byte seed is also exposed as
    /// four little-endian 64-bit public limbs before the output limbs. This
    /// permits verifier-level composition with a prior proof that derived the
    /// seed, such as `rho` or `sigma` from key-generation `G`.
    pub fn new_seed_bound(seed: [u8; 32], role: u64, nonce: u64, blocks: usize) -> Self {
        let mut circuit = Self::new(seed, role, nonce, blocks);
        circuit.bind_seed = true;
        circuit
    }

    /// Installs a deliberately chosen digest encoding for adversarial tests.
    ///
    /// A noncanonical encoding congruent to the true hash must be rejected even
    /// when its low limbs are also supplied as the public output.
    #[doc(hidden)]
    pub fn with_digest_encoding_override(mut self, block: usize, bytes: [u8; 32]) -> Self {
        self.digest_overrides[block] = Some(bytes);
        self
    }

    fn digest_encoding(&self, block: usize) -> Option<[u8; 32]> {
        self.digest_overrides[block].or_else(|| {
            self.seed.map(|seed| {
                crate::crypto::poseidon_block(&seed, self.role, self.nonce, block as u64).to_repr()
            })
        })
    }

    /// Expected public output limbs for the supplied seed and witness encodings.
    pub fn public_instances(&self) -> Vec<Fp> {
        let mut instances = if self.bind_seed {
            let seed = self.seed.expect("a concrete seed is required");
            (0..4)
                .map(|limb| {
                    let start = limb * 8;
                    Fp::from(u64::from_le_bytes(
                        seed[start..start + 8].try_into().unwrap(),
                    ))
                })
                .collect()
        } else {
            Vec::new()
        };
        instances.extend((0..self.blocks).flat_map(|block| {
            let bytes = self
                .digest_encoding(block)
                .expect("a concrete seed is required");
            [
                Fp::from(u64::from_le_bytes(bytes[0..8].try_into().unwrap())),
                Fp::from(u64::from_le_bytes(bytes[8..16].try_into().unwrap())),
            ]
        }));
        instances
    }
}

impl Circuit<Fp> for ExpansionCircuit {
    type Config = ExpansionConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            seed: None,
            digest_overrides: vec![None; self.blocks],
            ..self.clone()
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice = std::array::from_fn(|_| meta.advice_column());
        let fixed = std::array::from_fn(|_| meta.fixed_column());
        let instance = meta.instance_column();
        for column in advice {
            meta.enable_equality(column);
        }
        meta.enable_equality(instance);
        meta.enable_constant(fixed[5]);
        let poseidon = Pow5Chip::configure::<P128Pow5T3>(
            meta,
            [advice[0], advice[1], advice[2]],
            advice[3],
            [fixed[0], fixed[1], fixed[2]],
            [fixed[3], fixed[4], fixed[5]],
        );
        let encoding = meta.selector();
        let canonical = meta.selector();
        meta.create_gate("bit decomposition and 64-bit output limbs", |meta| {
            let q = meta.query_selector(encoding);
            let bit = meta.query_advice(advice[0], Rotation::cur());
            let acc = meta.query_advice(advice[1], Rotation::cur());
            let next_acc = meta.query_advice(advice[1], Rotation::next());
            let chunk = meta.query_advice(advice[4], Rotation::cur());
            let next_chunk = meta.query_advice(advice[4], Rotation::next());
            let reset = meta.query_fixed(fixed[1]);
            let one = halo2_proofs::plonk::Expression::Constant(Fp::ONE);
            vec![
                q.clone() * bit.clone() * (one.clone() - bit.clone()),
                q.clone() * (next_acc - acc * Fp::from(2) - bit.clone()),
                q * (next_chunk - chunk * Fp::from(2) * (one - reset) - bit),
            ]
        });
        // A binary lexicographic comparison to p. With boolean input bits and
        // fixed modulus bits these recurrences force unique boolean eq/less
        // values, starting at (1,0). Requiring less=1 enforces the INTEGER x<p,
        // so modular recomposition cannot accept a witness encoding x+p.
        meta.create_gate("canonical integer is strictly below p", |meta| {
            let q = meta.query_selector(canonical);
            let bit = meta.query_advice(advice[0], Rotation::cur());
            let equal = meta.query_advice(advice[2], Rotation::cur());
            let less = meta.query_advice(advice[3], Rotation::cur());
            let next_equal = meta.query_advice(advice[2], Rotation::next());
            let next_less = meta.query_advice(advice[3], Rotation::next());
            let modulus_bit = meta.query_fixed(fixed[0]);
            let one = halo2_proofs::plonk::Expression::Constant(Fp::ONE);
            let same = modulus_bit.clone() * bit.clone()
                + (one.clone() - modulus_bit.clone()) * (one.clone() - bit.clone());
            vec![
                q.clone() * (next_equal - equal.clone() * same),
                q * (next_less - less - equal * modulus_bit * (one - bit)),
            ]
        });
        ExpansionConfig {
            advice,
            fixed,
            instance,
            encoding,
            canonical,
            poseidon,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let seed_encodings = (0..2)
            .map(|limb| {
                let encoding = self.seed.map(|seed| {
                    let mut bytes = [0; 32];
                    bytes[..16].copy_from_slice(&seed[limb * 16..limb * 16 + 16]);
                    bytes
                });
                decompose(
                    &config,
                    layouter.namespace(|| format!("seed limb {limb}")),
                    encoding,
                    false,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        if self.bind_seed {
            // `decompose` returns each 128-bit seed half as [high64, low64].
            // Reverse each pair to match the byte-order public limbs.
            for half in 0..2 {
                let chunks = &seed_encodings[half].1;
                layouter.constrain_instance(chunks[1].cell(), config.instance, half * 2)?;
                layouter.constrain_instance(chunks[0].cell(), config.instance, half * 2 + 1)?;
            }
        }
        let seed_limbs: Vec<_> = seed_encodings
            .iter()
            .map(|(whole, _)| whole.clone())
            .collect();
        let output_offset = if self.bind_seed { 4 } else { 0 };
        for block in 0..self.blocks {
            let message = layouter.assign_region(
                || "counter hash inputs",
                |mut region| {
                    let suite = region.assign_advice_from_constant(
                        || "suite tag",
                        config.advice[0],
                        0,
                        Fp::from(SUITE_TAG),
                    )?;
                    let role = region.assign_advice_from_constant(
                        || "role",
                        config.advice[1],
                        0,
                        Fp::from(self.role),
                    )?;
                    let low = seed_limbs[0].copy_advice(
                        || "seed low",
                        &mut region,
                        config.advice[2],
                        0,
                    )?;
                    let high = seed_limbs[1].copy_advice(
                        || "seed high",
                        &mut region,
                        config.advice[3],
                        0,
                    )?;
                    let nonce = region.assign_advice_from_constant(
                        || "nonce",
                        config.advice[0],
                        1,
                        Fp::from(self.nonce),
                    )?;
                    let counter = region.assign_advice_from_constant(
                        || "counter",
                        config.advice[1],
                        1,
                        Fp::from(block as u64),
                    )?;
                    Ok([suite, role, low, high, nonce, counter])
                },
            )?;
            let chip = Pow5Chip::construct(config.poseidon.clone());
            let hasher = Hash::<_, _, P128Pow5T3, ConstantLength<6>, 3, 2>::init(
                chip,
                layouter.namespace(|| format!("block {block} init")),
            )?;
            let hash = hasher.hash(
                layouter.namespace(|| format!("block {block} hash")),
                message,
            )?;
            let (decoded, limbs) = decompose(
                &config,
                layouter.namespace(|| format!("block {block} canonical extraction")),
                self.digest_encoding(block),
                true,
            )?;
            layouter.assign_region(
                || "hash encoding binding",
                |mut region| region.constrain_equal(hash.cell(), decoded.cell()),
            )?;
            // Decomposition records chunks in descending order: high127,
            // middle64, low64. Only the low128 bits are emitted.
            layouter.constrain_instance(
                limbs[2].cell(),
                config.instance,
                output_offset + block * 2,
            )?;
            layouter.constrain_instance(
                limbs[1].cell(),
                config.instance,
                output_offset + block * 2 + 1,
            )?;
        }
        Ok(())
    }
}

fn bit(bytes: &[u8; 32], index: usize) -> bool {
    bytes[index / 8] >> (index % 8) & 1 == 1
}

fn decompose(
    config: &ExpansionConfig,
    mut layouter: impl Layouter<Fp>,
    encoding: Option<[u8; 32]>,
    canonical: bool,
) -> Result<(AssignedCell<Fp, Fp>, Vec<AssignedCell<Fp, Fp>>), Error> {
    let n = if canonical { 255 } else { 128 };
    let boundaries: &[usize] = if canonical {
        &[127, 191, 255]
    } else {
        &[64, 128]
    };
    layouter.assign_region(
        || "binary integer encoding",
        |mut region| {
            let mut acc = Value::known(Fp::ZERO);
            let mut chunk = Value::known(Fp::ZERO);
            let mut equal = Value::known(Fp::ONE);
            let mut less = Value::known(Fp::ZERO);
            let mut chunks = Vec::new();
            let mut whole = None;
            for row in 0..=n {
                let acc_cell =
                    region.assign_advice(|| "integer prefix", config.advice[1], row, || acc)?;
                let chunk_cell =
                    region.assign_advice(|| "output chunk", config.advice[4], row, || chunk)?;
                let equal_cell =
                    region.assign_advice(|| "equal prefix", config.advice[2], row, || equal)?;
                let less_cell =
                    region.assign_advice(|| "less prefix", config.advice[3], row, || less)?;
                if row == 0 {
                    region.constrain_constant(acc_cell.cell(), Fp::ZERO)?;
                    region.constrain_constant(chunk_cell.cell(), Fp::ZERO)?;
                    if canonical {
                        region.constrain_constant(equal_cell.cell(), Fp::ONE)?;
                        region.constrain_constant(less_cell.cell(), Fp::ZERO)?;
                    }
                }
                if boundaries.contains(&row) {
                    chunks.push(chunk_cell);
                }
                if row == n {
                    if canonical {
                        region.constrain_constant(less_cell.cell(), Fp::ONE)?;
                    }
                    whole = Some(acc_cell);
                    break;
                }
                config.encoding.enable(&mut region, row)?;
                let reset = row == 0 || boundaries.contains(&row);
                region.assign_fixed(
                    || "chunk reset",
                    config.fixed[1],
                    row,
                    || Value::known(Fp::from(reset)),
                )?;
                let index = n - row - 1;
                let b = encoding.map_or(Value::unknown(), |bytes| {
                    Value::known(Fp::from(bit(&bytes, index)))
                });
                region.assign_advice(|| "bit", config.advice[0], row, || b)?;
                acc = acc.zip(b).map(|(a, b)| a.double() + b);
                chunk = chunk
                    .zip(b)
                    .map(|(a, b)| if reset { b } else { a.double() + b });
                if canonical {
                    config.canonical.enable(&mut region, row)?;
                    let p = Fp::from(bit(&MODULUS, index));
                    region.assign_fixed(
                        || "modulus bit",
                        config.fixed[0],
                        row,
                        || Value::known(p),
                    )?;
                    less = less
                        .zip(equal)
                        .zip(b)
                        .map(|((l, e), b)| l + e * p * (Fp::ONE - b));
                    equal = equal
                        .zip(b)
                        .map(|(e, b)| e * (p * b + (Fp::ONE - p) * (Fp::ONE - b)));
                }
            }
            Ok((whole.expect("nonempty bit decomposition"), chunks))
        },
    )
}

/// Measured layout of the constrained expansion relation.
#[derive(Clone, Debug, Serialize)]
pub struct ExpansionMetrics {
    pub scope: &'static str,
    pub role: u64,
    pub nonce: u64,
    pub blocks: usize,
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

// halo2_proofs 0.3.5 exposes the cost fields only through Debug. Fail closed if
// its pinned representation changes rather than silently publishing zeroes.
fn cost_number(debug: &str, field: &str) -> Result<usize, String> {
    let marker = format!("{field}: ");
    let suffix = debug
        .split_once(&marker)
        .ok_or_else(|| format!("missing cost field {field}"))?
        .1;
    let digits: String = suffix.chars().take_while(char::is_ascii_digit).collect();
    digits
        .parse()
        .map_err(|_| format!("invalid cost field {field}"))
}

/// Measures expansion and canonical encoding, excluding all lattice operations.
pub fn expansion_metrics(role: u64, nonce: u64, blocks: usize) -> Result<ExpansionMetrics, String> {
    if !(1..=128).contains(&blocks) {
        return Err("block count must be 1..=128".into());
    }
    let circuit = ExpansionCircuit::new([0x42; 32], role, nonce, blocks).without_witnesses();
    let preliminary = CircuitCost::<vesta::Point, _>::measure(17, &circuit);
    let debug = format!("{preliminary:?}");
    let rows = cost_number(&debug, "max_rows")?;
    let k = (rows + 64).next_power_of_two().ilog2().max(5);
    let cost = CircuitCost::<vesta::Point, _>::measure(k, &circuit);
    Ok(ExpansionMetrics {
        scope: "poseidon_counter_expansion_and_canonical_encoding_only",
        role,
        nonce,
        blocks,
        output_bytes: blocks * 16,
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

/// Actual proof timing for the expansion microbenchmark, never full keygen.
#[derive(Clone, Debug, Serialize)]
pub struct ExpansionProofMetrics {
    pub layout: ExpansionMetrics,
    pub parameters_ms: f64,
    pub keygen_ms: f64,
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
    pub proof_size_estimate_overhead_bytes: usize,
    pub proof_verified: bool,
    pub wrong_instance_rejected: bool,
}

/// Generates and verifies a synthetic expansion proof and rejects a wrong output.
pub fn prove_expansion(
    role: u64,
    nonce: u64,
    blocks: usize,
) -> Result<ExpansionProofMetrics, String> {
    prove_expansion_circuit(
        ExpansionCircuit::new([0x42; 32], role, nonce, blocks),
        role,
        nonce,
        blocks,
        0,
    )
}

/// Generates and verifies an expansion proof whose public instances also
/// include its 32-byte seed limbs, enabling real-proof composition with a
/// relation that derives that seed.
pub fn prove_seed_bound_expansion(
    seed: [u8; 32],
    role: u64,
    nonce: u64,
    blocks: usize,
) -> Result<ExpansionProofMetrics, String> {
    prove_expansion_circuit(
        ExpansionCircuit::new_seed_bound(seed, role, nonce, blocks),
        role,
        nonce,
        blocks,
        4,
    )
}

fn prove_expansion_circuit(
    circuit: ExpansionCircuit,
    role: u64,
    nonce: u64,
    blocks: usize,
    wrong_output_index: usize,
) -> Result<ExpansionProofMetrics, String> {
    let layout = expansion_metrics(role, nonce, blocks)?;
    let public = circuit.public_instances();
    let columns = [public.as_slice()];
    let instances = [columns.as_slice()];
    let start = Instant::now();
    let params = Params::<vesta::Affine>::new(layout.k);
    let parameters_ms = start.elapsed().as_secs_f64() * 1000.0;
    let start = Instant::now();
    let blank = circuit.without_witnesses();
    let vk = keygen_vk(&params, &blank).map_err(|e| format!("keygen_vk: {e:?}"))?;
    let pk = keygen_pk(&params, vk.clone(), &blank).map_err(|e| format!("keygen_pk: {e:?}"))?;
    let keygen_ms = start.elapsed().as_secs_f64() * 1000.0;
    let start = Instant::now();
    let mut writer = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(Vec::new());
    let mut rng = ChaCha20Rng::from_seed([0x75; 32]);
    create_proof(&params, &pk, &[circuit], &instances, &mut rng, &mut writer)
        .map_err(|e| format!("create_proof: {e:?}"))?;
    let proof = writer.finalize();
    let prove_ms = start.elapsed().as_secs_f64() * 1000.0;
    // Pinned CircuitCost unconditionally counts the lookup-only point set
    // [-1, 0] (dev/cost.rs:305-307), even with no lookups. The Poseidon state
    // columns instead have the combined query set [-1, 0, 1], while encoding
    // uses [0, 1]; neither requires the lookup-only set. Its inclusion adds one
    // scalar to the estimate; retain both raw estimate and actual byte length.
    let proof_size_estimate_overhead_bytes = 32;
    if proof.len() + proof_size_estimate_overhead_bytes != layout.calculated_proof_bytes {
        return Err(format!(
            "proof length {} differs from calculated {}",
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
    let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
    let mut wrong = public;
    wrong[wrong_output_index] += Fp::ONE;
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
        return Err("proof unexpectedly accepted the wrong public output".into());
    }
    Ok(ExpansionProofMetrics {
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
