//! Halo2 decoding relation for one eta-2 ML-KEM CBD polynomial.
//!
//! The circuit binds 128 private PRF bytes to the same sixteen 64-bit output
//! limbs used by `ExpansionCircuit`, then decodes the low nibble before the
//! high nibble of each byte into 256 canonical coefficients. It covers only
//! this eta-2 polynomial; it does not prove seed expansion or NTT processing.

use ff::Field;
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    dev::CircuitCost,
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column,
        ConstraintSystem, Error, Instance, Selector, SingleVerifier,
    },
    poly::commitment::Params,
    poly::Rotation,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use hybrid_array::typenum::U2;
use pasta_curves::{pallas::Base as Fp, vesta};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use serde::Serialize;

const PRF_BYTES: usize = 128;
const LIMB_COUNT: usize = PRF_BYTES / 8;
const COEFFICIENT_COUNT: usize = 256;
const Q: u64 = 3329;
const PARAMETER_K: u32 = 12;

#[derive(Clone, Debug)]
pub struct CbdCircuit {
    bytes: Option<[u8; PRF_BYTES]>,
    coefficients: Option<[u16; COEFFICIENT_COUNT]>,
    limbs: Vec<Fp>,
}

#[derive(Clone, Debug)]
pub struct Config {
    advice: [Column<Advice>; 9],
    instance: Column<Instance>,
    byte_step: Selector,
    limb: Selector,
    coefficient: Selector,
}

impl CbdCircuit {
    /// Create a decoder linked to the sixteen public limbs emitted by an
    /// eight-block `ExpansionCircuit`.
    pub fn new(bytes: [u8; PRF_BYTES], limbs: Vec<Fp>) -> Self {
        assert_eq!(limbs.len(), LIMB_COUNT, "eta-2 PRF requires 16 limbs");
        let coefficients = decode_eta2(&bytes);
        Self {
            bytes: Some(bytes),
            coefficients: Some(coefficients),
            limbs,
        }
    }

    /// Alias emphasizing that the supplied limbs are linked to the byte
    /// witness.
    pub fn new_linked(bytes: [u8; PRF_BYTES], limbs: Vec<Fp>) -> Self {
        Self::new(bytes, limbs)
    }

    /// Witness-free circuit shape for layout and cost inspection.
    pub fn without_witnesses_for_metrics() -> Self {
        Self {
            bytes: None,
            coefficients: None,
            limbs: vec![Fp::ZERO; LIMB_COUNT],
        }
    }

    /// Replace the decoded coefficient witness while keeping the PRF bytes and
    /// their linked limbs fixed. Intended for adversarial relation tests.
    #[doc(hidden)]
    pub fn with_coefficients_override(mut self, coefficients: [u16; COEFFICIENT_COUNT]) -> Self {
        self.coefficients = Some(coefficients);
        self
    }

    /// Public instances are the shared expansion limbs followed by the 256
    /// canonical polynomial coefficients.
    pub fn public_instances(&self) -> Vec<Fp> {
        self.limbs
            .iter()
            .copied()
            .chain(
                self.coefficients
                    .as_ref()
                    .expect("concrete coefficients required")
                    .iter()
                    .map(|coefficient| Fp::from(u64::from(*coefficient))),
            )
            .collect()
    }
}

/// Run the vendored ML-KEM implementation of `Polynomial::sample_cbd::<U2>`
/// on one exact 128-byte eta-2 PRF output.
pub fn vendor_sample_cbd(bytes: &[u8; PRF_BYTES]) -> [u16; COEFFICIENT_COUNT] {
    let mut input = crate::crypto::PrfOutput::<U2>::default();
    input.copy_from_slice(bytes);
    let polynomial = crate::algebra::Polynomial::sample_cbd::<U2>(&input);
    std::array::from_fn(|index| polynomial.0[index].0)
}

#[derive(Clone, Debug, Serialize)]
pub struct CbdMetrics {
    pub scope: &'static str,
    pub bytes: usize,
    pub coefficients: usize,
    pub public_instances: usize,
    pub k: u32,
    pub rows: usize,
    pub advice_columns: usize,
    pub lookups: usize,
    pub degree: usize,
    pub calculated_proof_bytes: usize,
}

fn cost_number(debug: &str, field: &str) -> Result<usize, String> {
    let marker = format!("{field}: ");
    let suffix = debug
        .split_once(&marker)
        .ok_or_else(|| format!("missing cost field {field}"))?
        .1;
    suffix
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .map_err(|_| format!("invalid cost field {field}"))
}

pub fn metrics() -> Result<CbdMetrics, String> {
    let circuit = CbdCircuit::without_witnesses_for_metrics();
    let cost = CircuitCost::<vesta::Point, _>::measure(PARAMETER_K, &circuit);
    let debug = format!("{cost:?}");
    Ok(CbdMetrics {
        scope: "eta2_prf_bytes_linked_to_one_canonical_cbd_polynomial",
        bytes: PRF_BYTES,
        coefficients: COEFFICIENT_COUNT,
        public_instances: LIMB_COUNT + COEFFICIENT_COUNT,
        k: PARAMETER_K,
        rows: cost_number(&debug, "max_rows")?,
        advice_columns: cost_number(&debug, "num_advice_columns")?,
        lookups: cost_number(&debug, "lookups")?,
        degree: cost_number(&debug, "max_deg")?,
        calculated_proof_bytes: usize::from(cost.proof_size(1)),
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct CbdProofMetrics {
    pub layout: CbdMetrics,
    pub parameters_ms: f64,
    pub keygen_ms: f64,
    pub prove_ms: f64,
    pub verify_ms: f64,
    pub proof_bytes: usize,
    pub proof_size_estimate_overhead_bytes: usize,
    pub proof_verified: bool,
    pub wrong_instance_rejected: bool,
}

/// Generates and verifies a real proof for the linked PRF-limb to CBD relation.
/// Seed expansion is a separate proof and is composed by reusing the exact same
/// public limb vector in both verifiers.
pub fn prove_cbd(bytes: [u8; PRF_BYTES], limbs: Vec<Fp>) -> Result<CbdProofMetrics, String> {
    let layout = metrics()?;
    let circuit = CbdCircuit::new(bytes, limbs);
    let public = circuit.public_instances();
    let columns = [public.as_slice()];
    let instances = [columns.as_slice()];

    let start = std::time::Instant::now();
    let params = Params::<vesta::Affine>::new(layout.k);
    let parameters_ms = start.elapsed().as_secs_f64() * 1000.0;

    let start = std::time::Instant::now();
    let blank = circuit.without_witnesses();
    let vk = keygen_vk(&params, &blank).map_err(|error| format!("keygen_vk: {error:?}"))?;
    let pk =
        keygen_pk(&params, vk.clone(), &blank).map_err(|error| format!("keygen_pk: {error:?}"))?;
    let keygen_ms = start.elapsed().as_secs_f64() * 1000.0;

    let start = std::time::Instant::now();
    let mut writer = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(Vec::new());
    let mut rng = ChaCha20Rng::from_seed([0x63; 32]);
    create_proof(&params, &pk, &[circuit], &instances, &mut rng, &mut writer)
        .map_err(|error| format!("create_proof: {error:?}"))?;
    let proof = writer.finalize();
    let prove_ms = start.elapsed().as_secs_f64() * 1000.0;

    let start = std::time::Instant::now();
    let mut reader = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(proof.as_slice());
    verify_proof(
        &params,
        &vk,
        SingleVerifier::new(&params),
        &instances,
        &mut reader,
    )
    .map_err(|error| format!("verify_proof: {error:?}"))?;
    let verify_ms = start.elapsed().as_secs_f64() * 1000.0;

    let mut wrong = public;
    wrong[LIMB_COUNT] += Fp::ONE;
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
        return Err("proof accepted a changed public CBD coefficient".into());
    }

    Ok(CbdProofMetrics {
        proof_size_estimate_overhead_bytes: layout
            .calculated_proof_bytes
            .saturating_sub(proof.len()),
        layout,
        parameters_ms,
        keygen_ms,
        prove_ms,
        verify_ms,
        proof_bytes: proof.len(),
        proof_verified: true,
        wrong_instance_rejected,
    })
}

fn decode_eta2(bytes: &[u8; PRF_BYTES]) -> [u16; COEFFICIENT_COUNT] {
    std::array::from_fn(|index| {
        let byte = bytes[index / 2];
        let nibble = if index % 2 == 0 {
            byte & 0x0f
        } else {
            byte >> 4
        };
        let a = u16::from((nibble & 1) + ((nibble >> 1) & 1));
        let b = u16::from(((nibble >> 2) & 1) + ((nibble >> 3) & 1));
        (i32::from(a) - i32::from(b)).rem_euclid(Q as i32) as u16
    })
}

impl Circuit<Fp> for CbdCircuit {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::without_witnesses_for_metrics()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice = std::array::from_fn(|_| meta.advice_column());
        for column in advice {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let constant = meta.fixed_column();
        meta.enable_constant(constant);

        let byte_step = meta.selector();
        meta.create_gate("byte bit decomposition", |meta| {
            let q = meta.query_selector(byte_step);
            let accumulator = meta.query_advice(advice[0], Rotation::cur());
            let bit = meta.query_advice(advice[1], Rotation::cur());
            let next = meta.query_advice(advice[0], Rotation::next());
            let one = halo2_proofs::plonk::Expression::Constant(Fp::ONE);
            vec![
                q.clone() * bit.clone() * (one.clone() - bit.clone()),
                q * (next - accumulator * Fp::from(2) - bit),
            ]
        });

        let limb = meta.selector();
        let byte_weights: [Fp; 8] =
            std::array::from_fn(|index| Fp::from(256).pow_vartime([index as u64]));
        meta.create_gate("little-endian 64-bit PRF limb", move |meta| {
            let q = meta.query_selector(limb);
            let encoded = (0..8).fold(
                halo2_proofs::plonk::Expression::Constant(Fp::ZERO),
                |sum, index| {
                    sum + meta.query_advice(advice[index], Rotation::cur()) * byte_weights[index]
                },
            );
            let output = meta.query_advice(advice[8], Rotation::cur());
            vec![q * (output - encoded)]
        });

        let coefficient = meta.selector();
        meta.create_gate("eta-2 low/high nibble CBD decoding", |meta| {
            let q = meta.query_selector(coefficient);
            let a = meta.query_advice(advice[0], Rotation::cur());
            let b = meta.query_advice(advice[1], Rotation::cur());
            let negative = meta.query_advice(advice[2], Rotation::cur());
            let output = meta.query_advice(advice[3], Rotation::cur());
            let bit0 = meta.query_advice(advice[4], Rotation::cur());
            let bit1 = meta.query_advice(advice[5], Rotation::cur());
            let bit2 = meta.query_advice(advice[6], Rotation::cur());
            let bit3 = meta.query_advice(advice[7], Rotation::cur());
            let one = halo2_proofs::plonk::Expression::Constant(Fp::ONE);
            let output_set = output.clone()
                * (output.clone() - one.clone())
                * (output.clone() - halo2_proofs::plonk::Expression::Constant(Fp::from(2)))
                * (output.clone() - halo2_proofs::plonk::Expression::Constant(Fp::from(3327)))
                * (output.clone() - halo2_proofs::plonk::Expression::Constant(Fp::from(3328)));
            vec![
                q.clone() * (a.clone() - bit0 - bit1),
                q.clone() * (b.clone() - bit2 - bit3),
                q.clone() * negative.clone() * (one.clone() - negative.clone()),
                q.clone()
                    * (output - a + b
                        - negative * halo2_proofs::plonk::Expression::Constant(Fp::from(Q))),
                q * output_set,
            ]
        });

        Config {
            advice,
            instance,
            byte_step,
            limb,
            coefficient,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let config = &config;
        let mut byte_values: Vec<AssignedCell<Fp, Fp>> = Vec::with_capacity(PRF_BYTES);
        let mut byte_bits: Vec<Vec<AssignedCell<Fp, Fp>>> = Vec::with_capacity(PRF_BYTES);

        for index in 0..PRF_BYTES {
            let byte = self.bytes.as_ref().map(|bytes| bytes[index]);
            let (whole, bits) = layouter.assign_region(
                || format!("eta-2 PRF byte {index}"),
                |mut region| {
                    let mut accumulator = Value::known(Fp::ZERO);
                    let mut whole = None;
                    let mut bits: Vec<Option<AssignedCell<Fp, Fp>>> = vec![None; 8];
                    for row in 0..=8 {
                        let current = region.assign_advice(
                            || "byte prefix",
                            config.advice[0],
                            row,
                            || accumulator,
                        )?;
                        if row == 0 {
                            region.constrain_constant(current.cell(), Fp::ZERO)?;
                        }
                        if row == 8 {
                            whole = Some(current);
                            break;
                        }
                        config.byte_step.enable(&mut region, row)?;
                        let bit_index = 7 - row;
                        let bit_value =
                            byte.map(|value| Fp::from(u64::from((value >> bit_index) & 1)));
                        let bit = region.assign_advice(
                            || "byte bit",
                            config.advice[1],
                            row,
                            || bit_value.map_or(Value::unknown(), Value::known),
                        )?;
                        bits[bit_index] = Some(bit);
                        accumulator = accumulator
                            .zip(bit_value.map_or(Value::unknown(), Value::known))
                            .map(|(acc, bit)| acc * Fp::from(2) + bit);
                    }
                    Ok((
                        whole.expect("byte integer assigned"),
                        bits.into_iter().map(Option::unwrap).collect(),
                    ))
                },
            )?;
            byte_values.push(whole);
            byte_bits.push(bits);
        }

        for limb_index in 0..LIMB_COUNT {
            let limb_value = self.limbs.get(limb_index).copied();
            let limb_cell = layouter.assign_region(
                || format!("PRF output limb {limb_index}"),
                |mut region| {
                    config.limb.enable(&mut region, 0)?;
                    for byte_offset in 0..8 {
                        let byte_index = limb_index * 8 + byte_offset;
                        let byte_cell = region.assign_advice(
                            || "limb byte",
                            config.advice[byte_offset],
                            0,
                            || byte_values[byte_index].value().copied(),
                        )?;
                        region.constrain_equal(byte_cell.cell(), byte_values[byte_index].cell())?;
                    }
                    region.assign_advice(
                        || "64-bit limb",
                        config.advice[8],
                        0,
                        || limb_value.map_or(Value::unknown(), Value::known),
                    )
                },
            )?;
            layouter.constrain_instance(limb_cell.cell(), config.instance, limb_index)?;
        }

        for index in 0..COEFFICIENT_COUNT {
            let byte_index = index / 2;
            let first_bit = if index % 2 == 0 { 0 } else { 4 };
            let source = [
                byte_bits[byte_index][first_bit].clone(),
                byte_bits[byte_index][first_bit + 1].clone(),
                byte_bits[byte_index][first_bit + 2].clone(),
                byte_bits[byte_index][first_bit + 3].clone(),
            ];
            let value = self
                .coefficients
                .as_ref()
                .map(|coefficients| coefficients[index]);
            let negative = self.bytes.as_ref().map(|bytes| {
                let byte = bytes[byte_index];
                let nibble = if index % 2 == 0 {
                    byte & 0x0f
                } else {
                    byte >> 4
                };
                let a = (nibble & 1) + ((nibble >> 1) & 1);
                let b = ((nibble >> 2) & 1) + ((nibble >> 3) & 1);
                Fp::from(u64::from(b > a))
            });
            let output = layouter.assign_region(
                || format!("CBD coefficient {index}"),
                |mut region| {
                    config.coefficient.enable(&mut region, 0)?;
                    for bit_index in 0..4 {
                        let bit = region.assign_advice(
                            || "nibble bit",
                            config.advice[4 + bit_index],
                            0,
                            || source[bit_index].value().copied(),
                        )?;
                        region.constrain_equal(bit.cell(), source[bit_index].cell())?;
                    }
                    let bit_values: [Value<Fp>; 4] =
                        std::array::from_fn(|bit_index| source[bit_index].value().copied());
                    let a = bit_values[0]
                        .zip(bit_values[1])
                        .map(|(left, right)| left + right);
                    let b = bit_values[2]
                        .zip(bit_values[3])
                        .map(|(left, right)| left + right);
                    let mut assign = |column, value: Value<Fp>| {
                        region.assign_advice(|| "CBD witness", column, 0, || value)
                    };
                    assign(config.advice[0], a)?;
                    assign(config.advice[1], b)?;
                    assign(
                        config.advice[2],
                        negative.map_or(Value::unknown(), Value::known),
                    )?;
                    assign(
                        config.advice[3],
                        value.map_or(Value::unknown(), |value| {
                            Value::known(Fp::from(u64::from(value)))
                        }),
                    )
                },
            )?;
            layouter.constrain_instance(output.cell(), config.instance, LIMB_COUNT + index)?;
        }
        Ok(())
    }
}
