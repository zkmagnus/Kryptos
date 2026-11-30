//! Canonical ML-KEM-768 public-key encoding, as a separate research relation.
//!
//! Public instances are 768 NTT coefficients, four little-endian `rho` limbs,
//! then all 1,184 key bytes. Intermediate values remain public in this
//! compositional experiment; this is not a hiding key-generation proof.

use ff::Field;
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    dev::CircuitCost,
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Expression, Instance, Selector},
    poly::Rotation,
};
use hybrid_array::{typenum::U12, Array};
use pasta_curves::{pallas::Base as Fp, vesta};
use serde::Serialize;

pub const COEFFICIENTS: usize = 3 * 256;
pub const RHO_LIMBS: usize = 4;
pub const ENCODED_COEFFICIENT_BYTES: usize = COEFFICIENTS * 12 / 8;
pub const KEY_BYTES: usize = ENCODED_COEFFICIENT_BYTES + 32;
pub const PARAMETER_K: u32 = 12;
const Q_MINUS_ONE: u64 = 3328;

#[derive(Clone, Debug)]
pub struct EncodingCircuit {
    coefficients: Option<[[u16; 256]; 3]>,
    rho: Option<[u8; 32]>,
    bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct Config {
    advice: [Column<Advice>; 13],
    instance: Column<Instance>,
    range12: Selector,
    canonical: Selector,
    byte: Selector,
    limb: Selector,
}

impl EncodingCircuit {
    pub fn new(coefficients: [[u16; 256]; 3], rho: [u8; 32]) -> Self {
        let bytes = encode(&coefficients, &rho);
        Self {
            coefficients: Some(coefficients),
            rho: Some(rho),
            bytes: Some(bytes),
        }
    }

    pub fn output(&self) -> Vec<u8> {
        self.bytes.clone().expect("concrete key bytes required")
    }

    /// Install an adversarial output witness without changing the inputs.
    #[doc(hidden)]
    pub fn with_bytes_override(mut self, bytes: Vec<u8>) -> Self {
        assert_eq!(bytes.len(), KEY_BYTES, "ML-KEM-768 key is 1184 bytes");
        self.bytes = Some(bytes);
        self
    }

    /// Exact layout: 768 coefficients, four `rho` limbs, 1184 output bytes.
    pub fn public_instances(&self) -> Vec<Fp> {
        let coefficients = self
            .coefficients
            .as_ref()
            .expect("concrete inputs required");
        let rho = self.rho.as_ref().expect("concrete rho required");
        coefficients
            .iter()
            .flatten()
            .map(|&value| Fp::from(u64::from(value)))
            .chain(
                rho.chunks_exact(8)
                    .map(|bytes| Fp::from(u64::from_le_bytes(bytes.try_into().unwrap()))),
            )
            .chain(
                self.bytes
                    .as_ref()
                    .expect("concrete output required")
                    .iter()
                    .map(|&byte| Fp::from(u64::from(byte))),
            )
            .collect()
    }
}

// This implementation supplies witnesses; the circuit independently constrains
// the bit layout. The vendored encoder below is used as a separate oracle.
fn encode(coefficients: &[[u16; 256]; 3], rho: &[u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(KEY_BYTES);
    for polynomial in coefficients {
        for pair in polynomial.chunks_exact(2) {
            bytes.push(pair[0] as u8);
            bytes.push(((pair[0] >> 8) | (pair[1] << 4)) as u8);
            bytes.push((pair[1] >> 4) as u8);
        }
    }
    bytes.extend_from_slice(rho);
    bytes
}

/// Encode with the unchanged vendored `Encode<U12>` implementation.
pub fn vendor_encode(coefficients: &[[u16; 256]; 3], rho: &[u8; 32]) -> Vec<u8> {
    use crate::{
        algebra::{FieldElement, NttPolynomial},
        encode::Encode,
    };
    let mut output = Vec::with_capacity(KEY_BYTES);
    for coefficients in coefficients {
        let polynomial = NttPolynomial(Array::from_fn(|index| FieldElement(coefficients[index])));
        output.extend_from_slice(&<NttPolynomial as Encode<U12>>::encode(&polynomial));
    }
    output.extend_from_slice(rho);
    output
}

fn known_u64(value: Option<u64>) -> Value<Fp> {
    value.map_or(Value::unknown(), |value| Value::known(Fp::from(value)))
}

impl Circuit<Fp> for EncodingCircuit {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            coefficients: None,
            rho: None,
            bytes: None,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice = std::array::from_fn(|_| meta.advice_column());
        for column in advice {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let range12 = meta.selector();
        let byte = meta.selector();
        let canonical = meta.selector();
        let limb = meta.selector();

        meta.create_gate("12-bit integer decomposition", |meta| {
            let q = meta.query_selector(range12);
            let value = meta.query_advice(advice[0], Rotation::cur());
            let mut sum = Expression::Constant(Fp::ZERO);
            let mut constraints = Vec::with_capacity(13);
            for bit in 0..12 {
                let b = meta.query_advice(advice[1 + bit], Rotation::cur());
                constraints
                    .push(q.clone() * b.clone() * (b.clone() - Expression::Constant(Fp::ONE)));
                sum = sum + b * Fp::from(1u64 << bit);
            }
            constraints.push(q * (value - sum));
            constraints
        });
        // Both operands have 12-bit decompositions, so this field equality is
        // an integer equality below 8192. It enforces 0 <= coefficient <=3328.
        meta.create_gate("canonical coefficient below q", |meta| {
            let q = meta.query_selector(canonical);
            let coefficient = meta.query_advice(advice[0], Rotation::cur());
            let slack = meta.query_advice(advice[0], Rotation::next());
            vec![q * (coefficient + slack - Expression::Constant(Fp::from(Q_MINUS_ONE)))]
        });
        meta.create_gate("eight-bit encoded byte", |meta| {
            let q = meta.query_selector(byte);
            let value = meta.query_advice(advice[0], Rotation::cur());
            let mut sum = Expression::Constant(Fp::ZERO);
            let mut constraints = Vec::with_capacity(9);
            for bit in 0..8 {
                let b = meta.query_advice(advice[1 + bit], Rotation::cur());
                constraints
                    .push(q.clone() * b.clone() * (b.clone() - Expression::Constant(Fp::ONE)));
                sum = sum + b * Fp::from(1u64 << bit);
            }
            constraints.push(q * (value - sum));
            constraints
        });
        meta.create_gate("little-endian rho limb", |meta| {
            let q = meta.query_selector(limb);
            let value = meta.query_advice(advice[0], Rotation::cur());
            let sum = (0..8).fold(Expression::Constant(Fp::ZERO), |sum, index| {
                sum + meta.query_advice(advice[1 + index], Rotation::cur())
                    * Fp::from(1u64 << (8 * index))
            });
            vec![q * (value - sum)]
        });
        Config {
            advice,
            instance,
            range12,
            canonical,
            byte,
            limb,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let mut coefficient_bits: Vec<Vec<AssignedCell<Fp, Fp>>> = Vec::with_capacity(COEFFICIENTS);
        for index in 0..COEFFICIENTS {
            let value = self
                .coefficients
                .as_ref()
                .map(|values| values[index / 256][index % 256]);
            let (coefficient, bits) = layouter.assign_region(
                || format!("canonical public-key coefficient {index}"),
                |mut region| {
                    config.canonical.enable(&mut region, 0)?;
                    let mut coefficient = None;
                    let mut bits = Vec::with_capacity(12);
                    for row in 0..2 {
                        config.range12.enable(&mut region, row)?;
                        // Invalid input stays an invalid witness instead of
                        // being silently reduced before the canonical check.
                        let integer = value.map(|value| {
                            if row == 0 {
                                value
                            } else {
                                (Q_MINUS_ONE as u16).wrapping_sub(value)
                            }
                        });
                        let cell = region.assign_advice(
                            || "integer",
                            config.advice[0],
                            row,
                            || known_u64(integer.map(u64::from)),
                        )?;
                        if row == 0 {
                            coefficient = Some(cell);
                        }
                        for bit in 0..12 {
                            let cell = region.assign_advice(
                                || "integer bit",
                                config.advice[1 + bit],
                                row,
                                || known_u64(integer.map(|value| u64::from((value >> bit) & 1))),
                            )?;
                            if row == 0 {
                                bits.push(cell);
                            }
                        }
                    }
                    Ok((coefficient.unwrap(), bits))
                },
            )?;
            layouter.constrain_instance(coefficient.cell(), config.instance, index)?;
            coefficient_bits.push(bits);
        }

        for index in 0..ENCODED_COEFFICIENT_BYTES {
            let output = self.bytes.as_ref().map(|bytes| bytes[index]);
            let cell = layouter.assign_region(
                || format!("U12 output byte {index}"),
                |mut region| {
                    config.byte.enable(&mut region, 0)?;
                    for bit in 0..8 {
                        let offset = index * 8 + bit;
                        let source = &coefficient_bits[offset / 12][offset % 12];
                        let copied = region.assign_advice(
                            || "coefficient bit",
                            config.advice[1 + bit],
                            0,
                            || source.value().copied(),
                        )?;
                        region.constrain_equal(copied.cell(), source.cell())?;
                    }
                    region.assign_advice(
                        || "encoded byte",
                        config.advice[0],
                        0,
                        || known_u64(output.map(u64::from)),
                    )
                },
            )?;
            layouter.constrain_instance(
                cell.cell(),
                config.instance,
                COEFFICIENTS + RHO_LIMBS + index,
            )?;
        }

        let mut rho_bytes: Vec<AssignedCell<Fp, Fp>> = Vec::with_capacity(32);
        for index in 0..32 {
            let value = self.rho.as_ref().map(|rho| rho[index]);
            let output = self
                .bytes
                .as_ref()
                .map(|bytes| bytes[ENCODED_COEFFICIENT_BYTES + index]);
            let cell = layouter.assign_region(
                || format!("rho output byte {index}"),
                |mut region| {
                    config.byte.enable(&mut region, 0)?;
                    for bit in 0..8 {
                        region.assign_advice(
                            || "rho bit",
                            config.advice[1 + bit],
                            0,
                            || known_u64(value.map(|value| u64::from((value >> bit) & 1))),
                        )?;
                    }
                    region.assign_advice(
                        || "rho byte",
                        config.advice[0],
                        0,
                        || known_u64(output.map(u64::from)),
                    )
                },
            )?;
            layouter.constrain_instance(
                cell.cell(),
                config.instance,
                COEFFICIENTS + RHO_LIMBS + ENCODED_COEFFICIENT_BYTES + index,
            )?;
            rho_bytes.push(cell);
        }

        for index in 0..RHO_LIMBS {
            let value = self
                .rho
                .as_ref()
                .map(|rho| u64::from_le_bytes(rho[index * 8..index * 8 + 8].try_into().unwrap()));
            let cell = layouter.assign_region(
                || format!("public rho limb {index}"),
                |mut region| {
                    config.limb.enable(&mut region, 0)?;
                    for offset in 0..8 {
                        let source = &rho_bytes[index * 8 + offset];
                        let copied = region.assign_advice(
                            || "rho limb byte",
                            config.advice[1 + offset],
                            0,
                            || source.value().copied(),
                        )?;
                        region.constrain_equal(copied.cell(), source.cell())?;
                    }
                    region.assign_advice(|| "rho limb", config.advice[0], 0, || known_u64(value))
                },
            )?;
            layouter.constrain_instance(cell.cell(), config.instance, COEFFICIENTS + index)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct EncodingMetrics {
    pub scope: &'static str,
    pub coefficients: usize,
    pub key_bytes: usize,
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

pub fn metrics() -> Result<EncodingMetrics, String> {
    let blank = EncodingCircuit {
        coefficients: None,
        rho: None,
        bytes: None,
    };
    let cost = CircuitCost::<vesta::Point, _>::measure(PARAMETER_K, &blank);
    let debug = format!("{cost:?}");
    Ok(EncodingMetrics {
        scope: "canonical_mlkem768_u12_public_key_encoding_and_rho_append",
        coefficients: COEFFICIENTS,
        key_bytes: KEY_BYTES,
        public_instances: COEFFICIENTS + RHO_LIMBS + KEY_BYTES,
        k: PARAMETER_K,
        rows: cost_number(&debug, "max_rows")?,
        advice_columns: cost_number(&debug, "num_advice_columns")?,
        lookups: cost_number(&debug, "lookups")?,
        degree: cost_number(&debug, "max_deg")?,
        calculated_proof_bytes: usize::from(cost.proof_size(1)),
    })
}
