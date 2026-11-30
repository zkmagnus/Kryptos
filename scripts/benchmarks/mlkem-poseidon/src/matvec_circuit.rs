//! Bounded, canonical ML-KEM-768 NTT matrix-vector relation.
//!
//! For every NTT coefficient pair this constrains the three BaseCaseMultiply
//! terms, their row sum, and the error addition directly over the integers.
//! All matrix, secret, error and result coefficients are canonical in Z_3329;
//! 25-bit nonnegative quotients prevent a Pallas-field equality from replacing
//! the intended integer modular equality. Intermediate products need no
//! reduction: both sides of every equation are below 2^37, far below the base
//! field modulus. The verification key fixes all 128 gamma constants.
//!
//! Inputs and outputs are public component links, not a hiding keygen proof.

use ff::Field;
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    dev::CircuitCost,
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Fixed, Instance, Selector},
    poly::Rotation,
};
use pasta_curves::{pallas::Base as Fp, vesta};
use serde::Serialize;

pub type Polynomial = [u16; 256];
pub type Vector = [Polynomial; 3];
pub type Matrix = [Vector; 3];

pub const MATRIX_COEFFICIENTS: usize = 9 * 256;
pub const VECTOR_COEFFICIENTS: usize = 3 * 256;
pub const OUTPUT_OFFSET: usize = MATRIX_COEFFICIENTS + 2 * VECTOR_COEFFICIENTS;
pub const PUBLIC_INSTANCES: usize = OUTPUT_OFFSET + VECTOR_COEFFICIENTS;
pub const PARAMETER_K: u32 = 13;
const Q: u64 = 3329;
const QUOTIENT_BITS: usize = 25;
const ADVICE_COLUMNS: usize = QUOTIENT_BITS + 1;

#[derive(Clone, Debug)]
pub struct MatVecCircuit {
    matrix: Option<Matrix>,
    secret: Option<Vector>,
    error: Option<Vector>,
    output: Option<Vector>,
    quotient_override: Option<(usize, u64)>,
}

#[derive(Clone, Debug)]
pub struct Config {
    advice: [Column<Advice>; ADVICE_COLUMNS],
    gamma: Column<Fixed>,
    instance: Column<Instance>,
    canonical: Selector,
    quotient: Selector,
    pair: Selector,
}

/// Gamma_i = 17^(2 BitRev_7(i) + 1) mod 3329, as in the unchanged vendor source.
pub fn gamma(index: usize) -> u16 {
    assert!(index < 128);
    let reversed = index.reverse_bits() >> (usize::BITS - 7);
    let mut result = 1u64;
    for _ in 0..(2 * reversed + 1) {
        result = result * 17 % Q;
    }
    result as u16
}

fn integer_pair(
    matrix: &Matrix,
    secret: &Vector,
    error: &Vector,
    row: usize,
    pair: usize,
) -> [u64; 2] {
    let i = 2 * pair;
    let g = u64::from(gamma(pair));
    let mut result = [u64::from(error[row][i]), u64::from(error[row][i + 1])];
    for column in 0..3 {
        let a0 = u64::from(matrix[row][column][i]);
        let a1 = u64::from(matrix[row][column][i + 1]);
        let b0 = u64::from(secret[column][i]);
        let b1 = u64::from(secret[column][i + 1]);
        result[0] += a0 * b0 + g * a1 * b1;
        result[1] += a0 * b1 + a1 * b0;
    }
    result
}

/// Independent unchanged-vendor arithmetic oracle. This is a fixture check;
/// circuit satisfaction is enforced by the constraints below.
pub fn vendor_matvec(matrix: &Matrix, secret: &Vector, error: &Vector) -> Vector {
    use crate::algebra::{FieldElement, NttPolynomial};
    use hybrid_array::Array;

    let to_vendor = |p: &Polynomial| NttPolynomial(Array::from_fn(|index| FieldElement(p[index])));
    std::array::from_fn(|row| {
        let mut sum = to_vendor(&error[row]);
        for column in 0..3 {
            let product = &to_vendor(&matrix[row][column]) * &to_vendor(&secret[column]);
            sum = &sum + &product;
        }
        std::array::from_fn(|index| sum.0[index].0)
    })
}

impl MatVecCircuit {
    pub fn new(matrix: Matrix, secret: Vector, error: Vector) -> Self {
        let output = std::array::from_fn(|row| {
            let mut values = [0u16; 256];
            for pair in 0..128 {
                let raw = integer_pair(&matrix, &secret, &error, row, pair);
                values[2 * pair] = (raw[0] % Q) as u16;
                values[2 * pair + 1] = (raw[1] % Q) as u16;
            }
            values
        });
        Self {
            matrix: Some(matrix),
            secret: Some(secret),
            error: Some(error),
            output: Some(output),
            quotient_override: None,
        }
    }

    pub fn output(&self) -> Vector {
        self.output.expect("a concrete output is required")
    }

    /// Component instances are row-major A, then s_hat, e_hat, and t_hat.
    pub fn public_instances(&self) -> Vec<Fp> {
        self.matrix
            .as_ref()
            .expect("a concrete matrix is required")
            .iter()
            .flatten()
            .flatten()
            .chain(
                self.secret
                    .as_ref()
                    .expect("a concrete secret is required")
                    .iter()
                    .flatten(),
            )
            .chain(
                self.error
                    .as_ref()
                    .expect("a concrete error is required")
                    .iter()
                    .flatten(),
            )
            .chain(
                self.output
                    .as_ref()
                    .expect("a concrete output is required")
                    .iter()
                    .flatten(),
            )
            .map(|value| Fp::from(u64::from(*value)))
            .collect()
    }

    #[doc(hidden)]
    pub fn with_output_override(mut self, output: Vector) -> Self {
        self.output = Some(output);
        self
    }

    /// Alter one of the 768 row-major quotient witnesses for adversarial tests.
    #[doc(hidden)]
    pub fn with_quotient_override(mut self, index: usize, value: u64) -> Self {
        assert!(index < VECTOR_COEFFICIENTS);
        self.quotient_override = Some((index, value));
        self
    }

    pub fn without_witnesses_for_metrics() -> Self {
        Self {
            matrix: None,
            secret: None,
            error: None,
            output: None,
            quotient_override: None,
        }
    }
}

fn witness(value: Option<u64>) -> Value<Fp> {
    value.map_or(Value::unknown(), |value| Value::known(Fp::from(value)))
}

/// Range a value and its slack to twelve bits, with value + slack = q-1.
/// This enforces the *integer* canonical interval 0..q-1, not just 12 bits.
fn canonical_cell(
    layouter: &mut impl Layouter<Fp>,
    config: &Config,
    value: Option<u16>,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    layouter.assign_region(
        || "canonical Zq coefficient",
        |mut region| {
            config.canonical.enable(&mut region, 0)?;
            let cell = region.assign_advice(
                || "coefficient",
                config.advice[0],
                0,
                || witness(value.map(u64::from)),
            )?;
            let slack = value.map(|value| (Q - 1).saturating_sub(u64::from(value)));
            for bit in 0..12 {
                region.assign_advice(
                    || "coefficient bit",
                    config.advice[1 + bit],
                    0,
                    || witness(value.map(|value| u64::from((value >> bit) & 1))),
                )?;
                region.assign_advice(
                    || "canonical slack bit",
                    config.advice[13 + bit],
                    0,
                    || witness(slack.map(|value| (value >> bit) & 1)),
                )?;
            }
            Ok(cell)
        },
    )
}

fn quotient_cell(
    layouter: &mut impl Layouter<Fp>,
    config: &Config,
    value: Option<u64>,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    layouter.assign_region(
        || "bounded modular quotient",
        |mut region| {
            config.quotient.enable(&mut region, 0)?;
            let cell =
                region.assign_advice(|| "quotient", config.advice[0], 0, || witness(value))?;
            for bit in 0..QUOTIENT_BITS {
                region.assign_advice(
                    || "quotient bit",
                    config.advice[1 + bit],
                    0,
                    || witness(value.map(|value| (value >> bit) & 1)),
                )?;
            }
            Ok(cell)
        },
    )
}

impl Circuit<Fp> for MatVecCircuit {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::without_witnesses_for_metrics()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        use halo2_proofs::plonk::Expression;
        let advice = std::array::from_fn(|_| meta.advice_column());
        for column in advice {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let gamma = meta.fixed_column();
        let canonical = meta.selector();
        let quotient = meta.selector();
        let pair = meta.selector();

        meta.create_gate("canonical coefficient and bounded slack", |meta| {
            let selector = meta.query_selector(canonical);
            let value = meta.query_advice(advice[0], Rotation::cur());
            let mut reconstructed = Expression::Constant(Fp::ZERO);
            let mut slack = Expression::Constant(Fp::ZERO);
            let mut constraints = Vec::with_capacity(26);
            let one = Expression::Constant(Fp::ONE);
            for bit in 0..12 {
                let a = meta.query_advice(advice[1 + bit], Rotation::cur());
                let b = meta.query_advice(advice[13 + bit], Rotation::cur());
                constraints.push(selector.clone() * a.clone() * (one.clone() - a.clone()));
                constraints.push(selector.clone() * b.clone() * (one.clone() - b.clone()));
                reconstructed = reconstructed + a * Fp::from(1u64 << bit);
                slack = slack + b * Fp::from(1u64 << bit);
            }
            constraints.push(selector.clone() * (value.clone() - reconstructed));
            constraints.push(selector * (value + slack - Expression::Constant(Fp::from(Q - 1))));
            constraints
        });

        meta.create_gate("nonnegative 25-bit quotient", |meta| {
            let selector = meta.query_selector(quotient);
            let mut reconstructed = Expression::Constant(Fp::ZERO);
            let mut constraints = Vec::with_capacity(QUOTIENT_BITS + 1);
            let one = Expression::Constant(Fp::ONE);
            for bit in 0..QUOTIENT_BITS {
                let b = meta.query_advice(advice[1 + bit], Rotation::cur());
                constraints.push(selector.clone() * b.clone() * (one.clone() - b.clone()));
                reconstructed = reconstructed + b * Fp::from(1u64 << bit);
            }
            constraints
                .push(selector * (meta.query_advice(advice[0], Rotation::cur()) - reconstructed));
            constraints
        });

        meta.create_gate("three NTT base products plus error modulo q", |meta| {
            let selector = meta.query_selector(pair);
            let g = meta.query_fixed(gamma);
            let mut even = meta.query_advice(advice[12], Rotation::cur());
            let mut odd = meta.query_advice(advice[13], Rotation::cur());
            for column in 0..3 {
                let a0 = meta.query_advice(advice[2 * column], Rotation::cur());
                let a1 = meta.query_advice(advice[2 * column + 1], Rotation::cur());
                let b0 = meta.query_advice(advice[6 + 2 * column], Rotation::cur());
                let b1 = meta.query_advice(advice[7 + 2 * column], Rotation::cur());
                even = even + a0.clone() * b0.clone() + g.clone() * a1.clone() * b1.clone();
                odd = odd + a0 * b1 + a1 * b0;
            }
            vec![
                selector.clone()
                    * (even
                        - meta.query_advice(advice[14], Rotation::cur())
                        - meta.query_advice(advice[16], Rotation::cur()) * Fp::from(Q)),
                selector
                    * (odd
                        - meta.query_advice(advice[15], Rotation::cur())
                        - meta.query_advice(advice[17], Rotation::cur()) * Fp::from(Q)),
            ]
        });

        Config {
            advice,
            gamma,
            instance,
            canonical,
            quotient,
            pair,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let mut inputs = Vec::with_capacity(OUTPUT_OFFSET);
        for index in 0..OUTPUT_OFFSET {
            let value = if index < MATRIX_COEFFICIENTS {
                self.matrix
                    .as_ref()
                    .map(|matrix| matrix[index / (3 * 256)][index / 256 % 3][index % 256])
            } else if index < MATRIX_COEFFICIENTS + VECTOR_COEFFICIENTS {
                let index = index - MATRIX_COEFFICIENTS;
                self.secret
                    .as_ref()
                    .map(|secret| secret[index / 256][index % 256])
            } else {
                let index = index - MATRIX_COEFFICIENTS - VECTOR_COEFFICIENTS;
                self.error
                    .as_ref()
                    .map(|error| error[index / 256][index % 256])
            };
            let cell = canonical_cell(&mut layouter, &config, value)?;
            layouter.constrain_instance(cell.cell(), config.instance, index)?;
            inputs.push(cell);
        }

        for row in 0..3 {
            for pair in 0..128 {
                let raw = self
                    .matrix
                    .as_ref()
                    .zip(self.secret.as_ref())
                    .zip(self.error.as_ref())
                    .map(|((matrix, secret), error)| {
                        integer_pair(matrix, secret, error, row, pair)
                    });
                let mut outputs = Vec::with_capacity(2);
                let mut quotients = Vec::with_capacity(2);
                for half in 0..2 {
                    let output_index = row * 256 + 2 * pair + half;
                    let value = self
                        .output
                        .as_ref()
                        .map(|output| output[row][2 * pair + half]);
                    let output_cell = canonical_cell(&mut layouter, &config, value)?;
                    layouter.constrain_instance(
                        output_cell.cell(),
                        config.instance,
                        OUTPUT_OFFSET + output_index,
                    )?;
                    outputs.push(output_cell);
                    let quotient = if let Some((changed, value)) = self.quotient_override {
                        if changed == output_index {
                            Some(value)
                        } else {
                            raw.map(|raw| raw[half] / Q)
                        }
                    } else {
                        raw.map(|raw| raw[half] / Q)
                    };
                    quotients.push(quotient_cell(&mut layouter, &config, quotient)?);
                }
                layouter.assign_region(
                    || format!("matrix row {row}, coefficient pair {pair}"),
                    |mut region| {
                        config.pair.enable(&mut region, 0)?;
                        region.assign_fixed(
                            || "fixed gamma",
                            config.gamma,
                            0,
                            || Value::known(Fp::from(u64::from(gamma(pair)))),
                        )?;
                        for column in 0..3 {
                            for half in 0..2 {
                                let index = (row * 3 + column) * 256 + 2 * pair + half;
                                inputs[index].copy_advice(
                                    || "linked matrix coefficient",
                                    &mut region,
                                    config.advice[2 * column + half],
                                    0,
                                )?;
                                let index = MATRIX_COEFFICIENTS + column * 256 + 2 * pair + half;
                                inputs[index].copy_advice(
                                    || "linked secret coefficient",
                                    &mut region,
                                    config.advice[6 + 2 * column + half],
                                    0,
                                )?;
                            }
                        }
                        for half in 0..2 {
                            let index = MATRIX_COEFFICIENTS
                                + VECTOR_COEFFICIENTS
                                + row * 256
                                + 2 * pair
                                + half;
                            inputs[index].copy_advice(
                                || "linked error coefficient",
                                &mut region,
                                config.advice[12 + half],
                                0,
                            )?;
                            outputs[half].copy_advice(
                                || "canonical output",
                                &mut region,
                                config.advice[14 + half],
                                0,
                            )?;
                            quotients[half].copy_advice(
                                || "bounded quotient",
                                &mut region,
                                config.advice[16 + half],
                                0,
                            )?;
                        }
                        Ok(())
                    },
                )?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MatVecMetrics {
    pub scope: &'static str,
    pub matrix_polynomials: usize,
    pub secret_polynomials: usize,
    pub error_polynomials: usize,
    pub output_polynomials: usize,
    pub public_instances: usize,
    pub k: u32,
    pub rows: usize,
    pub advice_columns: usize,
    pub degree: usize,
    pub lookups: usize,
    pub quotient_bits: usize,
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

pub fn metrics() -> Result<MatVecMetrics, String> {
    let circuit = MatVecCircuit::without_witnesses_for_metrics();
    let cost = CircuitCost::<vesta::Point, _>::measure(PARAMETER_K, &circuit);
    let debug = format!("{cost:?}");
    Ok(MatVecMetrics {
        scope: "all_nine_NTT_matrix_polynomials_times_three_secret_plus_three_error_polynomials",
        matrix_polynomials: 9,
        secret_polynomials: 3,
        error_polynomials: 3,
        output_polynomials: 3,
        public_instances: PUBLIC_INSTANCES,
        k: PARAMETER_K,
        rows: cost_number(&debug, "max_rows")?,
        advice_columns: cost_number(&debug, "num_advice_columns")?,
        degree: cost_number(&debug, "max_deg")?,
        lookups: cost_number(&debug, "lookups")?,
        quotient_bits: QUOTIENT_BITS,
        calculated_proof_bytes: usize::from(cost.proof_size(1)),
    })
}
