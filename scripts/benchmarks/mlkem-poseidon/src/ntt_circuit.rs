//! Forward ML-KEM NTT for one canonical degree-255 polynomial.
//!
//! This isolated relation implements all seven layers of the vendored
//! `Polynomial::ntt` algorithm. Public instances are the 256 input coefficients
//! followed by the 256 output coefficients. It neither samples its input nor
//! hides the public intermediate polynomial used to compose component proofs.
//!
//! Every coefficient is constrained to `[0, 3329)`. Each butterfly proves
//! `a + z*b = upper + 3329*k_plus` and
//! `a + 3329^2 - z*b = lower + 3329*k_minus`, where both quotients are unsigned
//! 12-bit integers. These bounded equalities are far below the Pallas modulus,
//! so a field equality cannot admit an integer wraparound. The twiddles and
//! wiring are determined entirely by the verification key, never the witness.

use ff::Field;
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, Region, SimpleFloorPlanner, Value},
    dev::CircuitCost,
    plonk::{
        Advice, Circuit, Column, ConstraintSystem, Error, Expression, Fixed, Instance, Selector,
    },
    poly::Rotation,
};
use pasta_curves::{pallas::Base as Fp, vesta};
use serde::Serialize;

pub const COEFFICIENT_COUNT: usize = 256;
pub const MODULUS: u16 = 3329;
pub const PARAMETER_K: u32 = 13;
pub type Polynomial = [u16; COEFFICIENT_COUNT];

const Q: i64 = MODULUS as i64;
const RANGE_BITS: usize = 12;
const BUTTERFLY_COUNT: usize = 7 * 128;

#[derive(Clone, Debug)]
pub struct NttCircuit {
    input: Option<Polynomial>,
    output: Option<Polynomial>,
    butterfly_override: Option<(usize, [u16; 2])>,
    quotient_override: Option<(usize, [i64; 2])>,
}

#[derive(Clone, Debug)]
pub struct NttConfig {
    advice: [Column<Advice>; 26],
    twiddle: Column<Fixed>,
    instance: Column<Instance>,
    range: Selector,
    canonical: Selector,
    butterfly: Selector,
}

impl NttCircuit {
    pub fn new(input: Polynomial) -> Self {
        Self {
            input: Some(input),
            output: Some(forward_ntt(&input)),
            butterfly_override: None,
            quotient_override: None,
        }
    }

    pub fn output(&self) -> Polynomial {
        self.output.expect("a concrete polynomial is required")
    }

    /// Exact composition interface: input coefficients, then NTT coefficients.
    pub fn public_instances(&self) -> Vec<Fp> {
        self.input
            .as_ref()
            .expect("a concrete polynomial is required")
            .iter()
            .chain(self.output.as_ref().expect("a concrete output is required"))
            .map(|coefficient| Fp::from(u64::from(*coefficient)))
            .collect()
    }

    pub fn without_witnesses_for_metrics() -> Self {
        Self {
            input: None,
            output: None,
            butterfly_override: None,
            quotient_override: None,
        }
    }

    /// Mutate the final coefficient witnesses for adversarial relation tests.
    #[doc(hidden)]
    pub fn with_output_override(mut self, output: Polynomial) -> Self {
        self.output = Some(output);
        self
    }

    /// Mutate one intermediate butterfly without changing its fixed wiring.
    #[doc(hidden)]
    pub fn with_butterfly_override(mut self, butterfly: usize, output: [u16; 2]) -> Self {
        assert!(butterfly < BUTTERFLY_COUNT);
        self.butterfly_override = Some((butterfly, output));
        self
    }

    /// Mutate bounded integer quotients, including negative/overflow attacks.
    #[doc(hidden)]
    pub fn with_quotient_override(mut self, butterfly: usize, quotients: [i64; 2]) -> Self {
        assert!(butterfly < BUTTERFLY_COUNT);
        self.quotient_override = Some((butterfly, quotients));
        self
    }
}

fn mod_pow(mut base: u64, mut exponent: usize) -> u16 {
    let mut value = 1;
    while exponent != 0 {
        if exponent & 1 == 1 {
            value = value * base % u64::from(MODULUS);
        }
        base = base * base % u64::from(MODULUS);
        exponent >>= 1;
    }
    value as u16
}

fn twiddle(index: usize) -> u16 {
    let reversed = index.reverse_bits() >> (usize::BITS - 7);
    mod_pow(17, reversed)
}

/// Native witness generator, independently cross-checked against vendor NTT.
/// Noncanonical inputs are allowed here so that the *circuit* can reject them.
fn forward_ntt(input: &Polynomial) -> Polynomial {
    let mut output = *input;
    let mut k = 1;
    for length in [128, 64, 32, 16, 8, 4, 2] {
        for start in (0..COEFFICIENT_COUNT).step_by(2 * length) {
            let zeta = i64::from(twiddle(k));
            k += 1;
            for index in start..start + length {
                let a = i64::from(output[index]);
                let b = i64::from(output[index + length]);
                output[index] = (a + zeta * b).rem_euclid(Q) as u16;
                output[index + length] = (a - zeta * b).rem_euclid(Q) as u16;
            }
        }
    }
    output
}

/// Independent oracle using the unchanged vendored lattice implementation.
/// Call only with canonical coefficients, as required by that implementation.
pub fn vendor_ntt(input: &Polynomial) -> Polynomial {
    let polynomial = crate::algebra::Polynomial(
        input
            .iter()
            .copied()
            .map(crate::algebra::FieldElement)
            .collect(),
    );
    let transformed = polynomial.ntt();
    std::array::from_fn(|index| transformed.0[index].0)
}

fn field(value: i64) -> Fp {
    if value < 0 {
        -Fp::from(value.unsigned_abs())
    } else {
        Fp::from(value as u64)
    }
}

fn assigned(value: Option<i64>) -> Value<Fp> {
    value.map_or(Value::unknown(), |value| Value::known(field(value)))
}

/// One row constrains an unsigned integer to twelve bits. Canonical rows also
/// constrain a second twelve-bit integer `slack` and `value + slack = q - 1`.
fn range_row(
    region: &mut Region<'_, Fp>,
    config: &NttConfig,
    row: usize,
    value: Option<i64>,
    canonical: bool,
) -> Result<AssignedCell<Fp, Fp>, Error> {
    config.range.enable(region, row)?;
    let cell = region.assign_advice(
        || "bounded integer",
        config.advice[0],
        row,
        || assigned(value),
    )?;
    for bit in 0..RANGE_BITS {
        region.assign_advice(
            || "integer bit",
            config.advice[1 + bit],
            row,
            || assigned(value.map(|value| ((value as u64 >> bit) & 1) as i64)),
        )?;
    }
    if canonical {
        config.canonical.enable(region, row)?;
        let slack = value.map(|value| Q - 1 - value);
        region.assign_advice(
            || "canonical slack",
            config.advice[13],
            row,
            || assigned(slack),
        )?;
        for bit in 0..RANGE_BITS {
            region.assign_advice(
                || "slack bit",
                config.advice[14 + bit],
                row,
                || assigned(slack.map(|value| ((value as u64 >> bit) & 1) as i64)),
            )?;
        }
    }
    Ok(cell)
}

impl Circuit<Fp> for NttCircuit {
    type Config = NttConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::without_witnesses_for_metrics()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice = std::array::from_fn(|_| meta.advice_column());
        // Only arithmetic/canonical-value columns participate in permutation
        // copies; bit witnesses are fully local to their range gates.
        for column in advice.iter().take(6) {
            meta.enable_equality(*column);
        }
        let twiddle = meta.fixed_column();
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let range = meta.selector();
        let canonical = meta.selector();
        let butterfly = meta.selector();

        meta.create_gate("unsigned twelve-bit integer", |meta| {
            let enabled = meta.query_selector(range);
            let value = meta.query_advice(advice[0], Rotation::cur());
            let mut sum = halo2_proofs::plonk::Expression::Constant(Fp::ZERO);
            let mut constraints = Vec::with_capacity(RANGE_BITS + 1);
            for index in 0..RANGE_BITS {
                let bit = meta.query_advice(advice[index + 1], Rotation::cur());
                constraints.push(
                    enabled.clone() * bit.clone() * (bit.clone() - Expression::Constant(Fp::ONE)),
                );
                sum = sum + bit * Fp::from(1 << index);
            }
            constraints.push(enabled * (value - sum));
            constraints
        });
        meta.create_gate("canonical ML-KEM coefficient below 3329", |meta| {
            let enabled = meta.query_selector(canonical);
            let value = meta.query_advice(advice[0], Rotation::cur());
            let slack = meta.query_advice(advice[13], Rotation::cur());
            let mut sum = halo2_proofs::plonk::Expression::Constant(Fp::ZERO);
            let mut constraints = Vec::with_capacity(RANGE_BITS + 2);
            for index in 0..RANGE_BITS {
                let bit = meta.query_advice(advice[index + 14], Rotation::cur());
                constraints.push(
                    enabled.clone() * bit.clone() * (bit.clone() - Expression::Constant(Fp::ONE)),
                );
                sum = sum + bit * Fp::from(1 << index);
            }
            constraints.push(enabled.clone() * (slack.clone() - sum));
            constraints
                .push(enabled * (value + slack - Expression::Constant(Fp::from((Q - 1) as u64))));
            constraints
        });
        meta.create_gate("fixed-twiddle NTT butterfly modulo 3329", |meta| {
            let enabled = meta.query_selector(butterfly);
            let a = meta.query_advice(advice[0], Rotation::cur());
            let b = meta.query_advice(advice[1], Rotation::cur());
            let upper = meta.query_advice(advice[2], Rotation::cur());
            let lower = meta.query_advice(advice[3], Rotation::cur());
            let k_plus = meta.query_advice(advice[4], Rotation::cur());
            let k_minus = meta.query_advice(advice[5], Rotation::cur());
            let zeta = meta.query_fixed(twiddle);
            vec![
                enabled.clone()
                    * (a.clone() + zeta.clone() * b.clone() - upper - k_plus * Fp::from(Q as u64)),
                enabled
                    * (a + Expression::Constant(Fp::from((Q * Q) as u64))
                        - zeta * b
                        - lower
                        - k_minus * Fp::from(Q as u64)),
            ]
        });
        NttConfig {
            advice,
            twiddle,
            instance,
            range,
            canonical,
            butterfly,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let (inputs, outputs) = layouter.assign_region(
            || "seven-layer canonical forward NTT",
            |mut region| {
                let mut row = 0;
                let mut values: Vec<Option<i64>> = (0..COEFFICIENT_COUNT)
                    .map(|index| self.input.as_ref().map(|input| i64::from(input[index])))
                    .collect();
                let mut cells = Vec::with_capacity(COEFFICIENT_COUNT);
                for value in &values {
                    cells.push(range_row(&mut region, &config, row, *value, true)?);
                    row += 1;
                }
                let inputs = cells.clone();
                let mut k = 1;
                let mut ordinal = 0;
                for length in [128, 64, 32, 16, 8, 4, 2] {
                    for start in (0..COEFFICIENT_COUNT).step_by(2 * length) {
                        let zeta = i64::from(twiddle(k));
                        k += 1;
                        for index in start..start + length {
                            let a = values[index];
                            let b = values[index + length];
                            let plus = a.zip(b).map(|(a, b)| a + zeta * b);
                            let minus = a.zip(b).map(|(a, b)| a + Q * Q - zeta * b);
                            let mut upper = plus.map(|value| value.rem_euclid(Q));
                            let mut lower = minus.map(|value| value.rem_euclid(Q));
                            let mut k_plus = plus.map(|value| value.div_euclid(Q));
                            let mut k_minus = minus.map(|value| value.div_euclid(Q));
                            if length == 2 {
                                upper = self.output.as_ref().map(|output| i64::from(output[index]));
                                lower = self
                                    .output
                                    .as_ref()
                                    .map(|output| i64::from(output[index + length]));
                            }
                            if let Some((target, overrides)) = self.butterfly_override {
                                if ordinal == target {
                                    upper = Some(i64::from(overrides[0]));
                                    lower = Some(i64::from(overrides[1]));
                                }
                            }
                            if let Some((target, overrides)) = self.quotient_override {
                                if ordinal == target {
                                    k_plus = Some(overrides[0]);
                                    k_minus = Some(overrides[1]);
                                }
                            }
                            config.butterfly.enable(&mut region, row)?;
                            region.assign_fixed(
                                || "NTT twiddle",
                                config.twiddle,
                                row,
                                || Value::known(field(zeta)),
                            )?;
                            let a_cell = region.assign_advice(
                                || "upper source",
                                config.advice[0],
                                row,
                                || assigned(a),
                            )?;
                            let b_cell = region.assign_advice(
                                || "lower source",
                                config.advice[1],
                                row,
                                || assigned(b),
                            )?;
                            region.constrain_equal(a_cell.cell(), cells[index].cell())?;
                            region.constrain_equal(b_cell.cell(), cells[index + length].cell())?;
                            let upper_cell = region.assign_advice(
                                || "upper output",
                                config.advice[2],
                                row,
                                || assigned(upper),
                            )?;
                            let lower_cell = region.assign_advice(
                                || "lower output",
                                config.advice[3],
                                row,
                                || assigned(lower),
                            )?;
                            let plus_cell = region.assign_advice(
                                || "plus quotient",
                                config.advice[4],
                                row,
                                || assigned(k_plus),
                            )?;
                            let minus_cell = region.assign_advice(
                                || "minus quotient",
                                config.advice[5],
                                row,
                                || assigned(k_minus),
                            )?;
                            for (offset, (value, canonical, source)) in [
                                (upper, true, upper_cell.clone()),
                                (lower, true, lower_cell.clone()),
                                (k_plus, false, plus_cell),
                                (k_minus, false, minus_cell),
                            ]
                            .into_iter()
                            .enumerate()
                            {
                                let bounded = range_row(
                                    &mut region,
                                    &config,
                                    row + offset + 1,
                                    value,
                                    canonical,
                                )?;
                                region.constrain_equal(bounded.cell(), source.cell())?;
                            }
                            cells[index] = upper_cell;
                            cells[index + length] = lower_cell;
                            values[index] = upper;
                            values[index + length] = lower;
                            row += 5;
                            ordinal += 1;
                        }
                    }
                }
                Ok((inputs, cells))
            },
        )?;
        for (index, cell) in inputs.iter().chain(outputs.iter()).enumerate() {
            layouter.constrain_instance(cell.cell(), config.instance, index)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct NttMetrics {
    pub scope: &'static str,
    pub coefficients: usize,
    pub stages: usize,
    pub butterflies: usize,
    pub public_instances: usize,
    pub k: u32,
    pub rows: usize,
    pub advice_columns: usize,
    pub degree: usize,
    pub lookups: usize,
    pub calculated_proof_bytes: usize,
}

fn cost_number(debug: &str, field: &str) -> Result<usize, String> {
    let marker = format!("{field}: ");
    debug
        .split_once(&marker)
        .ok_or_else(|| format!("missing NTT cost field {field}"))?
        .1
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .map_err(|_| format!("invalid NTT cost field {field}"))
}

pub fn metrics() -> Result<NttMetrics, String> {
    let circuit = NttCircuit::without_witnesses_for_metrics();
    let cost = CircuitCost::<vesta::Point, _>::measure(PARAMETER_K, &circuit);
    let debug = format!("{cost:?}");
    Ok(NttMetrics {
        scope: "one_canonical_mlkem_forward_ntt_all_seven_stages",
        coefficients: COEFFICIENT_COUNT,
        stages: 7,
        butterflies: BUTTERFLY_COUNT,
        public_instances: 2 * COEFFICIENT_COUNT,
        k: PARAMETER_K,
        rows: cost_number(&debug, "max_rows")?,
        advice_columns: cost_number(&debug, "num_advice_columns")?,
        degree: cost_number(&debug, "max_deg")?,
        lookups: cost_number(&debug, "lookups")?,
        calculated_proof_bytes: usize::from(cost.proof_size(1)),
    })
}
