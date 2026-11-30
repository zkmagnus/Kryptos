//! Halo2 relation for decoding one fixed SampleNTT candidate trace.
//!
//! This constrains stream bytes -> 12-bit candidates -> exact `< 3329` flags
//! and first-256 ordered compaction. Linked mode binds the byte witness to
//! public stream limbs; Poseidon stream generation is a separate relation.

use ff::Field;
use halo2_proofs::{
    circuit::{AssignedCell, Layouter, SimpleFloorPlanner, Value},
    dev::{CircuitCost, MockProver},
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Fixed, Instance, Selector},
    poly::Rotation,
};
use pasta_curves::{pallas::Base as Fp, vesta};
use serde::Serialize;

use crate::sample_ntt::{decode_test_triple, TRACE_BYTES, TRACE_TRIPLES};

const BYTE_COUNT: usize = TRACE_BYTES;
const CANDIDATE_COUNT: usize = TRACE_TRIPLES * 2;
const HASH_LIMB_COUNT: usize = BYTE_COUNT / 16 * 2;
const SELECTION_COUNT: usize = 256;
const GROUP_SIZE: usize = 16;
const GROUP_COUNT: usize = SELECTION_COUNT / GROUP_SIZE;
const RANK_BITS: usize = 10;
const PARAMETER_K: u32 = 16;

#[derive(Clone, Debug)]
pub struct SampleNttDecodeCircuit {
    bytes: Option<Vec<u8>>,
    candidates: Option<Vec<u16>>,
    acceptances: Option<Vec<bool>>,
    selected: Option<Vec<u16>>,
    hash_limbs: Option<Vec<Fp>>,
}

#[derive(Clone, Debug)]
pub struct Config {
    advice: [Column<Advice>; 4],
    modulus_bit: Column<Fixed>,
    selector: Selector,
    comparator: Selector,
    rank: [Column<Advice>; 4 + RANK_BITS],
    rank_range: Selector,
    rank_step: Selector,
    enough_accepted: Selector,
    route: [Column<Advice>; 17],
    route_equality: Selector,
    lane_weight: Selector,
    weighted_candidate: Selector,
    compact: Selector,
    pack: Selector,
    instance: Column<Instance>,
}

impl SampleNttDecodeCircuit {
    pub fn new(bytes: [u8; TRACE_BYTES]) -> Self {
        let (candidates, acceptances) = decode(&bytes);
        let selected = select_first(&candidates, &acceptances);
        Self {
            bytes: Some(bytes.to_vec()),
            candidates: Some(candidates),
            acceptances: Some(acceptances),
            selected: Some(selected),
            hash_limbs: None,
        }
    }

    /// Builds a decoder relation whose private bytes are represented by the
    /// public 64-bit limbs emitted by the matching Poseidon expansion proof.
    pub fn new_linked(bytes: [u8; TRACE_BYTES], hash_limbs: Vec<Fp>) -> Self {
        assert_eq!(hash_limbs.len(), HASH_LIMB_COUNT);
        let (candidates, acceptances) = decode(&bytes);
        let selected = select_first(&candidates, &acceptances);
        Self {
            bytes: Some(bytes.to_vec()),
            candidates: Some(candidates),
            acceptances: Some(acceptances),
            selected: Some(selected),
            hash_limbs: Some(hash_limbs),
        }
    }

    /// Changes only the private byte witness, keeping the linked Poseidon
    /// limbs fixed for negative constraint tests.
    #[doc(hidden)]
    pub fn with_byte_override(mut self, bytes: [u8; TRACE_BYTES]) -> Self {
        let (candidates, acceptances) = decode(&bytes);
        self.bytes = Some(bytes.to_vec());
        self.selected = Some(select_first(&candidates, &acceptances));
        self.candidates = Some(candidates);
        self.acceptances = Some(acceptances);
        self
    }

    pub fn without_witnesses_for_metrics() -> Self {
        Self {
            bytes: None,
            candidates: None,
            acceptances: None,
            selected: None,
            hash_limbs: None,
        }
    }

    pub fn public_instances(&self) -> Vec<Fp> {
        let bytes = self.bytes.as_ref().expect("concrete bytes required");
        let candidates = self
            .candidates
            .as_ref()
            .expect("concrete candidates required");
        let acceptances = self.acceptances.as_ref().expect("concrete flags required");
        let selected = self.selected.as_ref().expect("concrete selection required");
        self.hash_limbs
            .as_ref()
            .map(|limbs| limbs.clone())
            .unwrap_or_else(|| {
                bytes
                    .iter()
                    .map(|byte| Fp::from(u64::from(*byte)))
                    .collect()
            })
            .into_iter()
            .chain(candidates.iter().map(|value| Fp::from(u64::from(*value))))
            .chain(
                acceptances
                    .iter()
                    .map(|accepted| Fp::from(u64::from(*accepted))),
            )
            .chain(selected.iter().map(|value| Fp::from(u64::from(*value))))
            .collect()
    }

    pub fn acceptance_flags(&self) -> &[bool] {
        self.acceptances
            .as_deref()
            .expect("concrete flags required")
    }
}

fn decode(bytes: &[u8; TRACE_BYTES]) -> (Vec<u16>, Vec<bool>) {
    let mut values = Vec::with_capacity(CANDIDATE_COUNT);
    let mut flags = Vec::with_capacity(CANDIDATE_COUNT);
    for triple in bytes.chunks_exact(3) {
        for (value, accepted) in decode_test_triple([triple[0], triple[1], triple[2]]) {
            values.push(value);
            flags.push(accepted);
        }
    }
    (values, flags)
}

fn select_first(candidates: &[u16], acceptances: &[bool]) -> Vec<u16> {
    let mut selected: Vec<_> = candidates
        .iter()
        .zip(acceptances)
        .filter_map(|(candidate, accepted)| accepted.then_some(*candidate))
        .take(SELECTION_COUNT)
        .collect();
    selected.resize(SELECTION_COUNT, 0);
    selected
}

impl Circuit<Fp> for SampleNttDecodeCircuit {
    type Config = Config;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        let mut circuit = Self::without_witnesses_for_metrics();
        if self.hash_limbs.is_some() {
            circuit.hash_limbs = Some(vec![Fp::ZERO; HASH_LIMB_COUNT]);
        }
        circuit
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice = std::array::from_fn(|_| meta.advice_column());
        let rank = std::array::from_fn(|_| meta.advice_column());
        let route = std::array::from_fn(|_| meta.advice_column());
        let modulus_bit = meta.fixed_column();
        let fixed = meta.fixed_column();
        let instance = meta.instance_column();
        for column in advice {
            meta.enable_equality(column);
        }
        for column in rank {
            meta.enable_equality(column);
        }
        for column in route {
            meta.enable_equality(column);
        }
        meta.enable_equality(instance);
        meta.enable_constant(fixed);
        let selector = meta.selector();
        let comparator = meta.selector();
        meta.create_gate("boolean bit and integer reconstruction", |meta| {
            let q = meta.query_selector(selector);
            let bit = meta.query_advice(advice[0], Rotation::cur());
            let acc = meta.query_advice(advice[1], Rotation::cur());
            let next = meta.query_advice(advice[1], Rotation::next());
            let one = halo2_proofs::plonk::Expression::Constant(Fp::ONE);
            vec![
                q.clone() * bit.clone() * (one - bit.clone()),
                q * (next - acc * Fp::from(2) - bit),
            ]
        });
        meta.create_gate("canonical 12-bit candidate comparator", |meta| {
            let q = meta.query_selector(comparator);
            let bit = meta.query_advice(advice[0], Rotation::cur());
            let equal = meta.query_advice(advice[2], Rotation::cur());
            let less = meta.query_advice(advice[3], Rotation::cur());
            let next_equal = meta.query_advice(advice[2], Rotation::next());
            let next_less = meta.query_advice(advice[3], Rotation::next());
            let modulus = meta.query_fixed(modulus_bit);
            let one = halo2_proofs::plonk::Expression::Constant(Fp::ONE);
            let same = modulus.clone() * bit.clone()
                + (one.clone() - modulus.clone()) * (one.clone() - bit.clone());
            vec![
                q.clone() * (next_equal - equal.clone() * same),
                q * (next_less - less - equal * modulus * (one - bit)),
            ]
        });
        let rank_range = meta.selector();
        meta.create_gate("10-bit accepted-prefix rank", |meta| {
            let q = meta.query_selector(rank_range);
            let value = meta.query_advice(rank[0], Rotation::cur());
            let bits: Vec<_> = rank[2..2 + RANK_BITS]
                .iter()
                .enumerate()
                .map(|(index, column)| {
                    let bit = meta.query_advice(*column, Rotation::cur());
                    let boolean = bit.clone()
                        * (halo2_proofs::plonk::Expression::Constant(Fp::ONE) - bit.clone());
                    (boolean, bit * Fp::from(1u64 << index))
                })
                .collect();
            let reconstructed = bits.iter().fold(
                halo2_proofs::plonk::Expression::Constant(Fp::ZERO),
                |sum, (_, weighted)| sum + weighted.clone(),
            );
            let group = meta.query_advice(rank[2 + RANK_BITS], Rotation::cur());
            let lane = meta.query_advice(rank[3 + RANK_BITS], Rotation::cur());
            let group_bits = (4..RANK_BITS).fold(
                halo2_proofs::plonk::Expression::Constant(Fp::ZERO),
                |sum, index| {
                    sum + meta.query_advice(rank[2 + index], Rotation::cur())
                        * Fp::from(1u64 << (index - 4))
                },
            );
            let lane_bits = (0..4).fold(
                halo2_proofs::plonk::Expression::Constant(Fp::ZERO),
                |sum, index| {
                    sum + meta.query_advice(rank[2 + index], Rotation::cur())
                        * Fp::from(1u64 << index)
                },
            );
            let mut constraints = vec![
                q.clone() * (value - reconstructed),
                q.clone() * (group - group_bits),
                q.clone() * (lane - lane_bits),
            ];
            constraints.extend(bits.into_iter().map(|(boolean, _)| q.clone() * boolean));
            constraints
        });
        let rank_step = meta.selector();
        meta.create_gate("accepted-prefix recurrence", |meta| {
            let q = meta.query_selector(rank_step);
            let current = meta.query_advice(rank[0], Rotation::cur());
            let accepted = meta.query_advice(rank[1], Rotation::cur());
            let next = meta.query_advice(rank[0], Rotation::next());
            let one = halo2_proofs::plonk::Expression::Constant(Fp::ONE);
            vec![
                q.clone() * accepted.clone() * (one - accepted.clone()),
                q * (next - current - accepted),
            ]
        });
        let enough_accepted = meta.selector();
        meta.create_gate("fixed trace contains 256 accepted candidates", |meta| {
            let q = meta.query_selector(enough_accepted);
            let bit_8 = meta.query_advice(rank[2 + 8], Rotation::cur());
            let bit_9 = meta.query_advice(rank[2 + 9], Rotation::cur());
            vec![q * (bit_8 + bit_9 - halo2_proofs::plonk::Expression::Constant(Fp::ONE))]
        });
        let route_equality = meta.selector();
        meta.create_gate("rank group/lane equality indicators", |meta| {
            let q = meta.query_selector(route_equality);
            let input = meta.query_advice(route[0], Rotation::cur());
            let target = meta.query_advice(route[1], Rotation::cur());
            let is_equal = meta.query_advice(route[2], Rotation::cur());
            let inverse = meta.query_advice(route[3], Rotation::cur());
            let delta = input - target;
            let one = halo2_proofs::plonk::Expression::Constant(Fp::ONE);
            vec![
                q.clone() * is_equal.clone() * (one.clone() - is_equal.clone()),
                q.clone() * is_equal.clone() * delta.clone(),
                q * (delta * inverse - (one - is_equal)),
            ]
        });
        let lane_weight = meta.selector();
        let mut base_powers = [Fp::ONE; GROUP_SIZE];
        for lane in 1..GROUP_SIZE {
            base_powers[lane] = base_powers[lane - 1] * Fp::from(4096);
        }
        meta.create_gate("rank lane selects packed coefficient weight", move |meta| {
            let q = meta.query_selector(lane_weight);
            let weight = meta.query_advice(route[16], Rotation::cur());
            let expected = (0..GROUP_SIZE).fold(
                halo2_proofs::plonk::Expression::Constant(Fp::ZERO),
                |sum, lane| {
                    sum + meta.query_advice(route[lane], Rotation::cur()) * base_powers[lane]
                },
            );
            vec![q * (weight - expected)]
        });
        let weighted_candidate = meta.selector();
        meta.create_gate("candidate times packed lane weight", |meta| {
            let q = meta.query_selector(weighted_candidate);
            let candidate = meta.query_advice(route[0], Rotation::cur());
            let weight = meta.query_advice(route[1], Rotation::cur());
            let weighted = meta.query_advice(route[2], Rotation::cur());
            vec![q * (weighted - candidate * weight)]
        });
        let compact = meta.selector();
        meta.create_gate("ordered rank-group packed compaction", |meta| {
            let q = meta.query_selector(compact);
            let accumulator = meta.query_advice(route[0], Rotation::cur());
            let next_accumulator = meta.query_advice(route[0], Rotation::next());
            let accepted = meta.query_advice(route[1], Rotation::cur());
            let in_group = meta.query_advice(route[2], Rotation::cur());
            let weighted = meta.query_advice(route[3], Rotation::cur());
            let selected = meta.query_advice(route[4], Rotation::cur());
            let contribution = meta.query_advice(route[5], Rotation::cur());
            vec![
                q.clone() * (selected.clone() - accepted * in_group),
                q.clone() * (contribution.clone() - selected * weighted),
                q * (next_accumulator - accumulator - contribution),
            ]
        });
        let pack = meta.selector();
        meta.create_gate(
            "public coefficients use canonical 12-bit packed encoding",
            move |meta| {
                let q = meta.query_selector(pack);
                let packed = meta.query_advice(route[16], Rotation::cur());
                let expected = (0..GROUP_SIZE).fold(
                    halo2_proofs::plonk::Expression::Constant(Fp::ZERO),
                    |sum, lane| {
                        sum + meta.query_advice(route[lane], Rotation::cur()) * base_powers[lane]
                    },
                );
                vec![q * (packed - expected)]
            },
        );
        Config {
            advice,
            modulus_bit,
            selector,
            comparator,
            rank,
            rank_range,
            rank_step,
            enough_accepted,
            route,
            route_equality,
            lane_weight,
            weighted_candidate,
            compact,
            pack,
            instance,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let mut byte_bits: Vec<Vec<AssignedCell<Fp, Fp>>> = Vec::with_capacity(BYTE_COUNT);
        for byte_index in 0..BYTE_COUNT {
            let byte = self.bytes.as_ref().map(|bytes| bytes[byte_index]);
            let (byte_value, bits) = layouter.assign_region(
                || format!("trace byte {byte_index}"),
                |mut region| {
                    let mut accumulator = Value::known(Fp::ZERO);
                    let mut whole = None;
                    let mut cells_by_bit: Vec<Option<AssignedCell<Fp, Fp>>> = vec![None; 8];
                    for row in 0..=8 {
                        let acc = region.assign_advice(
                            || "byte prefix",
                            config.advice[1],
                            row,
                            || accumulator,
                        )?;
                        if row == 0 {
                            region.constrain_constant(acc.cell(), Fp::ZERO)?;
                        }
                        if row == 8 {
                            whole = Some(acc);
                            break;
                        }
                        config.selector.enable(&mut region, row)?;
                        let bit_index = 7 - row;
                        let bit = byte.map_or(Value::unknown(), |value| {
                            Value::known(Fp::from(u64::from((value >> bit_index) & 1)))
                        });
                        let bit_cell =
                            region.assign_advice(|| "byte bit", config.advice[0], row, || bit)?;
                        cells_by_bit[bit_index] = Some(bit_cell);
                        accumulator = accumulator
                            .zip(bit)
                            .map(|(acc, bit)| acc * Fp::from(2) + bit);
                    }
                    let whole = whole.expect("byte integer assigned");
                    Ok((
                        whole,
                        cells_by_bit
                            .into_iter()
                            .map(Option::unwrap)
                            .collect::<Vec<_>>(),
                    ))
                },
            )?;
            if self.hash_limbs.is_none() {
                layouter.constrain_instance(byte_value.cell(), config.instance, byte_index)?;
            }
            byte_bits.push(bits);
        }

        if self.hash_limbs.is_some() {
            for block in 0..BYTE_COUNT / 16 {
                for half in 0..2 {
                    let first_byte = block * 16 + half * 8;
                    let limb_index = block * 2 + half;
                    let limb = layouter.assign_region(
                        || format!("Poseidon output limb {limb_index} bit decomposition"),
                        |mut region| {
                            let mut accumulator = Value::known(Fp::ZERO);
                            let mut whole = None;
                            for row in 0..=64 {
                                let acc = region.assign_advice(
                                    || "limb prefix",
                                    config.advice[1],
                                    row,
                                    || accumulator,
                                )?;
                                if row == 0 {
                                    region.constrain_constant(acc.cell(), Fp::ZERO)?;
                                }
                                if row == 64 {
                                    whole = Some(acc);
                                    break;
                                }
                                config.selector.enable(&mut region, row)?;
                                let bit_index = 63 - row;
                                let byte_index = first_byte + bit_index / 8;
                                let byte_bit = bit_index % 8;
                                let bit_value = self.bytes.as_ref().map(|bytes| {
                                    Fp::from(u64::from((bytes[byte_index] >> byte_bit) & 1))
                                });
                                let bit = region.assign_advice(
                                    || "limb bit",
                                    config.advice[0],
                                    row,
                                    || bit_value.map_or(Value::unknown(), Value::known),
                                )?;
                                region.constrain_equal(
                                    bit.cell(),
                                    byte_bits[byte_index][byte_bit].cell(),
                                )?;
                                accumulator = accumulator
                                    .zip(bit_value.map_or(Value::unknown(), Value::known))
                                    .map(|(acc, bit)| acc * Fp::from(2) + bit);
                            }
                            Ok(whole.expect("64-bit limb assigned"))
                        },
                    )?;
                    layouter.constrain_instance(limb.cell(), config.instance, limb_index)?;
                }
            }
        }

        let mut candidate_cells = Vec::with_capacity(CANDIDATE_COUNT);
        let mut acceptance_cells = Vec::with_capacity(CANDIDATE_COUNT);
        for candidate_index in 0..CANDIDATE_COUNT {
            let triple_index = candidate_index / 2;
            let position = candidate_index % 2;
            let output_value = self
                .candidates
                .as_ref()
                .map(|values| values[candidate_index]);
            let source_bits: Vec<AssignedCell<Fp, Fp>> = if position == 0 {
                (0..8)
                    .map(|bit| byte_bits[triple_index * 3][bit].clone())
                    .chain((0..4).map(|bit| byte_bits[triple_index * 3 + 1][bit].clone()))
                    .collect()
            } else {
                (4..8)
                    .map(|bit| byte_bits[triple_index * 3 + 1][bit].clone())
                    .chain((0..8).map(|bit| byte_bits[triple_index * 3 + 2][bit].clone()))
                    .collect()
            };
            let (whole, less) = layouter.assign_region(
                || format!("candidate {candidate_index}"),
                |mut region| {
                    let mut accumulator = Value::known(Fp::ZERO);
                    let mut equal = Value::known(Fp::ONE);
                    let mut is_less = Value::known(Fp::ZERO);
                    let mut whole = None;
                    let mut less_cell = None;
                    for row in 0..=12 {
                        let acc = region.assign_advice(
                            || "candidate prefix",
                            config.advice[1],
                            row,
                            || accumulator,
                        )?;
                        let eq = region.assign_advice(
                            || "equal prefix",
                            config.advice[2],
                            row,
                            || equal,
                        )?;
                        let lt = region.assign_advice(
                            || "less prefix",
                            config.advice[3],
                            row,
                            || is_less,
                        )?;
                        if row == 0 {
                            region.constrain_constant(acc.cell(), Fp::ZERO)?;
                            region.constrain_constant(eq.cell(), Fp::ONE)?;
                            region.constrain_constant(lt.cell(), Fp::ZERO)?;
                        }
                        if row == 12 {
                            whole = Some(acc);
                            less_cell = Some(lt);
                            break;
                        }
                        config.selector.enable(&mut region, row)?;
                        config.comparator.enable(&mut region, row)?;
                        let bit_index = 11 - row;
                        let bit = output_value.map_or(Value::unknown(), |value| {
                            Value::known(Fp::from(u64::from((value >> bit_index) & 1)))
                        });
                        let bit_cell = region.assign_advice(
                            || "candidate bit",
                            config.advice[0],
                            row,
                            || bit,
                        )?;
                        region.constrain_equal(bit_cell.cell(), source_bits[bit_index].cell())?;
                        let modulus = Fp::from(u64::from((3329u16 >> bit_index) & 1));
                        region.assign_fixed(
                            || "q bit",
                            config.modulus_bit,
                            row,
                            || Value::known(modulus),
                        )?;
                        accumulator = accumulator
                            .zip(bit)
                            .map(|(acc, bit)| acc * Fp::from(2) + bit);
                        is_less = is_less
                            .zip(equal)
                            .zip(bit)
                            .map(|((lt, eq), bit)| lt + eq * modulus * (Fp::ONE - bit));
                        equal = equal.zip(bit).map(|(eq, bit)| {
                            eq * (modulus * bit + (Fp::ONE - modulus) * (Fp::ONE - bit))
                        });
                    }
                    Ok((
                        whole.expect("candidate assigned"),
                        less_cell.expect("comparator assigned"),
                    ))
                },
            )?;
            layouter.constrain_instance(
                whole.cell(),
                config.instance,
                self.hash_limbs
                    .as_ref()
                    .map_or(BYTE_COUNT, |_| HASH_LIMB_COUNT)
                    + candidate_index,
            )?;
            layouter.constrain_instance(
                less.cell(),
                config.instance,
                self.hash_limbs
                    .as_ref()
                    .map_or(BYTE_COUNT, |_| HASH_LIMB_COUNT)
                    + CANDIDATE_COUNT
                    + candidate_index,
            )?;
            candidate_cells.push(whole);
            acceptance_cells.push(less);
        }

        let mut rank_values = Vec::with_capacity(CANDIDATE_COUNT + 1);
        let mut prefix = 0usize;
        if let Some(acceptances) = &self.acceptances {
            for accepted in acceptances {
                rank_values.push(prefix);
                prefix += usize::from(*accepted);
            }
        } else {
            rank_values.resize(CANDIDATE_COUNT, 0);
        }
        rank_values.push(prefix);
        let (group_cells, lane_cells) = layouter.assign_region(
            || "accepted-prefix ranks",
            |mut region| {
                let mut groups = Vec::with_capacity(CANDIDATE_COUNT + 1);
                let mut lanes = Vec::with_capacity(CANDIDATE_COUNT + 1);
                for row in 0..=CANDIDATE_COUNT {
                    let rank = rank_values.get(row).copied();
                    let value = region.assign_advice(
                        || "prefix count",
                        config.rank[0],
                        row,
                        || {
                            rank.map_or(Value::unknown(), |value| {
                                Value::known(Fp::from(value as u64))
                            })
                        },
                    )?;
                    let accepted = if row < CANDIDATE_COUNT {
                        let accepted = self.acceptances.as_ref().map(|flags| flags[row]);
                        let cell = region.assign_advice(
                            || "acceptance bit",
                            config.rank[1],
                            row,
                            || {
                                accepted
                                    .map_or(Value::unknown(), |flag| Value::known(Fp::from(flag)))
                            },
                        )?;
                        region.constrain_equal(cell.cell(), acceptance_cells[row].cell())?;
                        cell
                    } else {
                        region.assign_advice_from_constant(
                            || "terminal acceptance zero",
                            config.rank[1],
                            row,
                            Fp::ZERO,
                        )?
                    };
                    for bit_index in 0..RANK_BITS {
                        let bit = rank.map(|value| (value >> bit_index) & 1 != 0);
                        region.assign_advice(
                            || "rank bit",
                            config.rank[2 + bit_index],
                            row,
                            || {
                                bit.map_or(Value::unknown(), |bit| {
                                    Value::known(Fp::from(u64::from(bit)))
                                })
                            },
                        )?;
                    }
                    let group = rank.map(|value| value / GROUP_SIZE);
                    let group_cell = region.assign_advice(
                        || "rank group",
                        config.rank[2 + RANK_BITS],
                        row,
                        || {
                            group.map_or(Value::unknown(), |value| {
                                Value::known(Fp::from(value as u64))
                            })
                        },
                    )?;
                    let lane = rank.map(|value| value % GROUP_SIZE);
                    let lane_cell = region.assign_advice(
                        || "rank lane",
                        config.rank[3 + RANK_BITS],
                        row,
                        || {
                            lane.map_or(Value::unknown(), |value| {
                                Value::known(Fp::from(value as u64))
                            })
                        },
                    )?;
                    config.rank_range.enable(&mut region, row)?;
                    if row == 0 {
                        region.constrain_constant(value.cell(), Fp::ZERO)?;
                    }
                    if row < CANDIDATE_COUNT {
                        config.rank_step.enable(&mut region, row)?;
                    }
                    if row == CANDIDATE_COUNT {
                        config.enough_accepted.enable(&mut region, row)?;
                        let _ = accepted;
                    }
                    groups.push(group_cell);
                    lanes.push(lane_cell);
                }
                Ok((groups, lanes))
            },
        )?;

        let (group_flags, lane_flags) = layouter.assign_region(
            || "rank group and lane selectors",
            |mut region| {
                let mut groups = vec![Vec::with_capacity(CANDIDATE_COUNT); GROUP_COUNT];
                let mut lanes = vec![Vec::with_capacity(CANDIDATE_COUNT); GROUP_SIZE];
                for candidate_index in 0..CANDIDATE_COUNT {
                    let group = rank_values[candidate_index] / GROUP_SIZE;
                    let lane = rank_values[candidate_index] % GROUP_SIZE;
                    for output_group in 0..GROUP_COUNT {
                        let row = candidate_index * (GROUP_COUNT + GROUP_SIZE) + output_group;
                        let input = group_cells[candidate_index].copy_advice(
                            || "rank group value",
                            &mut region,
                            config.route[0],
                            row,
                        )?;
                        let target = region.assign_advice_from_constant(
                            || "group ordinal",
                            config.route[1],
                            row,
                            Fp::from(output_group as u64),
                        )?;
                        let matched = group == output_group;
                        let delta = Fp::from(group as u64) - Fp::from(output_group as u64);
                        let flag = region.assign_advice(
                            || "group equality flag",
                            config.route[2],
                            row,
                            || Value::known(Fp::from(u64::from(matched))),
                        )?;
                        region.assign_advice(
                            || "group difference inverse",
                            config.route[3],
                            row,
                            || {
                                Value::known(if matched {
                                    Fp::ZERO
                                } else {
                                    delta.invert().unwrap_or(Fp::ZERO)
                                })
                            },
                        )?;
                        let _ = (input, target);
                        config.route_equality.enable(&mut region, row)?;
                        groups[output_group].push(flag);
                    }
                    for output_lane in 0..GROUP_SIZE {
                        let row = candidate_index * (GROUP_COUNT + GROUP_SIZE)
                            + GROUP_COUNT
                            + output_lane;
                        let input = lane_cells[candidate_index].copy_advice(
                            || "rank lane value",
                            &mut region,
                            config.route[0],
                            row,
                        )?;
                        let target = region.assign_advice_from_constant(
                            || "lane ordinal",
                            config.route[1],
                            row,
                            Fp::from(output_lane as u64),
                        )?;
                        let matched = lane == output_lane;
                        let delta = Fp::from(lane as u64) - Fp::from(output_lane as u64);
                        let flag = region.assign_advice(
                            || "lane equality flag",
                            config.route[2],
                            row,
                            || Value::known(Fp::from(u64::from(matched))),
                        )?;
                        region.assign_advice(
                            || "lane difference inverse",
                            config.route[3],
                            row,
                            || {
                                Value::known(if matched {
                                    Fp::ZERO
                                } else {
                                    delta.invert().unwrap_or(Fp::ZERO)
                                })
                            },
                        )?;
                        let _ = (input, target);
                        config.route_equality.enable(&mut region, row)?;
                        lanes[output_lane].push(flag);
                    }
                }
                Ok((groups, lanes))
            },
        )?;

        let lane_weights = layouter.assign_region(
            || "one-hot lane weight selection",
            |mut region| {
                let mut weights = Vec::with_capacity(CANDIDATE_COUNT);
                for candidate_index in 0..CANDIDATE_COUNT {
                    let row = candidate_index;
                    for lane in 0..GROUP_SIZE {
                        lane_flags[lane][candidate_index].copy_advice(
                            || "rank lane selector",
                            &mut region,
                            config.route[lane],
                            row,
                        )?;
                    }
                    let lane = rank_values[candidate_index] % GROUP_SIZE;
                    let weight = Fp::from(4096).pow_vartime([lane as u64, 0, 0, 0]);
                    let cell = region.assign_advice(
                        || "selected base-4096 weight",
                        config.route[16],
                        row,
                        || Value::known(weight),
                    )?;
                    config.lane_weight.enable(&mut region, row)?;
                    weights.push(cell);
                }
                Ok(weights)
            },
        )?;

        let weighted_candidates = layouter.assign_region(
            || "candidate lane-weight products",
            |mut region| {
                let mut weighted = Vec::with_capacity(CANDIDATE_COUNT);
                for candidate_index in 0..CANDIDATE_COUNT {
                    candidate_cells[candidate_index].copy_advice(
                        || "candidate value",
                        &mut region,
                        config.route[0],
                        candidate_index,
                    )?;
                    lane_weights[candidate_index].copy_advice(
                        || "lane weight",
                        &mut region,
                        config.route[1],
                        candidate_index,
                    )?;
                    let value = self.candidates.as_ref().map(|values| {
                        Fp::from(u64::from(values[candidate_index]))
                            * Fp::from(4096).pow_vartime([
                                (rank_values[candidate_index] % GROUP_SIZE) as u64,
                                0,
                                0,
                                0,
                            ])
                    });
                    let cell = region.assign_advice(
                        || "weighted candidate",
                        config.route[2],
                        candidate_index,
                        || value.map_or(Value::unknown(), Value::known),
                    )?;
                    config
                        .weighted_candidate
                        .enable(&mut region, candidate_index)?;
                    weighted.push(cell);
                }
                Ok(weighted)
            },
        )?;

        let selected = self.selected.as_ref();
        let output_cells = layouter.assign_region(
            || "ordered selected coefficients",
            |mut region| {
                let mut cells = Vec::with_capacity(SELECTION_COUNT);
                for output_index in 0..SELECTION_COUNT {
                    let value = selected.map(|values| values[output_index]);
                    let cell = region.assign_advice(
                        || "selected coefficient",
                        config.advice[1],
                        output_index,
                        || {
                            value.map_or(Value::unknown(), |value| {
                                Value::known(Fp::from(u64::from(value)))
                            })
                        },
                    )?;
                    cells.push(cell);
                }
                Ok(cells)
            },
        )?;
        let mut group_accumulators = Vec::with_capacity(GROUP_COUNT);
        for output_group in 0..GROUP_COUNT {
            let accumulators = layouter.assign_region(
                || format!("selected packed group {output_group}"),
                |mut region| {
                    let mut accumulator = Fp::ZERO;
                    let mut cells = Vec::with_capacity(CANDIDATE_COUNT + 1);
                    for row in 0..=CANDIDATE_COUNT {
                        let acc = region.assign_advice(
                            || "packed group prefix",
                            config.route[0],
                            row,
                            || Value::known(accumulator),
                        )?;
                        if row == 0 {
                            region.constrain_constant(acc.cell(), Fp::ZERO)?;
                        }
                        if row < CANDIDATE_COUNT {
                            let accepted_value = self.acceptances.as_ref().map(|flags| flags[row]);
                            let accepted = acceptance_cells[row].copy_advice(
                                || "candidate acceptance",
                                &mut region,
                                config.route[1],
                                row,
                            )?;
                            let in_group = group_flags[output_group][row].copy_advice(
                                || "rank group flag",
                                &mut region,
                                config.route[2],
                                row,
                            )?;
                            let weighted = weighted_candidates[row].copy_advice(
                                || "weighted candidate",
                                &mut region,
                                config.route[3],
                                row,
                            )?;
                            let selected_value = accepted_value.map(|flag| {
                                Fp::from(u64::from(flag))
                                    * Fp::from(u64::from(
                                        rank_values[row] / GROUP_SIZE == output_group,
                                    ))
                            });
                            region.assign_advice(
                                || "accepted candidate is in output group",
                                config.route[4],
                                row,
                                || selected_value.map_or(Value::unknown(), Value::known),
                            )?;
                            let contribution_value = self.candidates.as_ref().map(|values| {
                                if self.acceptances.as_ref().is_some_and(|flags| flags[row])
                                    && rank_values[row] / GROUP_SIZE == output_group
                                {
                                    Fp::from(u64::from(values[row]))
                                        * Fp::from(4096).pow_vartime([
                                            (rank_values[row] % GROUP_SIZE) as u64,
                                            0,
                                            0,
                                            0,
                                        ])
                                } else {
                                    Fp::ZERO
                                }
                            });
                            region.assign_advice(
                                || "packed coefficient contribution",
                                config.route[5],
                                row,
                                || contribution_value.map_or(Value::unknown(), Value::known),
                            )?;
                            config.compact.enable(&mut region, row)?;
                            accumulator =
                                contribution_value.map_or(accumulator, |term| accumulator + term);
                            let _ = (accepted, in_group, weighted);
                        }
                        cells.push(acc);
                    }
                    Ok(cells)
                },
            )?;
            group_accumulators.push(accumulators);
        }

        let output_ranges = layouter.assign_region(
            || "selected coefficient 12-bit ranges",
            |mut region| {
                for (output_index, output_cell) in output_cells.iter().enumerate() {
                    let value = selected.map(|values| values[output_index]);
                    let mut accumulator = Value::known(Fp::ZERO);
                    let mut whole = None;
                    for row in 0..=12 {
                        let acc = region.assign_advice(
                            || "output bit prefix",
                            config.advice[1],
                            output_index * 13 + row,
                            || accumulator,
                        )?;
                        if row == 0 {
                            region.constrain_constant(acc.cell(), Fp::ZERO)?;
                        }
                        if row == 12 {
                            whole = Some(acc);
                            break;
                        }
                        config
                            .selector
                            .enable(&mut region, output_index * 13 + row)?;
                        let bit_index = 11 - row;
                        let bit = value.map_or(Value::unknown(), |value| {
                            Value::known(Fp::from(u64::from((value >> bit_index) & 1)))
                        });
                        region.assign_advice(
                            || "output coefficient bit",
                            config.advice[0],
                            output_index * 13 + row,
                            || bit,
                        )?;
                        accumulator = accumulator
                            .zip(bit)
                            .map(|(acc, bit)| acc * Fp::from(2) + bit);
                    }
                    region.constrain_equal(
                        whole.expect("output range assigned").cell(),
                        output_cell.cell(),
                    )?;
                }
                Ok(())
            },
        )?;
        let _ = output_ranges;

        for output_group in 0..GROUP_COUNT {
            let mut packed_value = Fp::ZERO;
            for lane in 0..GROUP_SIZE {
                if let Some(values) = selected {
                    packed_value += Fp::from(u64::from(values[output_group * GROUP_SIZE + lane]))
                        * Fp::from(4096).pow_vartime([lane as u64, 0, 0, 0]);
                }
            }
            let packed = layouter.assign_region(
                || format!("pack selected public group {output_group}"),
                |mut region| {
                    for lane in 0..GROUP_SIZE {
                        output_cells[output_group * GROUP_SIZE + lane].copy_advice(
                            || "selected coefficient",
                            &mut region,
                            config.route[lane],
                            0,
                        )?;
                    }
                    let packed_cell = region.assign_advice(
                        || "packed public coefficient group",
                        config.route[16],
                        0,
                        || selected.map_or(Value::unknown(), |_| Value::known(packed_value)),
                    )?;
                    config.pack.enable(&mut region, 0)?;
                    Ok(packed_cell)
                },
            )?;
            layouter.assign_region(
                || format!("bind packed output group {output_group}"),
                |mut region| {
                    let packed = packed.copy_advice(
                        || "public output group",
                        &mut region,
                        config.route[0],
                        0,
                    )?;
                    let final_accumulator = group_accumulators[output_group][CANDIDATE_COUNT]
                        .copy_advice(
                            || "first-256 selected group",
                            &mut region,
                            config.route[1],
                            0,
                        )?;
                    region.constrain_equal(packed.cell(), final_accumulator.cell())
                },
            )?;
        }
        for (output_index, cell) in output_cells.iter().enumerate() {
            layouter.constrain_instance(
                cell.cell(),
                config.instance,
                self.hash_limbs
                    .as_ref()
                    .map_or(BYTE_COUNT, |_| HASH_LIMB_COUNT)
                    + CANDIDATE_COUNT * 2
                    + output_index,
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SampleNttDecodeMetrics {
    pub scope: &'static str,
    pub linked_scope: &'static str,
    pub triples: usize,
    pub candidates: usize,
    pub bytes: usize,
    pub public_instances: usize,
    pub linked_public_instances: usize,
    pub rows: usize,
    pub linked_rows: usize,
    pub k: u32,
    pub advice_columns: usize,
    pub lookups: usize,
    pub degree: usize,
}

pub fn metrics() -> Result<SampleNttDecodeMetrics, String> {
    let circuit = SampleNttDecodeCircuit::without_witnesses_for_metrics();
    let cost = CircuitCost::<vesta::Point, _>::measure(PARAMETER_K, &circuit);
    let debug = format!("{cost:?}");
    let linked_circuit =
        SampleNttDecodeCircuit::new_linked([0; TRACE_BYTES], vec![Fp::ZERO; HASH_LIMB_COUNT]);
    let linked_cost = CircuitCost::<vesta::Point, _>::measure(PARAMETER_K, &linked_circuit);
    let linked_debug = format!("{linked_cost:?}");
    let number = |field: &str| -> Result<usize, String> {
        let tail = debug
            .split_once(&format!("{field}: "))
            .ok_or_else(|| format!("missing {field}"))?
            .1;
        let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().map_err(|_| format!("invalid {field}"))
    };
    let linked_rows = linked_debug
        .split_once("max_rows: ")
        .ok_or_else(|| "missing linked max_rows".to_string())?
        .1
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .map_err(|_| "invalid linked max_rows".to_string())?;
    Ok(SampleNttDecodeMetrics {
        scope: "fixed_sample_ntt_byte_decode_and_ordered_first_256_selection",
        linked_scope: "decoder_bytes_bound_to_shared_poseidon_output_limbs_and_ordered_selection",
        triples: TRACE_TRIPLES,
        candidates: CANDIDATE_COUNT,
        bytes: BYTE_COUNT,
        public_instances: BYTE_COUNT + CANDIDATE_COUNT * 2 + SELECTION_COUNT,
        linked_public_instances: HASH_LIMB_COUNT + CANDIDATE_COUNT * 2 + SELECTION_COUNT,
        rows: number("max_rows")?,
        linked_rows,
        k: PARAMETER_K,
        advice_columns: number("num_advice_columns")?,
        lookups: number("lookups")?,
        degree: number("max_deg")?,
    })
}

pub fn verify_fixture(bytes: [u8; TRACE_BYTES]) -> Result<(), String> {
    let circuit = SampleNttDecodeCircuit::new(bytes);
    let instances = circuit.public_instances();
    let prover = MockProver::run(PARAMETER_K, &circuit, vec![instances])
        .map_err(|error| format!("mock run: {error:?}"))?;
    prover
        .verify()
        .map_err(|error| format!("mock verify: {error:?}"))
}
