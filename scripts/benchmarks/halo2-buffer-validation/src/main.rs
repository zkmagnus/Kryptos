//! Differential proof harness for evaluator polynomial storage changes.
//! All key and witness material here is a public, unfunded synthetic fixture.

use std::{env, fs, path::Path, time::Instant};

use ff::Field;
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    dev::{CircuitCost, MockProver},
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Advice, BatchVerifier, Circuit, Column,
        ConstraintSystem, Error, Fixed, Instance, ProvingKey, Selector, SingleVerifier,
        TableColumn, VerifyingKey,
    },
    poly::{commitment::Params, Rotation},
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::{pallas, vesta};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

type Fp = pallas::Base;
type Affine = vesta::Affine;

#[derive(Clone, Debug)]
struct BufferConfig {
    advice: Vec<Column<Advice>>,
    weight: Column<Fixed>,
    extra_fixed: Vec<Column<Fixed>>,
    instance: Column<Instance>,
    table: [TableColumn; 2],
    q_step: Selector,
    q_lookup: Selector,
}

#[derive(Clone, Debug)]
struct BufferCircuit<const STRESS: bool> {
    seed: Value<Fp>,
    public_term: Value<Fp>,
}

impl<const STRESS: bool> BufferCircuit<STRESS> {
    fn known(seed: u64, public_term: u64) -> Self {
        Self {
            seed: Value::known(Fp::from(seed)),
            public_term: Value::known(Fp::from(public_term)),
        }
    }

    fn public(seed: u64, public_term: u64) -> Vec<Fp> {
        let seed = Fp::from(seed);
        let term = Fp::from(public_term);
        vec![
            seed.square().square().square() + seed.square() * seed + term + Fp::from(10),
            term,
        ]
    }
}

impl<const STRESS: bool> Circuit<Fp> for BufferCircuit<STRESS> {
    type Config = BufferConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            seed: Value::unknown(),
            public_term: Value::unknown(),
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> BufferConfig {
        let advice: Vec<_> = (0..if STRESS { 48 } else { 8 })
            .map(|_| meta.advice_column())
            .collect();
        for &column in &advice {
            meta.enable_equality(column);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);
        let weight = meta.fixed_column();
        let constant = meta.fixed_column();
        meta.enable_constant(constant);
        let extra_fixed: Vec<_> = (0..if STRESS { 26 } else { 0 })
            .map(|_| meta.fixed_column())
            .collect();
        for &column in extra_fixed.iter().take(2) {
            meta.enable_equality(column);
        }
        let table = [meta.lookup_table_column(), meta.lookup_table_column()];
        // Complex selectors keep the synthetic stress shape at 32 fixed columns.
        let q_step = meta.complex_selector();
        let q_lookup = meta.complex_selector();

        meta.create_gate("degree-nine arithmetic and both rotations", |m| {
            let q = m.query_selector(q_step);
            let a = m.query_advice(advice[0], Rotation::cur());
            let b = m.query_advice(advice[1], Rotation::cur());
            let c = m.query_advice(advice[2], Rotation::cur());
            let d = m.query_advice(advice[3], Rotation::cur());
            let previous = m.query_advice(advice[0], Rotation::prev());
            let next = m.query_advice(advice[2], Rotation::next());
            let fixed = m.query_fixed(weight);
            let public = m.query_instance(instance, Rotation::cur());
            let a2 = a.clone() * a.clone();
            let a4 = a2.clone() * a2;
            let a8 = a4.clone() * a4;
            let mut constraints = vec![
                q.clone() * (a * b + a8 + d.clone() + fixed - c.clone()),
                q.clone() * (next - c - previous),
                q.clone() * (d - public),
            ];
            for (i, &column) in extra_fixed.iter().enumerate() {
                constraints.push(
                    q.clone()
                        * (m.query_fixed(column)
                            - halo2_proofs::plonk::Expression::Constant(Fp::from(i as u64 + 11))),
                );
            }
            constraints
        });

        meta.lookup(|m| {
            let q = m.query_selector(q_lookup);
            vec![
                (
                    q.clone() * m.query_advice(advice[0], Rotation::cur()),
                    table[0],
                ),
                (q * m.query_advice(advice[1], Rotation::cur()), table[1]),
            ]
        });
        if STRESS {
            for &column in advice.iter().skip(4).take(40) {
                meta.lookup(|m| {
                    vec![(
                        m.query_selector(q_lookup) * m.query_advice(column, Rotation::cur()),
                        table[0],
                    )]
                });
            }
        }

        BufferConfig {
            advice,
            weight,
            extra_fixed,
            instance,
            table,
            q_step,
            q_lookup,
        }
    }

    fn synthesize(
        &self,
        config: BufferConfig,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        layouter.assign_table(
            || "four-bit values and squares",
            |mut table| {
                for i in 0..16u64 {
                    table.assign_cell(
                        || "value",
                        config.table[0],
                        i as usize,
                        || Value::known(Fp::from(i)),
                    )?;
                    table.assign_cell(
                        || "square",
                        config.table[1],
                        i as usize,
                        || Value::known(Fp::from(i * i)),
                    )?;
                }
                Ok(())
            },
        )?;

        let output = layouter.assign_region(
            || "rotation arithmetic with a fixed start row",
            |mut region| {
                config.q_step.enable(&mut region, 1)?;
                config.q_lookup.enable(&mut region, 1)?;
                region.assign_advice_from_constant(
                    || "permuted constant",
                    config.advice[0],
                    0,
                    Fp::from(3),
                )?;
                region.assign_advice(|| "seed", config.advice[0], 1, || self.seed)?;
                region.assign_advice(
                    || "seed squared",
                    config.advice[1],
                    1,
                    || self.seed.map(|seed| seed.square()),
                )?;
                region.assign_advice(|| "public term", config.advice[3], 1, || self.public_term)?;
                region.assign_fixed(|| "weight", config.weight, 1, || Value::known(Fp::from(7)))?;
                for (i, &column) in config.extra_fixed.iter().enumerate() {
                    region.assign_fixed(
                        || "extra fixed input",
                        column,
                        1,
                        || Value::known(Fp::from(i as u64 + 11)),
                    )?;
                }
                for (i, &column) in config.advice.iter().enumerate().skip(4) {
                    let value = self.seed.map(|seed| {
                        // A public fixture; this is not a secret-dependent circuit shape.
                        use ff::PrimeField;
                        Fp::from((u64::from(seed.to_repr()[0]) + i as u64) % 16)
                    });
                    let original = region.assign_advice(|| "extra input", column, 1, || value)?;
                    original.copy_advice(|| "extra permutation copy", &mut region, column, 2)?;
                }
                let arithmetic = self.seed.zip(self.public_term).map(|(seed, public)| {
                    seed.square().square().square() + seed.square() * seed + public + Fp::from(7)
                });
                region.assign_advice(|| "current output", config.advice[2], 1, || arithmetic)?;
                region.assign_advice(
                    || "next output",
                    config.advice[2],
                    2,
                    || arithmetic.map(|value| value + Fp::from(3)),
                )
            },
        )?;
        let copy = layouter.assign_region(
            || "cross-region output copy",
            |mut region| output.copy_advice(|| "output copy", &mut region, config.advice[3], 0),
        )?;
        layouter.constrain_instance(copy.cell(), config.instance, 0)
    }
}

fn with_instances<R>(public: &[Vec<Fp>], f: impl FnOnce(&[&[&[Fp]]]) -> R) -> R {
    let columns: Vec<_> = public
        .iter()
        .map(|values| vec![values.as_slice()])
        .collect();
    let circuits: Vec<_> = columns.iter().map(Vec::as_slice).collect();
    f(&circuits)
}

fn create<const STRESS: bool>(
    params: &Params<Affine>,
    pk: &ProvingKey<Affine>,
    circuits: &[BufferCircuit<STRESS>],
    public: &[Vec<Fp>],
    seed: u64,
) -> Result<Vec<u8>, Error> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut transcript = Blake2bWrite::<_, Affine, Challenge255<_>>::init(Vec::new());
    with_instances(public, |instances| {
        create_proof(params, pk, circuits, instances, &mut rng, &mut transcript)
    })?;
    Ok(transcript.finalize())
}

fn verify(
    params: &Params<Affine>,
    vk: &VerifyingKey<Affine>,
    proof: &[u8],
    public: &[Vec<Fp>],
) -> Result<(), Error> {
    let mut transcript = Blake2bRead::<_, Affine, Challenge255<_>>::init(proof);
    with_instances(public, |instances| {
        verify_proof(
            params,
            vk,
            SingleVerifier::new(params),
            instances,
            &mut transcript,
        )
    })
}

fn batch_public(public: &[Vec<Fp>]) -> Vec<Vec<Vec<Fp>>> {
    public.iter().map(|column| vec![column.clone()]).collect()
}

fn digest(bytes: &[u8]) -> String {
    blake2b_simd::Params::new()
        .hash_length(32)
        .hash(bytes)
        .to_hex()
        .to_string()
}

fn phase(label: &str, start: Instant) {
    eprintln!(
        "phase={label} elapsed_s={:.3}",
        start.elapsed().as_secs_f64()
    );
}

fn run<const STRESS: bool>(output: &Path, k: u32) {
    // An interrupted run must never inherit an earlier completion manifest or
    // proofs from a different mode. Reject reuse before any expensive work.
    assert!(!output.is_symlink(), "output must not be a symbolic link");
    fs::create_dir_all(output).expect("create output directory");
    assert!(
        fs::read_dir(output)
            .expect("read output directory")
            .next()
            .is_none(),
        "output directory must be empty"
    );
    let started = Instant::now();
    let blank = BufferCircuit::<STRESS> {
        seed: Value::unknown(),
        public_term: Value::unknown(),
    };
    phase("layout:start", started);
    let cost = CircuitCost::<vesta::Point, BufferCircuit<STRESS>>::measure(k, &blank);
    fs::write(output.join("layout.txt"), format!("{cost:#?}\n")).unwrap();
    eprintln!("{cost:#?}");
    phase("params:start", started);
    let params = Params::<Affine>::new(k);
    phase("vk:start", started);
    let vk = keygen_vk(&params, &blank).expect("VK generation");
    let description = format!("{:#?}", vk.pinned());
    fs::write(output.join("vk.txt"), description.as_bytes()).unwrap();
    println!("vk_hash={}", digest(description.as_bytes()));
    phase("pk:start", started);
    let pk = keygen_pk(&params, vk, &blank).expect("PK generation");
    phase("pk:complete", started);

    let rounds: Vec<Vec<(u64, u64)>> = if STRESS {
        vec![vec![(3, 17), (5, 23)]]
    } else {
        vec![
            vec![(3, 17)],
            vec![(3, 17), (5, 23)],
            vec![(9, 31), (3, 17), (5, 23)],
        ]
    };
    let mut proofs = Vec::new();
    let mut all_public = Vec::new();
    let mut manifest = format!(
        "mode={}\nk={k}\nvk_hash={}\n",
        if STRESS { "stress" } else { "basic" },
        digest(description.as_bytes())
    );
    for (round, fixtures) in rounds.iter().enumerate() {
        let circuits: Vec<_> = fixtures
            .iter()
            .map(|&(seed, term)| BufferCircuit::<STRESS>::known(seed, term))
            .collect();
        let public: Vec<_> = fixtures
            .iter()
            .map(|&(seed, term)| BufferCircuit::<STRESS>::public(seed, term))
            .collect();
        phase(&format!("round-{round}:mock"), started);
        for (circuit, public) in circuits.iter().zip(&public) {
            MockProver::run(k, circuit, vec![public.clone()])
                .unwrap()
                .assert_satisfied();
        }
        phase(&format!("round-{round}:prove"), started);
        let proof = create(
            &params,
            &pk,
            &circuits,
            &public,
            0x4255_4646_0000 + round as u64,
        )
        .expect("valid proof creation");
        phase(&format!("round-{round}:verify"), started);
        verify(&params, pk.get_vk(), &proof, &public).expect("valid proof verification");
        let record = format!(
            "round={round} instances={} bytes={} hash={}\n",
            fixtures.len(),
            proof.len(),
            digest(&proof)
        );
        print!("{record}");
        manifest.push_str(&record);
        fs::write(output.join(format!("proof-{round}.bin")), &proof).unwrap();

        let mut wrong_output = public.clone();
        wrong_output[0][0] += Fp::ONE;
        assert!(verify(&params, pk.get_vk(), &proof, &wrong_output).is_err());
        let mut wrong_term = public.clone();
        wrong_term[0][1] += Fp::ONE;
        assert!(verify(&params, pk.get_vk(), &proof, &wrong_term).is_err());
        if public.len() > 1 {
            let mut wrong_order = public.clone();
            wrong_order.reverse();
            assert!(verify(&params, pk.get_vk(), &proof, &wrong_order).is_err());
        }
        let mut tampered = proof.clone();
        tampered[10] ^= 1;
        assert!(verify(&params, pk.get_vk(), &tampered, &public).is_err());
        assert!(verify(&params, pk.get_vk(), &proof[..proof.len() - 1], &public).is_err());
        proofs.push(proof);
        all_public.push(public);
    }

    phase("batch:verify", started);
    let mut batch = BatchVerifier::<Affine>::new();
    for (proof, public) in proofs.iter().zip(&all_public) {
        batch.add_proof(batch_public(public), proof.clone());
    }
    // Stress has one proof, so repeat it to exercise batch accumulation too.
    batch.add_proof(batch_public(&all_public[0]), proofs[0].clone());
    assert!(batch.finalize(&params, pk.get_vk()));
    let mut invalid_batch = BatchVerifier::<Affine>::new();
    invalid_batch.add_proof(batch_public(&all_public[0]), proofs[0].clone());
    let mut wrong_public = all_public[0].clone();
    wrong_public[0][0] += Fp::ONE;
    invalid_batch.add_proof(batch_public(&wrong_public), proofs[0].clone());
    assert!(!invalid_batch.finalize(&params, pk.get_vk()));

    if !STRESS {
        phase("pk-reuse:deterministic-replay", started);
        let replay = create(
            &params,
            &pk,
            &[BufferCircuit::<STRESS>::known(3, 17)],
            &all_public[0],
            0x4255_4646_0000,
        )
        .unwrap();
        assert_eq!(
            replay, proofs[0],
            "reusing PK must not mutate retained source polynomials"
        );
        fs::write(output.join("proof-repeat.bin"), replay).unwrap();

        phase("invalid-lookup:check", started);
        let bad = BufferCircuit::<STRESS>::known(17, 7);
        let public = vec![BufferCircuit::<STRESS>::public(17, 7)];
        assert!(MockProver::run(k, &bad, vec![public[0].clone()])
            .unwrap()
            .verify()
            .is_err());
        match create(&params, &pk, &[bad], &public, 0xBAD0) {
            Ok(proof) => assert!(verify(&params, pk.get_vk(), &proof, &public).is_err()),
            Err(_) => (),
        }
    }
    manifest.push_str("all_checks=passed\n");
    fs::write(output.join("manifest.txt"), &manifest).unwrap();
    println!("all_checks=passed");
    phase("complete", started);
}

fn main() {
    let mut args = env::args().skip(1);
    let output = args
        .next()
        .expect("usage: buffer-validation OUTPUT_DIR [K=9] [basic|stress]");
    let k = args.next().map_or(9, |k| k.parse().expect("integer K"));
    assert!((5..=18).contains(&k), "K must be between 5 and 18");
    let mode = args.next().unwrap_or_else(|| "basic".to_owned());
    assert!(args.next().is_none(), "unexpected extra argument");
    match mode.as_str() {
        "basic" => run::<false>(Path::new(&output), k),
        "stress" => run::<true>(Path::new(&output), k),
        _ => panic!("mode must be basic or stress"),
    }
}
