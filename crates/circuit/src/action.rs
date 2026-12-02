//! The action circuit: all three layers of `docs/protocol/circuit.md`.
//!
//! Public inputs, one instance column, rows in this order:
//! `anchor, nf_old, rk.x, rk.y, cmx_new, cv_net.x, cv_net.y,
//!  cv_net_total.x, cv_net_total.y, net_sign`.

use crypto::merkle::MERKLE_DEPTH;
use group::Group;
use halo2_proofs::circuit::{Layouter, SimpleFloorPlanner, Value};
use halo2_proofs::plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Fixed, Instance};
use pasta_curves::pallas;

use crate::gadgets::ecc::{
    any_coords, coords, EccGadgetConfig, FullBase, ECC_ADVICES, ECC_LAGRANGE,
};
use crate::gadgets::merkle::{position_bits, MerkleConfig};
use crate::gadgets::note::{
    net_witness, CommittedNote, NoteGadgetConfig, NoteValues, NOTE_ADVICES,
};
use crate::gadgets::poseidon::{self, WIDTH};
use crate::gadgets::range::check_value;
use crate::gadgets::witness::Cell;
use crate::Fp;

pub use proof_types::action::{rows, ActionWitness, NoteWitness, PublicInputs, SpendWitness};

/// `log2` of the number of rows the circuit needs.
pub const K: u32 = 12;

fn note_values(note: &Value<NoteWitness>) -> NoteValues {
    NoteValues {
        value: note.map(|n| n.value),
        psi: note.map(|n| n.psi),
        rcm: note.map(|n| n.rcm),
    }
}

/// Columns and sub-configurations.
#[derive(Clone, Debug)]
pub struct ActionConfig {
    instance: Column<Instance>,
    note: NoteGadgetConfig,
    merkle: MerkleConfig,
    ecc: EccGadgetConfig,
}

/// The action circuit.
#[derive(Clone, Debug, Default)]
pub struct ActionCircuit {
    witness: Value<ActionWitness>,
}

impl ActionCircuit {
    /// A circuit with a known witness, for proving.
    pub fn new(witness: ActionWitness) -> Self {
        Self {
            witness: Value::known(witness),
        }
    }

    fn spend(&self) -> Value<SpendWitness> {
        self.witness.as_ref().map(|w| w.spend.clone())
    }

    fn old_note(&self) -> Value<NoteWitness> {
        self.witness.as_ref().map(|w| w.spend.note)
    }

    fn new_note(&self) -> Value<NoteWitness> {
        self.witness.as_ref().map(|w| w.output)
    }
}

impl Circuit<Fp> for ActionCircuit {
    type Config = ActionConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self::default()
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        let state: [Column<Advice>; WIDTH] = core::array::from_fn(|_| meta.advice_column());
        let partial_sbox = meta.advice_column();
        let rc_a = core::array::from_fn(|_| meta.fixed_column());
        let rc_b = core::array::from_fn(|_| meta.fixed_column());
        for column in state {
            meta.enable_equality(column);
        }
        let poseidon = poseidon::configure(meta, state, partial_sbox, rc_a, rc_b);

        let note_advices: [Column<Advice>; NOTE_ADVICES] =
            core::array::from_fn(|_| meta.advice_column());
        let note = NoteGadgetConfig::configure(meta, note_advices, poseidon.clone());

        let swap_advices: [Column<Advice>; 5] = core::array::from_fn(|_| meta.advice_column());
        let merkle = MerkleConfig::configure(meta, poseidon.clone(), swap_advices);

        let ecc_advices: [Column<Advice>; ECC_ADVICES] =
            core::array::from_fn(|_| meta.advice_column());
        let lagrange: [Column<Fixed>; ECC_LAGRANGE] = core::array::from_fn(|_| meta.fixed_column());
        let ecc = EccGadgetConfig::configure(meta, ecc_advices, lagrange);

        ActionConfig {
            instance,
            note,
            merkle,
            ecc,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        config.ecc.load_table(&mut layouter)?;
        let old_note = self.spend_side(&config, &mut layouter)?;
        let new_note = self.output_side(&config, &mut layouter, old_note.nf_old.clone())?;
        // 8. both values are 64-bit
        check_value(
            config.ecc.lookup(),
            layouter.namespace(|| "v_old range"),
            &old_note.note.value,
        )?;
        check_value(
            config.ecc.lookup(),
            layouter.namespace(|| "v_new range"),
            &new_note.value,
        )?;
        self.value_commitment(&config, &mut layouter, &old_note.note, &new_note)
    }
}

/// Cells produced by the spend side that later steps need.
struct SpendCells {
    note: CommittedNote,
    nf_old: Cell,
}

impl ActionCircuit {
    /// Constraints 1 to 5 and the non-identity checks of the old note.
    fn spend_side(
        &self,
        config: &ActionConfig,
        layouter: &mut impl Layouter<Fp>,
    ) -> Result<SpendCells, Error> {
        let spend = self.spend();
        let old = self.old_note();

        let g_d_old = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "g_d_old"), old.map(|n| n.g_d))?;
        let pk_d_old = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "pk_d_old"), old.map(|n| n.pk_d))?;
        let ak = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "ak"), spend.as_ref().map(|s| s.ak))?;

        // 1. old note commitment
        let rho_old = config.note.load(
            layouter.namespace(|| "rho_old"),
            "rho_old",
            old.map(|n| n.rho),
        )?;
        let note = config.note.commit(
            layouter.namespace(|| "old note"),
            &coords(&g_d_old).into(),
            &coords(&pk_d_old).into(),
            rho_old,
            note_values(&old),
        )?;

        // 2. membership or dummy
        let anchor = config.note.load_instance(
            layouter.namespace(|| "anchor"),
            config.instance,
            rows::ANCHOR,
        )?;
        let bits: [Value<bool>; MERKLE_DEPTH] = core::array::from_fn(|i| {
            spend.as_ref().map(|s| {
                position_bits(s.path.position())
                    .get(i)
                    .copied()
                    .unwrap_or(false)
            })
        });
        let siblings: [Value<Fp>; MERKLE_DEPTH] = core::array::from_fn(|i| {
            spend
                .as_ref()
                .map(|s| s.path.siblings().get(i).copied().unwrap_or(Fp::zero()))
        });
        let root = config.merkle.root(
            layouter.namespace(|| "merkle root"),
            note.cm.clone(),
            &bits,
            &siblings,
        )?;
        config.note.enforce_membership_or_dummy(
            layouter.namespace(|| "membership"),
            &root,
            &anchor,
            &note.value,
        )?;

        // 3. nullifier
        let nk = config.note.load(
            layouter.namespace(|| "nk"),
            "nk",
            spend.as_ref().map(|s| s.nk),
        )?;
        let nf_old =
            config
                .note
                .nullifier(layouter.namespace(|| "nullifier"), nk.clone(), &note)?;
        layouter.constrain_instance(nf_old.cell(), config.instance, rows::NULLIFIER)?;

        // 4. spend authority: pk_d_old = [ivk] g_d_old
        let rivk = config.note.load(
            layouter.namespace(|| "rivk"),
            "rivk",
            spend.as_ref().map(|s| s.rivk),
        )?;
        let (ak_x, _) = coords(&ak);
        let ivk = config
            .note
            .ivk(layouter.namespace(|| "ivk"), ak_x, nk, rivk)?;
        let pk_d_derived =
            config
                .ecc
                .mul_by_base(layouter.namespace(|| "[ivk] g_d"), &ivk, &g_d_old)?;
        pk_d_old.constrain_equal(layouter.namespace(|| "pk_d = [ivk] g_d"), &pk_d_derived)?;

        // 5. rk = ak + [alpha] G_spend
        let alpha_g = config.ecc.mul_fixed(
            layouter.namespace(|| "[alpha] G_spend"),
            FullBase::SpendAuth,
            spend.as_ref().map(|s| s.alpha),
        )?;
        let rk = alpha_g.add(layouter.namespace(|| "rk"), &ak)?;
        constrain_point(config, layouter, &rk, rows::RK_X, rows::RK_Y)?;

        Ok(SpendCells { note, nf_old })
    }

    /// Constraints 6, 7 and the non-identity checks of the new note.
    fn output_side(
        &self,
        config: &ActionConfig,
        layouter: &mut impl Layouter<Fp>,
        nf_old: Cell,
    ) -> Result<CommittedNote, Error> {
        let new = self.new_note();
        let g_d_new = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "g_d_new"), new.map(|n| n.g_d))?;
        let pk_d_new = config
            .ecc
            .witness_non_identity(layouter.namespace(|| "pk_d_new"), new.map(|n| n.pk_d))?;
        let note = config.note.commit(
            layouter.namespace(|| "new note"),
            &coords(&g_d_new).into(),
            &coords(&pk_d_new).into(),
            nf_old,
            note_values(&new),
        )?;
        layouter.constrain_instance(note.cm.cell(), config.instance, rows::CMX)?;
        Ok(note)
    }

    /// Constraint 9: `cv_net = [v_old - v_new] V + [rcv] R`.
    fn value_commitment(
        &self,
        config: &ActionConfig,
        layouter: &mut impl Layouter<Fp>,
        old_note: &CommittedNote,
        new_note: &CommittedNote,
    ) -> Result<(), Error> {
        let net = self
            .witness
            .as_ref()
            .map(|w| net_witness(w.spend.note.value, w.output.value));
        let (magnitude, sign) = config.note.net_value(
            layouter.namespace(|| "v_old - v_new"),
            &old_note.value,
            &new_note.value,
            net,
        )?;
        let net_v = config
            .ecc
            .mul_value(layouter.namespace(|| "[v_net] V"), &magnitude, &sign)?;
        let rcv_r = config.ecc.mul_fixed(
            layouter.namespace(|| "[rcv] R"),
            FullBase::ValueCommitRandom,
            self.witness.as_ref().map(|w| w.rcv),
        )?;
        let expected = net_v.add(layouter.namespace(|| "[v_net] V + [rcv] R"), &rcv_r)?;
        let cv_net = config.ecc.witness_point(
            layouter.namespace(|| "cv_net"),
            self.witness
                .as_ref()
                .map(|w| w.cv_net().unwrap_or(pallas::Point::identity())),
        )?;
        cv_net.constrain_equal(layouter.namespace(|| "value balance"), &expected)?;
        constrain_point(config, layouter, &cv_net, rows::CV_X, rows::CV_Y)?;

        // The transaction aggregate is range checked once per action proof
        // instance. All instances receive the same signed value and blinding;
        // the public aggregate point is derived from the action commitments.
        let transaction_net = config.note.load(
            layouter.namespace(|| "transaction net magnitude"),
            "transaction net magnitude",
            self.witness.as_ref().map(|w| Fp::from(w.transaction_net)),
        )?;
        let transaction_sign = config.note.load_instance(
            layouter.namespace(|| "transaction net sign"),
            config.instance,
            rows::NET_SIGN,
        )?;
        let transaction_value = config.ecc.mul_value(
            layouter.namespace(|| "[transaction net] V"),
            &transaction_net,
            &transaction_sign,
        )?;
        let transaction_randomness = config.ecc.mul_fixed(
            layouter.namespace(|| "[transaction rcv] R"),
            FullBase::ValueCommitRandom,
            self.witness.as_ref().map(|w| w.transaction_rcv),
        )?;
        let transaction_expected = transaction_value.add(
            layouter.namespace(|| "aggregate net commitment"),
            &transaction_randomness,
        )?;
        let transaction_commitment = config.ecc.witness_point(
            layouter.namespace(|| "transaction cv_net total"),
            self.witness.as_ref().map(|w| {
                w.transaction_cv_net(w.transaction_negative)
                    .unwrap_or(pallas::Point::identity())
            }),
        )?;
        transaction_commitment.constrain_equal(
            layouter.namespace(|| "aggregate transaction balance"),
            &transaction_expected,
        )?;
        constrain_point(
            config,
            layouter,
            &transaction_commitment,
            rows::NET_TOTAL_X,
            rows::NET_TOTAL_Y,
        )
    }
}

/// Binds a point's coordinates to two instance rows.
fn constrain_point(
    config: &ActionConfig,
    layouter: &mut impl Layouter<Fp>,
    point: &crate::gadgets::ecc::AnyPoint,
    row_x: usize,
    row_y: usize,
) -> Result<(), Error> {
    let (x, y) = any_coords(point);
    layouter.constrain_instance(x.cell(), config.instance, row_x)?;
    layouter.constrain_instance(y.cell(), config.instance, row_y)
}

#[cfg(test)]
mod tests {
    use crypto::commitment::{ValueCommitTrapdoor, ValueCommitment};
    use crypto::keys::{FullViewingKey, SpendingKey};
    use crypto::merkle::{MerklePath, MerkleTree, EMPTY_LEAF, MERKLE_DEPTH};
    use crypto::signature::{RandomizedVerificationKey, SpendAuthRandomizer};
    use ff::Field;
    use halo2_proofs::dev::{MockProver, VerifyFailure};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    /// A random note owned by nobody in particular.
    fn random_note(rng: &mut ChaCha20Rng, value: u64) -> NoteWitness {
        NoteWitness {
            g_d: pallas::Point::random(&mut *rng),
            pk_d: pallas::Point::random(&mut *rng),
            value,
            rho: Fp::random(&mut *rng),
            psi: Fp::random(&mut *rng),
            rcm: Fp::random(&mut *rng),
        }
    }

    #[derive(Clone)]
    struct Fixture {
        witness: ActionWitness,
        public: PublicInputs,
    }

    /// A real spend by a real key of a note in a tree with other leaves.
    fn fixture(seed: u64, value: u64) -> Fixture {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let sk = SpendingKey::random(&mut rng);
        let fvk = FullViewingKey::derive(&sk).unwrap();
        let ivk = fvk.incoming_viewing_key().unwrap();
        let d = crypto::keys::Diversifier::random(&mut rng);
        let g_d = d.base().unwrap();
        let pk_d = *ivk.transmission_key(&d).unwrap().as_point();
        let note = NoteWitness {
            g_d,
            pk_d,
            value,
            rho: Fp::random(&mut rng),
            psi: Fp::random(&mut rng),
            rcm: Fp::random(&mut rng),
        };

        let mut tree = MerkleTree::new();
        tree.append(Fp::random(&mut rng)).unwrap();
        let position = tree.append(note.commitment()).unwrap();
        tree.append(Fp::random(&mut rng)).unwrap();

        let spend = SpendWitness {
            note,
            path: tree.path(position).unwrap(),
            ak: fvk.ak().to_point().unwrap(),
            nk: fvk.nk().expose(),
            rivk: fvk.rivk().expose(),
            alpha: pallas::Scalar::random(&mut rng),
        };
        let mut output = random_note(&mut rng, value.min(5));
        output.rho = spend.nullifier();
        let rcv = pallas::Scalar::random(&mut rng);
        let transaction_net = value - output.value;
        let witness = ActionWitness {
            spend,
            output,
            rcv,
            transaction_net,
            transaction_rcv: rcv,
            transaction_negative: false,
        };
        let public = PublicInputs::from_witness(tree.root(), &witness).unwrap();
        Fixture { witness, public }
    }

    fn prove(f: &Fixture, public: &PublicInputs) -> Result<(), Vec<VerifyFailure>> {
        let circuit = ActionCircuit::new(f.witness.clone());
        MockProver::run(K, &circuit, public.to_instance())
            .unwrap()
            .verify()
    }

    fn fails(f: &Fixture, public: &PublicInputs) -> bool {
        let circuit = ActionCircuit::new(f.witness.clone());
        MockProver::run(K, &circuit, public.to_instance())
            .expect("malicious witness must synthesize before constraint rejection")
            .verify()
            .is_err()
    }

    #[test]
    fn instance_has_the_documented_row_count() {
        assert_eq!(fixture(1, 10).public.to_instance()[0].len(), rows::COUNT);
    }

    #[test]
    fn rk_matches_reddsa_randomization() {
        let f = fixture(2, 10);
        let fvk_ak = crypto::keys::SpendValidatingKey::from_bytes(
            &crypto::encoding::point_to_bytes(&f.witness.spend.ak),
        )
        .unwrap();
        let alpha = SpendAuthRandomizer::from_scalar(f.witness.spend.alpha);
        let rk = RandomizedVerificationKey::new(&fvk_ak, &alpha);
        assert_eq!(
            rk.to_bytes(),
            crypto::encoding::point_to_bytes(&f.public.rk)
        );
    }

    #[test]
    fn valid_spend_satisfies_the_circuit() {
        let f = fixture(3, 1_000);
        assert_eq!(prove(&f, &f.public), Ok(()));
    }

    #[test]
    fn dummy_spend_accepts_any_anchor() {
        let f = fixture(4, 0);
        let public = PublicInputs {
            anchor: Fp::from(7),
            ..f.public
        };
        assert_eq!(prove(&f, &public), Ok(()));
    }

    #[test]
    fn dummy_spend_cannot_claim_nonzero_old_value() {
        let mut f = fixture(404, 0);
        f.witness.spend.path = MerklePath::new(0, [EMPTY_LEAF; MERKLE_DEPTH]);
        f.witness.spend.note.value = 1;
        f.witness.output.rho = f.witness.spend.nullifier();
        f.witness.transaction_net = 1;
        f.witness.transaction_rcv = f.witness.rcv;
        f.witness.transaction_negative = false;
        let public = PublicInputs::from_witness(Fp::from(7), &f.witness).unwrap();
        assert!(fails(&f, &public));
    }

    #[test]
    fn wrong_anchor_fails_for_a_real_spend() {
        let f = fixture(5, 1_000);
        assert!(fails(
            &f,
            &PublicInputs {
                anchor: Fp::from(7),
                ..f.public
            }
        ));
    }

    #[test]
    fn wrong_nullifier_fails() {
        let f = fixture(6, 1_000);
        assert!(fails(
            &f,
            &PublicInputs {
                nf_old: f.public.nf_old + Fp::one(),
                ..f.public
            }
        ));
    }

    #[test]
    fn wrong_nullifier_key_breaks_spend_authority() {
        let mut f = fixture(7, 1_000);
        assert_eq!(prove(&f, &f.public), Ok(()));
        let owned_note = f.witness.spend.note;
        let original_path = f.witness.spend.path.clone();
        f.witness.spend.nk += Fp::one();
        // nk feeds both the nullifier and ivk. Repair the output's dependent
        // rho and commitment as well as the public nullifier, retaining the
        // originally owned recipient and membership path. Output chaining or
        // stale public inputs must not be the reason this attack fails.
        f.witness.output.rho = f.witness.spend.nullifier();
        let public = PublicInputs::from_witness(f.public.anchor, &f.witness).unwrap();
        assert_ne!(public.nf_old, f.public.nf_old);
        assert_ne!(public.cmx_new, f.public.cmx_new);
        assert_eq!(f.witness.spend.note, owned_note);
        assert_eq!(f.witness.spend.path, original_path);
        assert_eq!(public.rk, f.public.rk);
        assert_eq!(public.cv_net, f.public.cv_net);
        assert_eq!(public.cv_net_total, f.public.cv_net_total);
        let failures = prove(&f, &public).expect_err("foreign nk must fail ownership equality");
        assert!(
            failures
                .iter()
                .all(|failure| matches!(failure, VerifyFailure::Permutation { .. })),
            "ownership equality must reject after successful synthesis: {failures:?}"
        );
    }

    #[test]
    fn each_public_instance_row_is_bound_after_successful_synthesis() {
        // Mutating the instance directly also reaches invalid point-coordinate
        // pairs and signs that the typed PublicInputs/point APIs cannot express.
        // Two reproducible nonzero spends are a bounded mutation campaign, not
        // an exhaustive statement about the relation.
        for seed in [0xC031u64, 0xC032] {
            let f = fixture(seed, 1_000);
            assert_eq!(prove(&f, &f.public), Ok(()), "seed {seed}");
            let circuit = ActionCircuit::new(f.witness.clone());
            for row in 0..rows::COUNT {
                let mut instance = f.public.to_instance();
                instance[0][row] += Fp::one();
                let failures = MockProver::run(K, &circuit, instance)
                    .expect("public-input mutation must synthesize")
                    .verify()
                    .expect_err("every public instance row must be constrained");
                assert!(
                    failures.iter().all(|failure| matches!(
                        failure,
                        VerifyFailure::ConstraintNotSatisfied { .. }
                            | VerifyFailure::Permutation { .. }
                            | VerifyFailure::Lookup { .. }
                    )),
                    "seed {seed}, row {row}: expected constraint rejection, got {failures:?}"
                );
            }
        }
    }

    #[test]
    fn invalid_public_aggregate_signs_fail_after_successful_synthesis() {
        let f = fixture(0xC033, 1_000);
        assert_eq!(prove(&f, &f.public), Ok(()));
        for sign in [Fp::zero(), Fp::from(2), -Fp::one()] {
            let public = PublicInputs {
                net_sign: sign,
                ..f.public
            };
            assert!(fails(&f, &public), "invalid or inconsistent sign {sign:?}");
        }
    }

    #[test]
    fn wrong_rivk_breaks_spend_authority() {
        let mut f = fixture(8, 1_000);
        f.witness.spend.rivk += Fp::one();
        assert!(fails(&f, &f.public));
    }

    #[test]
    fn foreign_ak_breaks_spend_authority_and_rk() {
        let mut f = fixture(9, 1_000);
        f.witness.spend.ak = pallas::Point::random(ChaCha20Rng::seed_from_u64(99));
        let public = PublicInputs {
            rk: f.witness.spend.rk(),
            ..f.public
        };
        assert!(fails(&f, &public));
    }

    #[test]
    fn wrong_rk_fails() {
        let f = fixture(10, 1_000);
        let public = PublicInputs {
            rk: pallas::Point::random(ChaCha20Rng::seed_from_u64(98)),
            ..f.public
        };
        assert!(fails(&f, &public));
    }

    #[test]
    fn wrong_new_commitment_fails() {
        let f = fixture(11, 1_000);
        assert!(fails(
            &f,
            &PublicInputs {
                cmx_new: f.public.cmx_new + Fp::one(),
                ..f.public
            }
        ));
    }

    #[test]
    fn new_note_must_chain_from_the_old_nullifier() {
        let mut f = fixture(12, 1_000);
        f.witness.output.rho += Fp::one();
        let public = PublicInputs {
            cmx_new: f.witness.output.commitment(),
            ..f.public
        };
        assert!(fails(&f, &public));
    }

    #[test]
    fn tampered_path_fails_for_a_real_spend() {
        let mut f = fixture(13, 1_000);
        let mut siblings = *f.witness.spend.path.siblings();
        siblings[3] += Fp::one();
        f.witness.spend.path = MerklePath::new(f.witness.spend.path.position(), siblings);
        assert!(fails(&f, &f.public));
    }

    #[test]
    fn wrong_value_commitment_fails() {
        let f = fixture(14, 1_000);
        let public = PublicInputs {
            cv_net: pallas::Point::random(ChaCha20Rng::seed_from_u64(97)),
            ..f.public
        };
        assert!(fails(&f, &public));
    }

    #[test]
    fn value_commitment_binds_the_values() {
        let mut f = fixture(15, 1_000);
        // Claim a different net value in cv_net than the notes carry.
        let forged = ValueCommitment::commit(
            1_000 - 5 + 1,
            &ValueCommitTrapdoor::from_scalar(f.witness.rcv),
        );
        let public = PublicInputs {
            cv_net: *forged.as_point(),
            ..f.public
        };
        assert!(fails(&f, &public));
        f.witness.rcv += pallas::Scalar::one();
        assert!(fails(&f, &f.public));
    }

    #[test]
    fn identity_points_are_rejected() {
        let valid = fixture(16, 1_000);
        assert_eq!(prove(&valid, &valid.public), Ok(()));
        for role in ["old g_d", "old pk_d", "ak", "new g_d", "new pk_d"] {
            let mut f = valid.clone();
            match role {
                "old g_d" => f.witness.spend.note.g_d = pallas::Point::identity(),
                "old pk_d" => f.witness.spend.note.pk_d = pallas::Point::identity(),
                "ak" => f.witness.spend.ak = pallas::Point::identity(),
                "new g_d" => f.witness.output.g_d = pallas::Point::identity(),
                "new pk_d" => f.witness.output.pk_d = pallas::Point::identity(),
                _ => unreachable!(),
            }
            let mut tree = MerkleTree::new();
            let position = tree.append(f.witness.spend.note.commitment()).unwrap();
            f.witness.spend.path = tree.path(position).unwrap();
            f.witness.output.rho = f.witness.spend.nullifier();
            let public = PublicInputs::from_witness(tree.root(), &f.witness).unwrap();
            // This specifically covers the host gadget's synthesis rejection.
            // It does not claim to bypass the point type and test malicious
            // coordinate assignments against the nonidentity gate itself.
            let circuit = ActionCircuit::new(f.witness);
            assert!(
                matches!(
                    MockProver::run(K, &circuit, public.to_instance()),
                    Err(Error::Synthesis)
                ),
                "identity role {role} must fail during synthesis"
            );
        }
    }

    #[test]
    fn point_roles_are_bound_by_ownership_or_output_commitment_constraints() {
        let valid = fixture(0xC061, 1_000);
        assert_eq!(prove(&valid, &valid.public), Ok(()));
        let replacement = pallas::Point::random(ChaCha20Rng::seed_from_u64(0xC062));
        for role in ["old g_d", "old pk_d", "ak", "new g_d", "new pk_d"] {
            let mut f = valid.clone();
            match role {
                "old g_d" => f.witness.spend.note.g_d = replacement,
                "old pk_d" => f.witness.spend.note.pk_d = replacement,
                "ak" => f.witness.spend.ak = replacement,
                "new g_d" => f.witness.output.g_d = replacement,
                "new pk_d" => f.witness.output.pk_d = replacement,
                _ => unreachable!(),
            }
            let output_role = role.starts_with("new");
            let mut tree = MerkleTree::new();
            let position = tree.append(f.witness.spend.note.commitment()).unwrap();
            f.witness.spend.path = tree.path(position).unwrap();
            f.witness.output.rho = f.witness.spend.nullifier();
            let mut public = PublicInputs::from_witness(tree.root(), &f.witness).unwrap();
            if output_role {
                // A different valid recipient is legitimate when its new
                // commitment is published, but cannot open the original cmx.
                assert_eq!(prove(&f, &public), Ok(()), "valid replacement {role}");
                public.cmx_new = valid.public.cmx_new;
            }
            let failures = prove(&f, &public)
                .expect_err("a foreign owner or stale output commitment must fail constraints");
            assert!(
                failures
                    .iter()
                    .all(|failure| matches!(failure, VerifyFailure::Permutation { .. })),
                "point role {role} must synthesize and fail equality: {failures:?}"
            );
        }
    }

    #[test]
    fn foreign_recipient_is_rejected() {
        let mut f = fixture(201, 1_000);
        f.witness.spend.note.pk_d = pallas::Point::random(ChaCha20Rng::seed_from_u64(202));
        // Bind the altered note into a valid tree and recompute all public
        // values, so the recipient's Pallas ownership relation must reject it.
        let mut tree = MerkleTree::new();
        let position = tree.append(f.witness.spend.note.commitment()).unwrap();
        f.witness.spend.path = tree.path(position).unwrap();
        f.witness.output.rho = f.witness.spend.nullifier();
        let public = PublicInputs::from_witness(tree.root(), &f.witness).unwrap();
        assert!(fails(&f, &public));
    }

    #[test]
    fn ownership_layout_matches_pallas_relation() {
        assert_eq!(K, 12);
        let cost =
            halo2_proofs::dev::CircuitCost::<pasta_curves::vesta::Point, ActionCircuit>::measure(
                K,
                &ActionCircuit::default(),
            );
        eprintln!("{cost:#?}");
        for actions in [2, 4, 8, 16] {
            let bytes: usize = cost.proof_size(actions).into();
            assert_eq!(crate::proof::proof_len(actions), Some(bytes));
        }
    }

    #[test]
    fn cv_net_matches_value_commitment_of_the_difference() {
        let f = fixture(17, 1_000);
        let expected =
            ValueCommitment::commit(995, &ValueCommitTrapdoor::from_scalar(f.witness.rcv));
        assert_eq!(f.public.cv_net, *expected.as_point());
    }

    #[test]
    fn value_commitment_handles_every_sign_of_the_net_value() {
        // Spend more than created, less than created, and the same.
        for (seed, old, new) in [(18u64, 1_000u64, 5u64), (19, 1_000, 2_000), (20, 7, 7)] {
            let mut f = fixture(seed, old);
            f.witness.output.value = new;
            f.witness.transaction_net = old.abs_diff(new);
            f.witness.transaction_negative = new > old;
            f.witness.transaction_rcv = f.witness.rcv;
            let public = PublicInputs::from_witness(f.public.anchor, &f.witness).unwrap();
            assert_eq!(prove(&f, &public), Ok(()), "old {old} new {new}");
        }
    }

    #[test]
    fn net_value_witness_is_the_signed_difference() {
        assert_eq!(net_witness(10, 3), (7, false));
        assert_eq!(net_witness(3, 10), (7, true));
        assert_eq!(net_witness(4, 4), (0, false));
        assert_eq!(net_witness(0, u64::MAX), (u64::MAX, true));
    }
}
