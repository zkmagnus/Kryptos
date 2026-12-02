//! Engine-independent action witnesses and public inputs.

use crate::Fp;
use crypto::commitment::{ValueCommitTrapdoor, ValueCommitment};
use crypto::curve::Generator;
use crypto::merkle::MerklePath;
use crypto::pallas;
use crypto::poseidon::{affine_coords, note_commitment};

/// Instance rows.
pub mod rows {
    /// The anchor.
    pub const ANCHOR: usize = 0;
    /// The old nullifier.
    pub const NULLIFIER: usize = 1;
    /// `rk.x`.
    pub const RK_X: usize = 2;
    /// `rk.y`.
    pub const RK_Y: usize = 3;
    /// The new note commitment.
    pub const CMX: usize = 4;
    /// `cv_net.x`.
    pub const CV_X: usize = 5;
    /// `cv_net.y`.
    pub const CV_Y: usize = 6;
    /// Aggregate `cv_net.x`.
    pub const NET_TOTAL_X: usize = 7;
    /// Aggregate `cv_net.y`.
    pub const NET_TOTAL_Y: usize = 8;
    /// Aggregate net sign, +1 for transfer and -1 for coinbase.
    pub const NET_SIGN: usize = 9;
    /// Number of rows.
    pub const COUNT: usize = 10;
}

/// The plaintext of a note as the circuit sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteWitness {
    /// Diversified base of the recipient.
    pub g_d: pallas::Point,
    /// Transmission key of the recipient.
    pub pk_d: pallas::Point,
    /// Value in smallest units.
    pub value: u64,
    /// Uniqueness nonce.
    pub rho: Fp,
    /// Nullifier nonce.
    pub psi: Fp,
    /// Commitment trapdoor.
    pub rcm: Fp,
}

impl NoteWitness {
    /// The commitment, computed outside the circuit.
    pub fn commitment(&self) -> Fp {
        note_commitment(
            &self.g_d, &self.pk_d, self.value, &self.rho, &self.psi, &self.rcm,
        )
    }
}

/// Everything the prover knows about the spent note and its owner.
#[derive(Clone, Debug)]
pub struct SpendWitness {
    /// The spent note.
    pub note: NoteWitness,
    /// Its path to the anchor. Ignored by the circuit when the value is 0.
    pub path: MerklePath,
    /// The spend validating key `ak`.
    pub ak: pallas::Point,
    /// The nullifier key.
    pub nk: Fp,
    /// The ivk commitment randomness.
    pub rivk: Fp,
    /// The spend authorization randomizer.
    pub alpha: pallas::Scalar,
}

impl SpendWitness {
    /// The nullifier, computed outside the circuit.
    pub fn nullifier(&self) -> Fp {
        crypto::poseidon::nullifier(
            &self.nk,
            &self.note.rho,
            &self.note.psi,
            &self.note.commitment(),
        )
    }

    /// `rk = ak + [alpha] G_spend`, computed outside the circuit.
    #[allow(clippy::arithmetic_side_effects)] // group arithmetic is modular
    pub fn rk(&self) -> pallas::Point {
        self.ak + Generator::SpendAuth.point() * self.alpha
    }
}

/// The full private input of one action.
#[derive(Clone, Debug)]
pub struct ActionWitness {
    /// The spend side.
    pub spend: SpendWitness,
    /// The created note.
    pub output: NoteWitness,
    /// The value commitment trapdoor.
    pub rcv: pallas::Scalar,
    /// Absolute net value of the whole transaction, shared by each action
    /// witness in its proof bundle.
    pub transaction_net: u64,
    /// Sum of all per-action value commitment blindings in the transaction.
    pub transaction_rcv: pallas::Scalar,
    /// Whether the aggregate transaction net is negative (coinbase).
    pub transaction_negative: bool,
}

impl ActionWitness {
    /// `cv_net`, computed outside the circuit.
    ///
    /// # Errors
    /// Returns an error if the net value does not fit `i64`, which cannot
    /// happen for values below the supply cap.
    pub fn cv_net(&self) -> Result<pallas::Point, crypto::Error> {
        let net = i128::from(self.spend.note.value)
            .checked_sub(i128::from(self.output.value))
            .and_then(|net| i64::try_from(net).ok())
            .ok_or(crypto::Error::Internal("net value overflow"))?;
        let cv = ValueCommitment::commit(net, &ValueCommitTrapdoor::from_scalar(self.rcv));
        Ok(*cv.as_point())
    }

    /// The transaction-wide net commitment repeated by each action proof.
    pub fn transaction_cv_net(&self, negative: bool) -> Result<pallas::Point, crypto::Error> {
        let magnitude = i64::try_from(self.transaction_net)
            .map_err(|_| crypto::Error::Internal("transaction net exceeds i64"))?;
        let value = if negative {
            magnitude
                .checked_neg()
                .ok_or(crypto::Error::Internal("transaction net overflow"))?
        } else {
            magnitude
        };
        let cv = ValueCommitment::commit(
            value,
            &ValueCommitTrapdoor::from_scalar(self.transaction_rcv),
        );
        Ok(*cv.as_point())
    }
}

/// The public inputs of one action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicInputs {
    /// The tree root.
    pub anchor: Fp,
    /// The nullifier of the spent note.
    pub nf_old: Fp,
    /// The randomized verification key.
    pub rk: pallas::Point,
    /// The commitment of the created note.
    pub cmx_new: Fp,
    /// The net value commitment.
    pub cv_net: pallas::Point,
    /// The sum of all action net value commitments.
    pub cv_net_total: pallas::Point,
    /// The sign of the aggregate net value: +1 for transfers, -1 for coinbase.
    pub net_sign: Fp,
}

impl PublicInputs {
    /// Derives the public inputs from a witness.
    ///
    /// # Errors
    /// Propagates [`ActionWitness::cv_net`] errors.
    pub fn from_witness(anchor: Fp, witness: &ActionWitness) -> Result<Self, crypto::Error> {
        // Field negation is defined modulo the prime and cannot overflow.
        #[allow(clippy::arithmetic_side_effects)]
        let net_sign = if witness.transaction_negative {
            -Fp::one()
        } else {
            Fp::one()
        };
        Ok(Self {
            anchor,
            nf_old: witness.spend.nullifier(),
            rk: witness.spend.rk(),
            cmx_new: witness.output.commitment(),
            cv_net: witness.cv_net()?,
            cv_net_total: witness.transaction_cv_net(witness.transaction_negative)?,
            net_sign,
        })
    }

    /// The single instance column, in row order.
    pub fn to_instance(&self) -> Vec<Vec<Fp>> {
        let (rk_x, rk_y) = affine_coords(&self.rk);
        let (cv_x, cv_y) = affine_coords(&self.cv_net);
        let (net_total_x, net_total_y) = affine_coords(&self.cv_net_total);
        vec![vec![
            self.anchor,
            self.nf_old,
            rk_x,
            rk_y,
            self.cmx_new,
            cv_x,
            cv_y,
            net_total_x,
            net_total_y,
            self.net_sign,
        ]]
    }
}
