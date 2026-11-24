//! Experimental Poseidon transcript for a small Halo2 proof smoke test.
//!
//! This is deliberately not used by transaction proving or consensus. It uses a
//! domain-separated Poseidon hash chain over the Vesta base field, absorbs
//! Pallas scalars as two 128-bit limbs, and maps two field outputs to a Vesta
//! scalar with `FromUniformBytes`. The encoding needs cryptographic review and
//! an in-circuit counterpart before it can be considered a protocol transcript.

use std::io::{self, Read, Write};

use ff::{Field, FromUniformBytes, PrimeField};
use group::GroupEncoding;
use halo2_gadgets::poseidon::primitives::{ConstantLength, Hash, P128Pow5T3};
use halo2_proofs::{
    arithmetic::{Coordinates, CurveAffine},
    transcript::{EncodedChallenge, Transcript, TranscriptRead, TranscriptWrite},
};
use pasta_curves::vesta;

const DOMAIN_ID: u64 = 0x4b52_5954_5054_0001;
const TRANSCRIPT_VERSION: u64 = 1;
const TAG_INIT: u64 = 1;
const TAG_POINT: u64 = 2;
const TAG_POINT_X: u64 = 3;
const TAG_POINT_Y: u64 = 4;
const TAG_SCALAR: u64 = 5;
const TAG_SCALAR_LO: u64 = 6;
const TAG_SCALAR_HI: u64 = 7;
const TAG_CHALLENGE_LO: u64 = 8;
const TAG_CHALLENGE_HI: u64 = 9;
const TAG_CHALLENGE_END: u64 = 10;

type Base = vesta::Base;
type Scalar = vesta::Scalar;

/// Poseidon-derived challenge for the experimental Vesta transcript.
#[derive(Clone, Copy, Debug)]
pub struct PoseidonChallenge(Scalar);

impl EncodedChallenge<vesta::Affine> for PoseidonChallenge {
    type Input = [Base; 2];

    fn new(input: &Self::Input) -> Self {
        let low = input[0].to_repr();
        let high = input[1].to_repr();
        let mut uniform = [0u8; 64];
        uniform[..32].copy_from_slice(low.as_ref());
        uniform[32..].copy_from_slice(high.as_ref());
        Self(Scalar::from_uniform_bytes(&uniform))
    }

    fn get_scalar(&self) -> Scalar {
        self.0
    }
}

#[derive(Clone, Debug)]
struct TranscriptState {
    state: Base,
}

impl TranscriptState {
    fn new() -> Self {
        Self {
            state: hash3(
                Base::from(DOMAIN_ID),
                TAG_INIT,
                Base::from(TRANSCRIPT_VERSION),
            ),
        }
    }

    fn absorb(&mut self, tag: u64, value: Base) {
        self.state = hash3(self.state, tag, value);
    }

    fn common_point(&mut self, point: vesta::Affine) -> io::Result<()> {
        match Option::<Coordinates<vesta::Affine>>::from(point.coordinates()) {
            Some(coordinates) => {
                self.absorb(TAG_POINT, Base::ONE);
                self.absorb(TAG_POINT_X, *coordinates.x());
                self.absorb(TAG_POINT_Y, *coordinates.y());
            }
            None => {
                // Match the fixed-width transcript shape for the identity point.
                self.absorb(TAG_POINT, Base::ZERO);
                self.absorb(TAG_POINT_X, Base::ZERO);
                self.absorb(TAG_POINT_Y, Base::ZERO);
            }
        }
        Ok(())
    }

    fn common_scalar(&mut self, scalar: Scalar) -> io::Result<()> {
        let (low, high) = scalar_limbs(scalar)?;
        self.absorb(TAG_SCALAR, Base::ZERO);
        self.absorb(TAG_SCALAR_LO, low);
        self.absorb(TAG_SCALAR_HI, high);
        Ok(())
    }

    fn squeeze_challenge(&mut self) -> PoseidonChallenge {
        let low = hash3(self.state, TAG_CHALLENGE_LO, Base::ZERO);
        let high = hash3(low, TAG_CHALLENGE_HI, Base::ZERO);
        self.state = hash3(high, TAG_CHALLENGE_END, Base::ZERO);
        PoseidonChallenge::new(&[low, high])
    }
}

/// Writer for the experimental Vesta/Poseidon transcript.
#[derive(Debug)]
pub struct PoseidonTranscriptWrite<W: Write> {
    state: TranscriptState,
    writer: W,
}

impl<W: Write> PoseidonTranscriptWrite<W> {
    /// Starts a transcript in the fixed prototype domain.
    pub fn init(writer: W) -> Self {
        Self {
            state: TranscriptState::new(),
            writer,
        }
    }

    /// Returns the serialized proof bytes.
    pub fn finalize(self) -> W {
        self.writer
    }
}

impl<W: Write> Transcript<vesta::Affine, PoseidonChallenge> for PoseidonTranscriptWrite<W> {
    fn squeeze_challenge(&mut self) -> PoseidonChallenge {
        self.state.squeeze_challenge()
    }

    fn common_point(&mut self, point: vesta::Affine) -> io::Result<()> {
        self.state.common_point(point)
    }

    fn common_scalar(&mut self, scalar: Scalar) -> io::Result<()> {
        self.state.common_scalar(scalar)
    }
}

impl<W: Write> TranscriptWrite<vesta::Affine, PoseidonChallenge> for PoseidonTranscriptWrite<W> {
    fn write_point(&mut self, point: vesta::Affine) -> io::Result<()> {
        self.common_point(point)?;
        self.writer.write_all(point.to_bytes().as_ref())
    }

    fn write_scalar(&mut self, scalar: Scalar) -> io::Result<()> {
        self.common_scalar(scalar)?;
        self.writer.write_all(scalar.to_repr().as_ref())
    }
}

/// Reader for the experimental Vesta/Poseidon transcript.
#[derive(Debug)]
pub struct PoseidonTranscriptRead<R: Read> {
    state: TranscriptState,
    reader: R,
}

impl<R: Read> PoseidonTranscriptRead<R> {
    /// Starts a transcript over proof bytes in the fixed prototype domain.
    pub fn init(reader: R) -> Self {
        Self {
            state: TranscriptState::new(),
            reader,
        }
    }
}

impl<R: Read> Transcript<vesta::Affine, PoseidonChallenge> for PoseidonTranscriptRead<R> {
    fn squeeze_challenge(&mut self) -> PoseidonChallenge {
        self.state.squeeze_challenge()
    }

    fn common_point(&mut self, point: vesta::Affine) -> io::Result<()> {
        self.state.common_point(point)
    }

    fn common_scalar(&mut self, scalar: Scalar) -> io::Result<()> {
        self.state.common_scalar(scalar)
    }
}

impl<R: Read> TranscriptRead<vesta::Affine, PoseidonChallenge> for PoseidonTranscriptRead<R> {
    fn read_point(&mut self) -> io::Result<vesta::Affine> {
        let mut repr = <vesta::Affine as GroupEncoding>::Repr::default();
        self.reader.read_exact(repr.as_mut())?;
        let point = Option::from(vesta::Affine::from_bytes(&repr))
            .ok_or_else(|| invalid_data("invalid point encoding in proof"))?;
        self.common_point(point)?;
        Ok(point)
    }

    fn read_scalar(&mut self) -> io::Result<Scalar> {
        let mut repr = <Scalar as PrimeField>::Repr::default();
        self.reader.read_exact(repr.as_mut())?;
        let scalar = Option::from(Scalar::from_repr(repr))
            .ok_or_else(|| invalid_data("invalid scalar encoding in proof"))?;
        self.common_scalar(scalar)?;
        Ok(scalar)
    }
}

fn hash3(first: Base, tag: u64, value: Base) -> Base {
    Hash::<Base, P128Pow5T3, ConstantLength<3>, 3, 2>::init().hash([first, Base::from(tag), value])
}

fn scalar_limbs(scalar: Scalar) -> io::Result<(Base, Base)> {
    let repr = scalar.to_repr();
    let bytes: &[u8] = repr.as_ref();
    if bytes.len() != 32 {
        return Err(invalid_data("unexpected Pasta scalar encoding width"));
    }
    let low: [u8; 16] = bytes[..16]
        .try_into()
        .map_err(|_| invalid_data("invalid low scalar limb"))?;
    let high: [u8; 16] = bytes[16..]
        .try_into()
        .map_err(|_| invalid_data("invalid high scalar limb"))?;
    Ok((
        Base::from_u128(u128::from_le_bytes(low)),
        Base::from_u128(u128::from_le_bytes(high)),
    ))
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use halo2_proofs::{
        circuit::{Layouter, SimpleFloorPlanner, Value},
        plonk::{
            create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column,
            ConstraintSystem, Error, Instance, Selector, SingleVerifier,
        },
        poly::commitment::Params,
        poly::Rotation,
        transcript::{Blake2bRead, Blake2bWrite, Challenge255},
    };
    use pasta_curves::{pallas, vesta};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::time::Instant;

    use super::{PoseidonTranscriptRead, PoseidonTranscriptWrite};

    #[derive(Clone)]
    struct DummyCircuit {
        value: Value<pallas::Base>,
    }

    #[derive(Clone)]
    struct DummyConfig {
        advice: Column<Advice>,
        instance: Column<Instance>,
        selector: Selector,
    }

    impl Circuit<pallas::Base> for DummyCircuit {
        type Config = DummyConfig;
        type FloorPlanner = SimpleFloorPlanner;

        fn without_witnesses(&self) -> Self {
            Self {
                value: Value::unknown(),
            }
        }

        fn configure(meta: &mut ConstraintSystem<pallas::Base>) -> Self::Config {
            let advice = meta.advice_column();
            let instance = meta.instance_column();
            let selector = meta.selector();
            meta.enable_equality(advice);
            meta.enable_equality(instance);
            meta.create_gate("bind dummy public input", |meta| {
                let selector = meta.query_selector(selector);
                let advice = meta.query_advice(advice, Rotation::cur());
                let instance = meta.query_instance(instance, Rotation::cur());
                vec![selector * (advice - instance)]
            });
            DummyConfig {
                advice,
                instance,
                selector,
            }
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<pallas::Base>,
        ) -> Result<(), Error> {
            let cell = layouter.assign_region(
                || "dummy public input",
                |mut region| {
                    config.selector.enable(&mut region, 0)?;
                    let cell = region.assign_advice(|| "value", config.advice, 0, || self.value)?;
                    Ok(cell.cell())
                },
            )?;
            layouter.constrain_instance(cell, config.instance, 0)
        }
    }

    #[test]
    fn poseidon_transcript_proves_and_verifies_a_toy_vesta_proof() {
        let k = 5;
        let params = Params::<vesta::Affine>::new(k);
        let public = [pallas::Base::from(17)];
        let columns = [public.as_slice()];
        let instances = [columns.as_slice()];
        let circuits = [DummyCircuit {
            value: Value::known(public[0]),
        }];
        let vk = keygen_vk(&params, &circuits[0]).unwrap();
        let pk = keygen_pk(&params, vk.clone(), &circuits[0]).unwrap();

        let started = Instant::now();
        let mut baseline = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(Vec::new());
        let mut rng = ChaCha20Rng::from_seed([18; 32]);
        create_proof(&params, &pk, &circuits, &instances, &mut rng, &mut baseline).unwrap();
        let baseline_elapsed = started.elapsed();
        let baseline_proof = baseline.finalize();

        let started = Instant::now();
        let mut transcript = PoseidonTranscriptWrite::init(Vec::new());
        let mut rng = ChaCha20Rng::from_seed([19; 32]);
        create_proof(
            &params,
            &pk,
            &circuits,
            &instances,
            &mut rng,
            &mut transcript,
        )
        .unwrap();
        let poseidon_elapsed = started.elapsed();
        let proof = transcript.finalize();
        assert!(!proof.is_empty());
        assert_eq!(proof.len(), baseline_proof.len());

        let strategy = SingleVerifier::new(&params);
        let mut reader = PoseidonTranscriptRead::init(proof.as_slice());
        assert!(verify_proof(&params, &vk, strategy, &instances, &mut reader).is_ok());

        let strategy = SingleVerifier::new(&params);
        let mut reader =
            Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(baseline_proof.as_slice());
        assert!(verify_proof(&params, &vk, strategy, &instances, &mut reader).is_ok());

        let wrong_public = [pallas::Base::from(18)];
        let wrong_columns = [wrong_public.as_slice()];
        let wrong_instances = [wrong_columns.as_slice()];
        let strategy = SingleVerifier::new(&params);
        let mut reader = PoseidonTranscriptRead::init(proof.as_slice());
        assert!(verify_proof(&params, &vk, strategy, &wrong_instances, &mut reader).is_err());

        eprintln!(
            "toy Vesta proof: k={k}, Blake2b_bytes={}, Poseidon_bytes={}, Blake2b_prove={baseline_elapsed:?}, Poseidon_prove={poseidon_elapsed:?}",
            baseline_proof.len(),
            proof.len(),
        );
    }
}
