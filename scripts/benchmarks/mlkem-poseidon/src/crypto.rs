//! Experimental symmetric expansion with an explicit, versioned input encoding.
//!
//! This is counter mode over fixed-length Poseidon hashes, NOT a standard
//! Poseidon XOF or an asserted quantum-secure PRF. Each block contributes the
//! low 128 bits of its canonical field encoding; this is not exactly uniform.

use ff::{Field, PrimeField};
use halo2_poseidon::{ConstantLength, Hash, Mds, P128Pow5T3, Spec};
use hybrid_array::{Array, ArraySize};
use pasta_curves::pallas;
use rand_core::CryptoRngCore;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest, Sha3_512, Shake128, Shake128Reader, Shake256,
};

use crate::native::{Backend, CONTEXT};
use crate::param::{CbdSamplingSize, EncodedPolynomial};
use crate::util::B32;

pub const SUITE_TAG: u64 = 0x4b50_5f4b_454d_5f31;
pub const ROLE_XOF: u64 = 1;
pub const ROLE_PRF: u64 = 2;
pub const ROLE_G: u64 = 3;
pub const BLOCK_BYTES: usize = 16;

type PoseidonState = [pallas::Base; 3];

struct SharedPrefix {
    state: PoseidonState,
    nonce: u64,
    round_constants: Vec<[pallas::Base; 3]>,
    mds: Mds<pallas::Base, 3>,
}

impl SharedPrefix {
    fn new(seed: &[u8; 32], role: u64, nonce: u64) -> Self {
        // ConstantLength<6> starts with capacity 6 * 2^64. The first four
        // inputs are identical for every counter in this reader, so retain the
        // state after their two permutations and only hash nonce || counter
        // for each output block.
        let (round_constants, mds, _) = P128Pow5T3::constants();
        let [low, high] = seed_limbs(seed);
        let mut state = [
            pallas::Base::from(SUITE_TAG),
            pallas::Base::from(role),
            pallas::Base::from_u128(6u128 << 64),
        ];
        permute(&mut state, &mds, &round_constants);
        state[0] += low;
        state[1] += high;
        permute(&mut state, &mds, &round_constants);
        Self {
            state,
            nonce,
            round_constants,
            mds,
        }
    }

    fn block(&self, counter: u64) -> pallas::Base {
        let mut state = self.state;
        state[0] += pallas::Base::from(self.nonce);
        state[1] += pallas::Base::from(counter);
        permute(&mut state, &self.mds, &self.round_constants);
        state[0]
    }
}

// This is the pinned P128Pow5T3 permutation schedule from halo2_poseidon.
// Keeping the constants in the reader avoids cloning them for each block.
fn permute(
    state: &mut PoseidonState,
    mds: &Mds<pallas::Base, 3>,
    round_constants: &[[pallas::Base; 3]],
) {
    let apply_mds = |state: &mut PoseidonState| {
        let mut next = [pallas::Base::ZERO; 3];
        for (i, row) in mds.iter().enumerate() {
            for (j, coefficient) in row.iter().enumerate() {
                next[i] += *coefficient * state[j];
            }
        }
        *state = next;
    };
    let full = |state: &mut PoseidonState, constants: &[pallas::Base; 3]| {
        for (word, constant) in state.iter_mut().zip(constants) {
            *word = (*word + constant).pow_vartime([5]);
        }
        apply_mds(state);
    };
    let partial = |state: &mut PoseidonState, constants: &[pallas::Base; 3]| {
        for (word, constant) in state.iter_mut().zip(constants) {
            *word += constant;
        }
        state[0] = state[0].pow_vartime([5]);
        apply_mds(state);
    };
    for constants in &round_constants[..4] {
        full(state, constants);
    }
    for constants in &round_constants[4..60] {
        partial(state, constants);
    }
    for constants in &round_constants[60..] {
        full(state, constants);
    }
}

/// Pack both seed halves without modular reduction or loss of seed bits.
pub fn seed_limbs(seed: &[u8; 32]) -> [pallas::Base; 2] {
    [
        pallas::Base::from_u128(u128::from_le_bytes(seed[..16].try_into().unwrap())),
        pallas::Base::from_u128(u128::from_le_bytes(seed[16..].try_into().unwrap())),
    ]
}

/// One fully specified fixed-length research hash; no global mode is consulted.
pub fn poseidon_block(seed: &[u8; 32], role: u64, nonce: u64, counter: u64) -> pallas::Base {
    let [low, high] = seed_limbs(seed);
    Hash::<pallas::Base, P128Pow5T3, ConstantLength<6>, 3, 2>::init().hash([
        pallas::Base::from(SUITE_TAG),
        pallas::Base::from(role),
        low,
        high,
        pallas::Base::from(nonce),
        pallas::Base::from(counter),
    ])
}

/// Stateful byte reader with invariant output across read chunk boundaries.
pub struct PoseidonReader {
    seed: [u8; 32],
    role: u64,
    nonce: u64,
    counter: u64,
    buffer: [u8; BLOCK_BYTES],
    offset: usize,
    shared_prefix: Option<SharedPrefix>,
}

impl PoseidonReader {
    pub fn new(seed: [u8; 32], role: u64, nonce: u64) -> Self {
        Self::with_prefix_mode(seed, role, nonce, true)
    }

    fn new_reference(seed: [u8; 32], role: u64, nonce: u64) -> Self {
        Self::with_prefix_mode(seed, role, nonce, false)
    }

    fn with_prefix_mode(seed: [u8; 32], role: u64, nonce: u64, shared: bool) -> Self {
        Self {
            seed,
            role,
            nonce,
            counter: 0,
            buffer: [0; BLOCK_BYTES],
            offset: BLOCK_BYTES,
            shared_prefix: shared.then(|| SharedPrefix::new(&seed, role, nonce)),
        }
    }
}

impl XofReader for PoseidonReader {
    fn read(&mut self, mut output: &mut [u8]) {
        while !output.is_empty() {
            if self.offset == BLOCK_BYTES {
                let block = self.shared_prefix.as_ref().map_or_else(
                    || poseidon_block(&self.seed, self.role, self.nonce, self.counter),
                    |prefix| prefix.block(self.counter),
                );
                self.buffer.copy_from_slice(&block.to_repr()[..BLOCK_BYTES]);
                self.counter = self.counter.checked_add(1).expect("counter exhausted");
                self.offset = 0;
                CONTEXT.with(|context| context.borrow_mut().diagnostics.poseidon_blocks += 1);
            }
            let count = output.len().min(BLOCK_BYTES - self.offset);
            output[..count].copy_from_slice(&self.buffer[self.offset..self.offset + count]);
            self.offset += count;
            output = &mut output[count..];
        }
    }
}

/// Counter expansion with prefix-consistent output length semantics.
pub fn poseidon_bytes(seed: &[u8; 32], role: u64, nonce: u64, len: usize) -> Vec<u8> {
    let mut output = vec![0; len];
    PoseidonReader::new(*seed, role, nonce).read(&mut output);
    output
}

pub(crate) fn rand<L: ArraySize>(rng: &mut impl CryptoRngCore) -> Array<u8, L> {
    let mut output = Array::default();
    rng.fill_bytes(&mut output);
    output
}

pub(crate) fn G(inputs: &[impl AsRef<[u8]>]) -> (B32, B32) {
    let backend = CONTEXT.with(|context| {
        let mut context = context.borrow_mut();
        context.diagnostics.g_calls += 1;
        context.diagnostics.g_bytes += 64;
        context.backend
    });
    let output = if backend.uses_poseidon_keygen() {
        assert_eq!(inputs.len(), 2, "research G only supports keygen's d || k");
        let seed: [u8; 32] = inputs[0]
            .as_ref()
            .try_into()
            .expect("keygen seed is 32 bytes");
        let k: [u8; 1] = inputs[1]
            .as_ref()
            .try_into()
            .expect("parameter k is one byte");
        let mut output = vec![0; 64];
        let mut reader = if backend.uses_shared_prefix() {
            PoseidonReader::new(seed, ROLE_G, u64::from(k[0]))
        } else {
            PoseidonReader::new_reference(seed, ROLE_G, u64::from(k[0]))
        };
        reader.read(&mut output);
        output
    } else {
        let mut hasher = Sha3_512::new();
        for input in inputs {
            Digest::update(&mut hasher, input);
        }
        hasher.finalize().to_vec()
    };
    let rho = B32::try_from(&output[..32]).expect("G first half has 32 bytes");
    let sigma = B32::try_from(&output[32..]).expect("G second half has 32 bytes");
    CONTEXT.with(|context| {
        context.borrow_mut().seeds = Some((rho.clone().into(), sigma.clone().into()));
    });
    (rho, sigma)
}

pub(crate) type PrfOutput<Eta> = EncodedPolynomial<<Eta as CbdSamplingSize>::SampleSize>;

pub(crate) fn PRF<Eta: CbdSamplingSize>(seed: &B32, nonce: u8) -> PrfOutput<Eta> {
    let mut output = PrfOutput::<Eta>::default();
    let backend = CONTEXT.with(|context| {
        let mut context = context.borrow_mut();
        context.diagnostics.prf_calls += 1;
        context.diagnostics.prf_bytes += output.len();
        context.backend
    });
    if backend == Backend::Standard {
        let mut hasher = Shake256::default();
        hasher.update(seed);
        hasher.update(&[nonce]);
        hasher.finalize_xof().read(&mut output);
    } else {
        let domain_nonce = u64::from(nonce) | ((Eta::USIZE as u64) << 8);
        let seed = seed.clone().into();
        let mut reader = if backend.uses_shared_prefix() {
            PoseidonReader::new(seed, ROLE_PRF, domain_nonce)
        } else {
            PoseidonReader::new_reference(seed, ROLE_PRF, domain_nonce)
        };
        reader.read(&mut output);
    }
    output
}

enum ReaderInner {
    Standard(Shake128Reader),
    Poseidon(PoseidonReader),
}

pub(crate) struct MatrixReader {
    inner: ReaderInner,
    stream_index: usize,
}

impl XofReader for MatrixReader {
    fn read(&mut self, output: &mut [u8]) {
        CONTEXT.with(|context| {
            let mut context = context.borrow_mut();
            context.diagnostics.xof_bytes += output.len();
            context.diagnostics.xof_bytes_per_stream[self.stream_index] += output.len();
        });
        match &mut self.inner {
            ReaderInner::Standard(reader) => reader.read(output),
            ReaderInner::Poseidon(reader) => reader.read(output),
        }
    }
}

pub(crate) fn XOF(seed: &B32, i: u8, j: u8) -> MatrixReader {
    let (backend, stream_index) = CONTEXT.with(|context| {
        let mut context = context.borrow_mut();
        let stream_index = context.diagnostics.xof_bytes_per_stream.len();
        context.diagnostics.xof_bytes_per_stream.push(0);
        context.diagnostics.xof_calls += 1;
        (context.backend, stream_index)
    });
    let inner = if backend == Backend::Standard {
        let mut hasher = Shake128::default();
        hasher.update(seed);
        hasher.update(&[i, j]);
        ReaderInner::Standard(hasher.finalize_xof())
    } else {
        let nonce = u64::from(i) | (u64::from(j) << 8);
        let seed = seed.clone().into();
        let reader = if backend.uses_shared_prefix() {
            PoseidonReader::new(seed, ROLE_XOF, nonce)
        } else {
            PoseidonReader::new_reference(seed, ROLE_XOF, nonce)
        };
        ReaderInner::Poseidon(reader)
    };
    MatrixReader {
        inner,
        stream_index,
    }
}
