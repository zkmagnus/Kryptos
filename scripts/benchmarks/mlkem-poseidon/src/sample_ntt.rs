//! Bounded native trace for the ML-KEM SampleNTT rejection sampler.
//!
//! The trace is an experiment artifact for circuit design, not yet a proof.
//! Each source triple yields candidates in d1-then-d2 order, matching FIPS 203
//! and the vendored implementation. The fixed budget is deliberately explicit:
//! traces that do not collect 256 coefficients fail closed.

use serde::Serialize;
use sha3::digest::XofReader;

use crate::{
    algebra::FieldElement,
    crypto::{PoseidonReader, ROLE_XOF},
};

pub const SAMPLE_NTT_CANDIDATES: usize = 256;
pub const TRACE_TRIPLES: usize = 256;
pub const TRACE_BYTES: usize = TRACE_TRIPLES * 3;
pub const TRACE_BLOCKS: usize = TRACE_BYTES.div_ceil(16);

/// Deterministic unfunded seed fixtures for the isolated experiment.
pub fn fixture_seed(index: u8) -> [u8; 32] {
    std::array::from_fn(|byte| index.wrapping_mul(37).wrapping_add(byte as u8))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub ordinal: usize,
    pub source_triple: usize,
    pub value: u16,
    pub accepted: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SampleNttTrace {
    pub nonce: u64,
    pub fixed_candidate_budget: usize,
    pub bytes_consumed: usize,
    pub bytes_through_last_selected: usize,
    pub poseidon_blocks: usize,
    pub accepted_in_budget: usize,
    pub selected_coefficients: Vec<u16>,
    pub candidates: Vec<Candidate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceError {
    pub nonce: u64,
    pub budget: usize,
    pub accepted: usize,
}

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SampleNTT trace for nonce {} accepted {} of {} candidates; 256 are required",
            self.nonce, self.accepted, self.budget
        )
    }
}

impl std::error::Error for TraceError {}

fn decode_triple(bytes: [u8; 3], source_triple: usize) -> [Candidate; 2] {
    let d1 = u16::from(bytes[0]) | (u16::from(bytes[1] & 0x0f) << 8);
    let d2 = u16::from(bytes[1] >> 4) | (u16::from(bytes[2]) << 4);
    std::array::from_fn(|position| {
        let value = [d1, d2][position];
        Candidate {
            ordinal: source_triple * 2 + position,
            source_triple,
            value,
            accepted: value < FieldElement::Q,
        }
    })
}

/// Decode a public test triple using the exact SampleNTT nibble layout.
pub fn decode_test_triple(bytes: [u8; 3]) -> [(u16, bool); 2] {
    let decoded = decode_triple(bytes, 0);
    decoded.map(|candidate| (candidate.value, candidate.accepted))
}

/// Build the fixed-budget Poseidon matrix-stream trace for one matrix entry.
pub fn trace(seed: [u8; 32], i: u8, j: u8) -> Result<SampleNttTrace, TraceError> {
    let nonce = u64::from(i) | (u64::from(j) << 8);
    let mut reader = PoseidonReader::new(seed, ROLE_XOF, nonce);
    let mut bytes = vec![0; TRACE_BYTES];
    reader.read(&mut bytes);
    trace_bytes(nonce, &bytes)
}

/// Interpret a fixed-budget stream. Public to support trace-vector tests.
pub fn trace_bytes(nonce: u64, bytes: &[u8]) -> Result<SampleNttTrace, TraceError> {
    assert_eq!(
        bytes.len(),
        TRACE_BYTES,
        "trace stream must have fixed length"
    );
    let mut candidates = Vec::with_capacity(TRACE_TRIPLES * 2);
    let mut selected_coefficients = Vec::with_capacity(SAMPLE_NTT_CANDIDATES);
    let mut accepted_in_budget = 0;
    let mut bytes_through_last_selected = 0;
    for (triple_index, triple) in bytes.chunks_exact(3).enumerate() {
        let values = decode_triple([triple[0], triple[1], triple[2]], triple_index);
        for candidate in values {
            accepted_in_budget += usize::from(candidate.accepted);
            if candidate.accepted && selected_coefficients.len() < SAMPLE_NTT_CANDIDATES {
                selected_coefficients.push(candidate.value);
                bytes_through_last_selected = (triple_index + 1) * 3;
            }
            candidates.push(candidate);
        }
    }
    if selected_coefficients.len() != SAMPLE_NTT_CANDIDATES {
        return Err(TraceError {
            nonce,
            budget: TRACE_TRIPLES * 2,
            accepted: accepted_in_budget,
        });
    }
    Ok(SampleNttTrace {
        nonce,
        fixed_candidate_budget: TRACE_TRIPLES * 2,
        bytes_consumed: TRACE_BYTES,
        bytes_through_last_selected,
        poseidon_blocks: TRACE_BLOCKS,
        accepted_in_budget,
        selected_coefficients,
        candidates,
    })
}

/// Cross-check a trace against the unchanged unbounded vendored sampler.
pub fn matches_vendored_sampler(seed: [u8; 32], i: u8, j: u8) -> Result<bool, TraceError> {
    let nonce = u64::from(i) | (u64::from(j) << 8);
    let trace = trace(seed, i, j)?;
    let mut reader = PoseidonReader::new(seed, ROLE_XOF, nonce);
    let expected = crate::algebra::NttPolynomial::sample_uniform(&mut reader);
    Ok(trace
        .selected_coefficients
        .iter()
        .copied()
        .eq(expected.0.iter().map(|value| value.0)))
}
