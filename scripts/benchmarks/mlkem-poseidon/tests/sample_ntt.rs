use kryptos_mlkem_poseidon_research::sample_ntt::{
    decode_test_triple, fixture_seed, matches_vendored_sampler, trace, trace_bytes,
    SAMPLE_NTT_CANDIDATES, TRACE_BLOCKS, TRACE_BYTES, TRACE_TRIPLES,
};

#[test]
fn sample_ntt_decodes_nibbles_and_rejects_at_q() {
    assert_eq!(decode_test_triple([0, 0, 0]), [(0, true), (0, true)]);
    // d1 = 3329 (reject), d2 = 3328 (accept).
    assert_eq!(
        decode_test_triple([1, 0x0d, 0xd0]),
        [(3329, false), (3328, true)]
    );
    // d1 = 3328 (accept), d2 = 3329 (reject).
    assert_eq!(
        decode_test_triple([0, 0x1d, 0xd0]),
        [(3328, true), (3329, false)]
    );
}

#[test]
fn fixed_budget_trace_matches_vendored_sample_ntt_for_matrix_coordinates() {
    for seed_index in [0, 1, 17, 255] {
        let seed = fixture_seed(seed_index);
        for i in 0..3 {
            for j in 0..3 {
                assert!(
                    matches_vendored_sampler(seed, i, j).unwrap(),
                    "seed {seed_index}, i {i}, j {j}"
                );
                let result = trace(seed, i, j).unwrap();
                assert_eq!(result.fixed_candidate_budget, 512);
                assert_eq!(result.bytes_consumed, 768);
                assert_eq!(result.poseidon_blocks, 48);
                assert_eq!(result.selected_coefficients.len(), SAMPLE_NTT_CANDIDATES);
                assert!(result.accepted_in_budget >= SAMPLE_NTT_CANDIDATES);
                assert!(result.bytes_through_last_selected <= TRACE_BYTES);
            }
        }
    }
    assert_eq!(TRACE_TRIPLES, 256);
    assert_eq!(TRACE_BLOCKS, 48);
}

#[test]
fn exhausted_fixed_budget_fails_closed() {
    let bytes = vec![0xff; TRACE_BYTES];
    let error = trace_bytes(0x0201, &bytes).unwrap_err();
    assert_eq!(error.nonce, 0x0201);
    assert_eq!(error.budget, 512);
    assert_eq!(error.accepted, 0);
}
