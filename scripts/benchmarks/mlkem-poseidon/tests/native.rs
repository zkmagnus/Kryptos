//! Public synthetic seeds only. These tests establish functionality, not security.

use ff::PrimeField;
use kryptos_mlkem_poseidon_research::{
    crypto::{
        poseidon_block, poseidon_bytes, seed_limbs, PoseidonReader, ROLE_G, ROLE_PRF, ROLE_XOF,
    },
    keygen,
    native::{current_backend, prf_bytes, standard_pke_encrypt},
    pke_roundtrip, Backend,
};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, B32};
use sha3::{digest::XofReader, Digest, Sha3_256};

fn synthetic_seed(index: u8) -> [u8; 32] {
    std::array::from_fn(|i| index.wrapping_mul(37).wrapping_add(i as u8))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn standard_keygen_matches_independent_mlkem_for_32_seeds() {
    for index in 0..32 {
        let seed = synthetic_seed(index);
        let actual = keygen(Backend::Standard, seed);
        let (dk, ek) = MlKem768::generate_deterministic(&B32::from(seed), &B32::from([0xa5; 32]));
        assert_eq!(actual.ek, ek.as_bytes().to_vec());
        assert_eq!(actual.dk_pke, dk.as_bytes()[..1152]);
        assert_eq!(actual.rho.as_slice(), &actual.ek[1152..]);
        assert_eq!(actual.diagnostics.g_calls, 1);
        assert_eq!(actual.diagnostics.prf_calls, 6);
        assert_eq!(actual.diagnostics.prf_bytes, 768);
        assert_eq!(actual.diagnostics.xof_calls, 9);
        assert_eq!(actual.diagnostics.poseidon_blocks, 0);
    }
}

#[test]
fn candidates_preserve_pke_roundtrips_for_12_seeds_each() {
    for backend in [
        Backend::Standard,
        Backend::PoseidonExpand,
        Backend::PoseidonExpandSharedPrefix,
        Backend::PoseidonKeygen,
        Backend::PoseidonKeygenSharedPrefix,
    ] {
        for index in 0..12 {
            assert!(pke_roundtrip(
                backend,
                synthetic_seed(index),
                synthetic_seed(index + 41),
                synthetic_seed(index + 113),
            ));
        }
    }
}

#[test]
fn candidate_modes_have_intended_seed_and_output_boundaries() {
    let seed = [0; 32];
    let standard = keygen(Backend::Standard, seed);
    let expand = keygen(Backend::PoseidonExpand, seed);
    let expand_shared = keygen(Backend::PoseidonExpandSharedPrefix, seed);
    let all_keygen = keygen(Backend::PoseidonKeygen, seed);
    let all_keygen_shared = keygen(Backend::PoseidonKeygenSharedPrefix, seed);
    assert_eq!(standard.rho, expand.rho);
    assert_eq!(standard.sigma, expand.sigma);
    assert_ne!(standard.ek, expand.ek);
    assert_eq!(expand.ek, expand_shared.ek);
    assert_eq!(expand.dk_pke, expand_shared.dk_pke);
    assert_ne!(standard.rho, all_keygen.rho);
    assert_ne!(expand.ek, all_keygen.ek);
    assert_eq!(all_keygen.ek, all_keygen_shared.ek);
    assert_eq!(all_keygen.dk_pke, all_keygen_shared.dk_pke);
    for candidate in [&expand, &expand_shared, &all_keygen, &all_keygen_shared] {
        assert_eq!(candidate.ek.len(), 1184);
        assert_eq!(candidate.dk_pke.len(), 1152);
        assert_eq!(candidate.diagnostics.xof_calls, 9);
        assert_eq!(candidate.diagnostics.prf_calls, 6);
        assert_eq!(candidate.diagnostics.prf_bytes, 768);
        let g_blocks = usize::from(candidate.rho != standard.rho) * 4;
        assert_eq!(
            candidate.diagnostics.poseidon_blocks,
            (candidate.diagnostics.xof_bytes + candidate.diagnostics.prf_bytes) / 16 + g_blocks
        );
    }
    assert_eq!(current_backend(), Backend::Standard);
}

#[test]
fn shared_prefix_matches_independent_counter_hashes() {
    for seed in [synthetic_seed(0), synthetic_seed(19), [0; 32], [0xff; 32]] {
        for (role, nonce, length) in [
            (ROLE_XOF, 0x0201, 1536usize),
            (ROLE_PRF, 0x0205, 128usize),
            (ROLE_G, 3, 64usize),
        ] {
            let expected = (0..length.div_ceil(16))
                .flat_map(|counter| {
                    poseidon_block(&seed, role, nonce, counter as u64).to_repr()[..16].to_vec()
                })
                .take(length)
                .collect::<Vec<_>>();
            let actual = poseidon_bytes(&seed, role, nonce, length);
            assert_eq!(actual, expected, "role {role}, nonce {nonce}");
        }
    }
}

#[test]
fn seed_packing_retains_bits_across_halves_and_zero_padding() {
    let zero = [0; 32];
    let mut low_high_bit = zero;
    low_high_bit[15] = 128;
    let mut high_low_bit = zero;
    high_low_bit[16] = 1;
    let mut high_high_bit = zero;
    high_high_bit[31] = 128;
    let zero_limbs = seed_limbs(&zero);
    for seed in [low_high_bit, high_low_bit, high_high_bit, [255; 32]] {
        assert_ne!(seed_limbs(&seed), zero_limbs);
        assert_ne!(
            poseidon_block(&seed, ROLE_XOF, 0, 0),
            poseidon_block(&zero, ROLE_XOF, 0, 0)
        );
    }
    assert_ne!(seed_limbs(&low_high_bit), seed_limbs(&high_low_bit));
}

#[test]
fn stream_is_prefix_and_chunk_consistent_including_empty_reads() {
    let seed = synthetic_seed(7);
    let reference = poseidon_bytes(&seed, ROLE_XOF, 513, 205);
    for split in [0, 1, 15, 16, 17, 31, 32, 95, 96, 97, 204, 205] {
        let mut reader = PoseidonReader::new(seed, ROLE_XOF, 513);
        let mut actual = vec![0; 205];
        reader.read(&mut []);
        reader.read(&mut actual[..split]);
        reader.read(&mut []);
        reader.read(&mut actual[split..]);
        assert_eq!(actual, reference, "read split {split}");
    }
    assert_eq!(poseidon_bytes(&seed, ROLE_XOF, 513, 57), reference[..57]);
    assert!(poseidon_bytes(&seed, ROLE_XOF, 513, 0).is_empty());
}

#[test]
fn domains_nonce_order_and_counters_are_distinct() {
    let seed = synthetic_seed(11);
    let base = poseidon_block(&seed, ROLE_XOF, 1 | (2 << 8), 0);
    for other in [
        poseidon_block(&seed, ROLE_PRF, 1 | (2 << 8), 0),
        poseidon_block(&seed, ROLE_G, 1 | (2 << 8), 0),
        poseidon_block(&seed, ROLE_XOF, 2 | (1 << 8), 0),
        poseidon_block(&seed, ROLE_XOF, 1 | (2 << 8), 1),
    ] {
        assert_ne!(base, other);
    }
    assert_eq!(
        prf_bytes(Backend::PoseidonExpand, seed, 5),
        poseidon_bytes(&seed, ROLE_PRF, 5 | (2 << 8), 128)
    );
    assert_eq!(
        poseidon_bytes(&seed, ROLE_XOF, 513, 16),
        base.to_repr()[..16]
    );
}

#[test]
fn parallel_keygens_do_not_leak_backend_selection() {
    let seed = synthetic_seed(23);
    let reference = keygen(Backend::Standard, seed).ek;
    let threads: Vec<_> = (0..6)
        .map(|index| {
            std::thread::spawn(move || {
                let mode = if index % 2 == 0 {
                    Backend::PoseidonKeygen
                } else {
                    Backend::PoseidonExpand
                };
                let result = keygen(mode, seed);
                assert_ne!(result.diagnostics.poseidon_blocks, 0);
                assert_eq!(current_backend(), Backend::Standard);
                keygen(Backend::Standard, seed).ek
            })
        })
        .collect();
    for thread in threads {
        assert_eq!(thread.join().unwrap(), reference);
    }
}

#[test]
fn unchanged_pke_matches_existing_nist_acvp_encapsulation_ciphertext() {
    let fixture = include_str!("../../../../crates/crypto/src/testdata/mlkem768_acvp_tc26.txt");
    let field = |name: &str| {
        let mut found = false;
        let mut output = String::new();
        for line in fixture.lines() {
            if let Some(value) = line.strip_prefix(name) {
                found = true;
                output.push_str(value);
            } else if found {
                if line.starts_with('#') || line.contains('=') {
                    break;
                }
                output.push_str(line);
            }
        }
        assert!(found);
        output
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>()
    };
    let ek = field("ek=");
    let message = field("m=").try_into().unwrap();
    let ciphertext = standard_pke_encrypt(&ek, message).unwrap();
    assert_eq!(ciphertext, field("ct="));
}

#[test]
fn candidate_public_key_and_expansion_vectors_are_pinned() {
    let seed = [0; 32];
    let actual = [Backend::PoseidonExpand, Backend::PoseidonKeygen]
        .map(|backend| hex(&Sha3_256::digest(&keygen(backend, seed).ek)));
    let block = hex(&poseidon_bytes(&seed, ROLE_PRF, 2 << 8, 32));
    assert_eq!(
        [actual[0].as_str(), actual[1].as_str(), block.as_str()],
        [
            "d80d63419e8e06bd33ca9529515d879ef13d1ac5b0cfaf0693dcfdd73fb5a2f2",
            "82054c3c4a514faad2ab2cae07a121b4d079428b1f0d23a7266928b8a05bac31",
            "0906b7cf922f458a81e98b21203879dc8005ba5b448648b987570aecfd30617b",
        ]
    );
}
