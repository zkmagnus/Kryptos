use ssh_key::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};
use typed_index_collections::TiVec;

#[test]
fn typed_index_bincode_preserves_legacy_bytes_and_roundtrips() {
    let values: TiVec<usize, u16> = vec![0, 250, 251, 256, u16::MAX].into();
    // Bincode 2 standard variable-integer bytes, captured before migration.
    let historical = [5, 0, 250, 251, 251, 0, 251, 0, 1, 251, 255, 255];
    let config = bincode::config::standard();
    assert_eq!(bincode::encode_to_vec(&values, config).unwrap(), historical);
    let (decoded, used): (TiVec<usize, u16>, _) =
        bincode::decode_from_slice(&historical, config).unwrap();
    assert_eq!(used, historical.len());
    assert_eq!(decoded, values);
    assert!(bincode::decode_from_slice::<TiVec<usize, u16>, _>(&historical[..5], config).is_err());
}

#[test]
fn typed_index_borrowed_and_boxed_decoding_survives_migration() {
    let config = bincode::config::standard();
    let strings: TiVec<usize, &str> = vec!["onion", "state"].into();
    let bytes = bincode::encode_to_vec(&strings, config).unwrap();
    let (decoded, used): (TiVec<usize, &str>, _) =
        bincode::borrow_decode_from_slice(&bytes, config).unwrap();
    assert_eq!(decoded, strings);
    assert_eq!(used, bytes.len());
    let (boxed, _): (Box<typed_index_collections::TiSlice<usize, String>>, _) =
        bincode::decode_from_slice(&bytes, config).unwrap();
    assert_eq!(&boxed.raw, ["onion", "state"]);
}

fn check_curve(private: &str, public: &str, curve: EcdsaCurve) {
    let key = PrivateKey::from_openssh(private).unwrap();
    let expected = PublicKey::from_openssh(public).unwrap();
    assert_eq!(key.algorithm(), Algorithm::Ecdsa { curve });
    assert_eq!(key.public_key().key_data(), expected.key_data());
    let serialized = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
    let reopened = PrivateKey::from_openssh(serialized.as_str()).unwrap();
    assert_eq!(key, reopened);
    let msg = b"Kryptos dependency migration preserves SSH curves";
    for hash in [HashAlg::Sha256, HashAlg::Sha512] {
        let signature = reopened.sign("kryptos-regression", hash, msg).unwrap();
        expected
            .verify("kryptos-regression", msg, &signature)
            .unwrap();
        assert!(expected.verify("wrong-namespace", msg, &signature).is_err());
        assert!(
            expected
                .verify("kryptos-regression", b"altered", &signature)
                .is_err()
        );
    }
    let generated = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ecdsa { curve }).unwrap();
    let signature = generated
        .sign("kryptos-regression", HashAlg::Sha256, msg)
        .unwrap();
    generated
        .public_key()
        .verify("kryptos-regression", msg, &signature)
        .unwrap();
}

#[test]
fn p256_legacy_openssh_parse_persist_generate_sign_verify() {
    check_curve(
        include_str!("../../../../vendor/registry/ssh-key-fork-arti/tests/examples/id_ecdsa_p256"),
        include_str!(
            "../../../../vendor/registry/ssh-key-fork-arti/tests/examples/id_ecdsa_p256.pub"
        ),
        EcdsaCurve::NistP256,
    );
}

#[test]
fn p384_legacy_openssh_parse_persist_generate_sign_verify() {
    check_curve(
        include_str!("../../../../vendor/registry/ssh-key-fork-arti/tests/examples/id_ecdsa_p384"),
        include_str!(
            "../../../../vendor/registry/ssh-key-fork-arti/tests/examples/id_ecdsa_p384.pub"
        ),
        EcdsaCurve::NistP384,
    );
}

#[test]
fn p521_legacy_openssh_parse_persist_generate_sign_verify() {
    check_curve(
        include_str!("../../../../vendor/registry/ssh-key-fork-arti/tests/examples/id_ecdsa_p521"),
        include_str!(
            "../../../../vendor/registry/ssh-key-fork-arti/tests/examples/id_ecdsa_p521.pub"
        ),
        EcdsaCurve::NistP521,
    );
}

#[test]
fn curve_key_generation_propagates_legacy_rng_failures() {
    struct Exhausted;
    impl rand_core::RngCore for Exhausted {
        fn next_u32(&mut self) -> u32 {
            panic!("must use fallible entropy API")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("must use fallible entropy API")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("must use fallible entropy API")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
            Err(core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START)
                .unwrap()
                .into())
        }
    }
    impl rand_core::CryptoRng for Exhausted {}
    for curve in [
        EcdsaCurve::NistP256,
        EcdsaCurve::NistP384,
        EcdsaCurve::NistP521,
    ] {
        assert!(ssh_key::private::EcdsaKeypair::random(&mut Exhausted, curve).is_err());
    }
}

#[test]
fn historical_openssh_curve_signatures_still_verify() {
    let fixtures = [
        (
            include_str!(
                "../../../../vendor/registry/ssh-key-fork-arti/tests/examples/id_ecdsa_p256.pub"
            ),
            include_str!(
                "../../../../vendor/registry/ssh-key-fork-arti/tests/examples/sshsig_ecdsa_p256"
            ),
        ),
        (
            include_str!(
                "../../../../vendor/registry/ssh-key-fork-arti/tests/examples/id_ecdsa_p384.pub"
            ),
            include_str!(
                "../../../../vendor/registry/ssh-key-fork-arti/tests/examples/sshsig_ecdsa_p384"
            ),
        ),
    ];
    for (public, signature) in fixtures {
        let key = PublicKey::from_openssh(public).unwrap();
        let signature = ssh_key::SshSig::from_pem(signature).unwrap();
        key.verify("example", b"testing", &signature).unwrap();
        assert!(key.verify("example", b"altered", &signature).is_err());
    }
}
