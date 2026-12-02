//! Focused integration regressions for the reviewed Arti/SSH RSA 0.10 migration.

#[cfg(test)]
mod tests {
    use rsa::{
        Pkcs1v15Sign,
        pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey},
        sha2::{Digest, Sha256, Sha512},
        signature::{SignatureEncoding, Signer, Verifier},
        traits::SignatureScheme,
    };
    use tor_key_forge::{EncodableItem, SshKeyData};
    use tor_llcrypto::pk::rsa as tor_rsa;

    // Public, non-production fixtures distributed with RustCrypto RSA.
    const PRIVATE_DER: &[u8] =
        include_bytes!("../../../../vendor/registry/rsa/tests/examples/pkcs1/rsa2048-priv.der");
    const PUBLIC_DER: &[u8] =
        include_bytes!("../../../../vendor/registry/rsa/tests/examples/pkcs1/rsa2048-pub.der");

    #[test]
    fn tor_der_identity_and_unprefixed_signatures_are_stable() {
        let key = tor_rsa::KeyPair::from_der(PRIVATE_DER).expect("private fixture");
        let public = key.to_public_key();
        assert_eq!(public.to_der(), PUBLIC_DER);
        assert_eq!(public.bits(), 2048);
        assert!(public.exponent_is(65537));
        assert!(!public.exponent_is(3));
        assert_eq!(
            public.to_rsa_identity(),
            tor_rsa::PublicKey::from_der(PUBLIC_DER)
                .expect("public fixture")
                .to_rsa_identity()
        );

        let digest = Sha256::digest(b"Kryptos RSA compatibility regression");
        let signature = key.sign(&digest).expect("Tor unprefixed signature");
        assert_eq!(signature.len(), 256);
        public
            .verify(&digest, &signature)
            .expect("valid Tor signature");
        assert!(public.verify(b"wrong digest", &signature).is_err());
        assert!(public.verify(&digest, &signature[1..]).is_err());
        let mut corrupt = signature;
        corrupt[128] ^= 1;
        assert!(public.verify(&digest, &corrupt).is_err());
        assert!(tor_rsa::KeyPair::from_der(&PRIVATE_DER[..PRIVATE_DER.len() - 1]).is_none());
        assert!(tor_rsa::PublicKey::from_der(&PUBLIC_DER[..PUBLIC_DER.len() - 1]).is_none());
    }

    #[test]
    fn tor_1024_bit_key_survives_openssh_and_keystore_reopens() {
        let key = tor_rsa::KeyPair::generate(&mut rand::rng()).expect("legacy Tor keygen");
        let public = key.to_public_key();
        assert_eq!(public.bits(), 1024);
        let identity = public.to_rsa_identity();
        let item = key.as_keystore_item().expect("encode keystore item");
        let tor_key_forge::KeystoreItem::Key(item) = item else {
            panic!("RSA must use OpenSSH persistence");
        };
        let encoded = item
            .to_openssh_string("rsa-migration-regression")
            .expect("OpenSSH");
        let directory = tempfile::tempdir().expect("private test directory");
        let path = directory.path().join("rsa-private-key");
        std::fs::write(&path, &encoded).expect("persist fixture");

        for _ in 0..2 {
            let saved = std::fs::read_to_string(&path).expect("reopen saved key");
            assert_eq!(saved, encoded);
            let ssh = ssh_key::PrivateKey::from_openssh(&saved).expect("parse saved key");
            let converted = rsa::PrivateKey::try_from(ssh.key_data().rsa().expect("RSA"))
                .expect("fixed-precision RSA import");
            let reopened = tor_rsa::KeyPair::from(converted);
            assert_eq!(reopened.to_public_key().to_rsa_identity(), identity);
            let digest = Sha256::digest(b"reopened identity");
            public
                .verify(&digest, &reopened.sign(&digest).expect("reopened signing"))
                .expect("same key after reopen");

            let ssh_data = SshKeyData::try_from_keypair_data(ssh.key_data().clone())
                .expect("Arti keypair adapter");
            let erased = ssh_data.into_erased().expect("Arti typed import");
            let recovered = erased.downcast_ref::<tor_rsa::KeyPair>().expect("RSA type");
            assert_eq!(recovered.to_public_key().to_rsa_identity(), identity);
        }

        // The DER encoding must remain consumable after the bigint backend change.
        let encoded_der = key.as_key().to_pkcs1_der().expect("DER");
        assert_eq!(
            tor_rsa::KeyPair::from_der(encoded_der.as_bytes())
                .expect("DER roundtrip")
                .to_public_key()
                .to_rsa_identity(),
            identity
        );
    }

    #[test]
    fn ssh_sha256_and_sha512_signatures_remain_interoperable() {
        let key = rsa::PrivateKey::from_pkcs1_der(PRIVATE_DER).expect("fixture");
        let ssh = ssh_key::private::RsaKeypair::try_from(&key).expect("SSH export");
        let restored = rsa::PrivateKey::try_from(&ssh).expect("SSH import");
        assert_eq!(key.to_public_key(), restored.to_public_key());
        let mut without_precomputation = key.clone();
        without_precomputation.clear_precomputed();
        let reexported = ssh_key::private::RsaKeypair::try_from(&without_precomputation)
            .expect("export also works after optional CRT cache was cleared");
        assert_eq!(reexported, ssh);
        // Parse a pre-migration OpenSSH fixture generated outside this adapter.
        let legacy = ssh_key::PrivateKey::from_openssh(include_str!(
            "../../../../vendor/registry/ssh-key-fork-arti/tests/examples/id_rsa_3072"
        ))
        .expect("legacy OpenSSH fixture");
        let legacy_ssh = legacy.key_data().rsa().expect("legacy RSA key");
        let legacy_native = rsa::PrivateKey::try_from(legacy_ssh).expect("legacy bigint import");
        let legacy_exported =
            ssh_key::private::RsaKeypair::try_from(&legacy_native).expect("legacy bigint export");
        assert_eq!(&legacy_exported, legacy_ssh);
        assert_eq!(legacy_exported.private.iqmp, legacy_ssh.private.iqmp);
        let message = b"SSH signature trait compatibility";

        for (hash, bytes) in [
            (
                ssh_key::HashAlg::Sha256,
                rsa::pkcs1v15::SigningKey::<Sha256>::new(key.clone())
                    .sign(message)
                    .to_vec(),
            ),
            (
                ssh_key::HashAlg::Sha512,
                rsa::pkcs1v15::SigningKey::<Sha512>::new(key.clone())
                    .sign(message)
                    .to_vec(),
            ),
        ] {
            let signature =
                ssh_key::Signature::new(ssh_key::Algorithm::Rsa { hash: Some(hash) }, bytes)
                    .expect("wire signature");
            signature_2::Verifier::verify(&ssh.public, message, &signature)
                .expect("SSH signature2 verifier delegates to RSA signature3");
            assert!(signature_2::Verifier::verify(&ssh.public, b"wrong", &signature).is_err());
        }

        let signature = signature_2::Signer::try_sign(&ssh, message).expect("SSH signer");
        assert_eq!(
            signature.algorithm(),
            ssh_key::Algorithm::Rsa {
                hash: Some(ssh_key::HashAlg::Sha512)
            }
        );
        let signature =
            rsa::pkcs1v15::Signature::try_from(signature.as_bytes()).expect("RSA bytes");
        rsa::pkcs1v15::VerifyingKey::<Sha512>::new(key.to_public_key())
            .verify(message, &signature)
            .expect("RustCrypto verifier");
    }

    #[test]
    fn rsa_default_signing_supplies_blinding_entropy() {
        struct Probe;
        impl SignatureScheme for Probe {
            fn sign<R: rsa::rand_core::TryCryptoRng + ?Sized>(
                self,
                rng: Option<&mut R>,
                _: &rsa::PrivateKey,
                _: &[u8],
            ) -> rsa::Result<Vec<u8>> {
                let mut bytes = [0; 32];
                rng.expect("default signing must supply blinding entropy")
                    .try_fill_bytes(&mut bytes)
                    .map_err(|_| rsa::Error::Rng)?;
                Ok(Vec::new())
            }
            fn verify(self, _: &rsa::PublicKey, _: &[u8], _: &[u8]) -> rsa::Result<()> {
                unreachable!()
            }
        }
        let key = rsa::PrivateKey::from_pkcs1_der(PRIVATE_DER).expect("fixture");
        key.sign(Probe, b"").expect("system entropy dispatch");

        struct Failure;
        impl core::fmt::Debug for Failure {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("Failure")
            }
        }
        impl core::fmt::Display for Failure {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("test entropy failure")
            }
        }
        impl core::error::Error for Failure {}
        struct Exhausted;
        impl rsa::rand_core::TryRng for Exhausted {
            type Error = Failure;
            fn try_next_u32(&mut self) -> Result<u32, Failure> {
                Err(Failure)
            }
            fn try_next_u64(&mut self) -> Result<u64, Failure> {
                Err(Failure)
            }
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Failure> {
                Err(Failure)
            }
        }
        impl rsa::rand_core::TryCryptoRng for Exhausted {}
        assert_eq!(
            key.sign_with_rng(&mut Exhausted, Pkcs1v15Sign::new_unprefixed(), b"digest"),
            Err(rsa::Error::Rng)
        );
    }

    #[test]
    fn ssh_key_generation_propagates_legacy_rng_failure() {
        struct Exhausted;
        impl rand_core_06::RngCore for Exhausted {
            fn next_u32(&mut self) -> u32 {
                panic!("must use fallible entropy API")
            }
            fn next_u64(&mut self) -> u64 {
                panic!("must use fallible entropy API")
            }
            fn fill_bytes(&mut self, _: &mut [u8]) {
                panic!("must use fallible entropy API")
            }
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core_06::Error> {
                Err(
                    core::num::NonZeroU32::new(rand_core_06::Error::CUSTOM_START)
                        .expect("nonzero custom error")
                        .into(),
                )
            }
        }
        impl rand_core_06::CryptoRng for Exhausted {}
        assert!(ssh_key::private::RsaKeypair::random(&mut Exhausted, 1024).is_err());
    }

    #[test]
    fn ssh_rejects_invalid_rsa_components_and_negative_integers() {
        let key = rsa::PrivateKey::from_pkcs1_der(PRIVATE_DER).expect("fixture");
        let mut ssh = ssh_key::private::RsaKeypair::try_from(&key).expect("SSH export");
        ssh.private.d = ssh_key::Mpint::from_positive_bytes(&[1]).expect("small integer");
        assert!(rsa::PrivateKey::try_from(&ssh).is_err());
        let mut ssh =
            ssh_key::public::RsaPublicKey::try_from(key.to_public_key()).expect("SSH public");
        ssh.n = ssh_key::Mpint::from_bytes(&[0xff]).expect("negative mpint");
        assert!(rsa::PublicKey::try_from(&ssh).is_err());
    }
    #[test]
    fn historical_tor_1024_bit_vector_preserves_wire_bytes_and_identity() {
        // Public test vector from tor-llcrypto/tests/testvec.rs::tv_known_rsa.
        use base64ct::{Base64Unpadded, Encoding};
        fn decode(input: &str) -> Vec<u8> {
            Base64Unpadded::decode_vec(&input.lines().collect::<String>()).expect("base64 vector")
        }
        let sk_pem = "
MIICXQIBAAKBgQDVJ7bGPW6B05wyipTOFX3M3AROsa2MIQycniJIe0z63m1AQb0Q
Rpplfj2CvADPYqw7apkkflc7VMEMR/XchJsKzNoDHspvbl3IVnf3bexJ/yTS/LK1
iH+xJaogR0QRm7ZBf0XuaW+N/Bwvwhsrro6eN6GdwlGKLCTn2P1/rA9GlQIDAQAB
AoGADZDgfg9s2BBqsYDGZbNSdVZPY97FB9UWo2UhE3HdfV3ooB1O9hk4PFtjeM2U
U56ZDZMEOiFcVedX/fsad7Vs1I5VUxwZqXdhRgqJllD5RPifSSpt3lnYNE0O/WN5
DJIUR2yxJ2cXj2D2MUh56T5RnqC17lXWEOmUUlM7u2/po8ECQQD6HVmhcclRWWP8
/IuSu8rD/2kjjuoAhg1ptfSyzSIp0ipS7xYcru13dDkFG8WllosEt0eu+FIL+Vnz
VtxyBErRAkEA2iu5yiRSVRHOud2SHtn1wUx2M8pSdB3XtCQjkpiwhsSij20eYFVv
clS5A6E0D4txRK4flnwYqVTdxlh271fohQJBAMKZ+XX6oWeRBJH/MN1/DZmH7RcE
iB7WLjN0pipEHvOpGNMkQPEaTZsmq4LFA/f9dLa7n6OMg9HbNdh2WdjAbDECQFqT
9tG23LvW5dYC6KyIX2C+ZwC/ihYNYcW3j1FItVluf/M+IXNrZRa5mAqqvduKUB9s
j07B/Ncold7IUbCy9aUCQQDew08R5vjl8n+I44u/KIZ4RR1ntggrnDfKnCD8nNR4
LnZEGsos1BCJkS31lYl7Jae1QVooa6522Rz8ORo+GfbZ";
        let pk_pem = "
MIGJAoGBANUntsY9boHTnDKKlM4VfczcBE6xrYwhDJyeIkh7TPrebUBBvRBGmmV+
PYK8AM9irDtqmSR+VztUwQxH9dyEmwrM2gMeym9uXchWd/dt7En/JNL8srWIf7El
qiBHRBGbtkF/Re5pb438HC/CGyuujp43oZ3CUYosJOfY/X+sD0aVAgMBAAE";
        let sig = "
i7BWpY6EgPCYQQQRL8yIba+2C/sASVWMmcD5x/aSlGVeuwna4h15SrOKAMZUBecE
JtAqSDuSzXGn6FP9WXNdi+xe5GQznb1D3wjParTno1y/kYtJiRA5MrJ0E1cWhLl5
rI2rzhqqBIhzFFaYuxyRAhkSBxCKTdl6X0k74ahT3MM
";
        let private = tor_rsa::KeyPair::from_der(&decode(sk_pem)).expect("legacy 1024 key");
        let public = private.to_public_key();
        assert_eq!(public.to_der(), decode(pk_pem));
        assert_eq!(public.bits(), 1024);
        assert!(public.exponent_is(65537));
        assert_eq!(
            public.to_rsa_identity().to_string(),
            "$9367f9781da8eabbf96b691175f0e701b43c602e"
        );
        let digest = [
            0x8c, 0x28, 0xf4, 0x94, 0xa3, 0xca, 0x45, 0x22, 0x92, 0x6b, 0x17, 0x71, 0x24, 0xa5,
            0x11, 0x58, 0xa7, 0x90, 0xbe, 0xc0,
        ];
        public
            .verify(&digest, &decode(sig))
            .expect("historical Tor signature");
        assert_eq!(
            private.sign(&digest).expect("blinded Tor signature"),
            decode(sig)
        );
    }
}
