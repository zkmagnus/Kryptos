//! Synthetic compatibility pins captured from ML-KEM before local hardening.
//!
//! These check output compatibility, not constant-time execution. The existing
//! NIST ACVP test independently checks the ML-KEM-768 encapsulation output.

use ml_kem::kem::Decapsulate;
use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, B32};

fn digest(bytes: &[u8]) -> String {
    let hash = blake2b_simd::Params::new().hash_length(32).hash(bytes);
    crypto::encoding::to_hex(hash.as_bytes())
}

macro_rules! compatibility_test {
    ($name:ident, $kem:ty, $expected:expr) => {
        #[test]
        fn $name() {
            // Public test material only; never use these seeds for real keys.
            let d = B32::from([0; 32]);
            let z = B32::from([1; 32]);
            let m = B32::from([2; 32]);
            let (dk, ek) = <$kem>::generate_deterministic(&d, &z);
            let (ciphertext, shared) = ek.encapsulate_deterministic(&m).unwrap();
            assert_eq!(dk.decapsulate(&ciphertext).unwrap(), shared);

            let mut altered = ciphertext.clone();
            altered[0] ^= 1;
            let rejection = dk.decapsulate(&altered).unwrap();
            assert_ne!(rejection, shared);

            let actual = [
                digest(dk.as_bytes().as_slice()),
                digest(ek.as_bytes().as_slice()),
                digest(ciphertext.as_slice()),
                digest(shared.as_slice()),
                digest(rejection.as_slice()),
            ];
            let expected: [&str; 5] = $expected;
            for (value, pin) in actual.iter().zip(expected) {
                assert_eq!(value, pin);
            }
        }
    };
}

compatibility_test!(
    mlkem512_preserves_pre_hardening_outputs,
    ml_kem::MlKem512,
    [
        "0fd4b804d06684357953aea03415c3f41fa53313f4d421f482c710df3020f17c",
        "e57b35520061cc17c184ba8914acc21b8bc09844d0d7f65fe1b346ad72da5cb7",
        "3187c3180f6478ab806c52bffdeee29415cc049886e27011f1eb57df3603cd66",
        "9504cf1dee17d4346774f1ce70028f729c7636b3440ecda75551d9ed22cc73ea",
        "8728536cc730a89bc813fe94f9cfe61ecc19d5d951e29da5a3b77277ad25d44b",
    ]
);

compatibility_test!(
    mlkem768_preserves_pre_hardening_outputs,
    ml_kem::MlKem768,
    [
        "5850b678f778d555a4c53132986530015e3185defe20fc62826f37f83eeb40e5",
        "def7ac71d9eb144c58882b7c9ede2b8caad188213530e21aeb7f6d6d3739fabd",
        "f6be76a32d648d2e764993219412a6a6412c9967ae3c6983654def2a84a4ad42",
        "13ea78302f343cc6b3860e10e84d30bef3fc543de3bd6a79b61e3ab8c17efaa2",
        "b606b5ea450e818ff743aa51e41a64bb197c31df2cdd398ef3a3270d53460bf9",
    ]
);

compatibility_test!(
    mlkem1024_preserves_pre_hardening_outputs,
    ml_kem::MlKem1024,
    [
        "918273fc952acd5610f15806ed091a5e886fb1fc20edbceaa11513213c50295a",
        "db52b4feda4971631faa739c08eaa1ccb08bf613b3baa88c33d70d7862e1997e",
        "2cb6884ea51df3216214c1f0915091560ffdcc9cf75fb8fe963416d9ddeccc8f",
        "c6ea8d85fec23358ad979122883ec8a1fcb97ffb9d942b93c3b60f8032495462",
        "9e6b236bebe9e611bd40a692ff607307fcfe8677a1102b522c217cafd610c02e",
    ]
);
