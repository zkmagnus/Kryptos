//! Native key-generation comparisons using the identical lattice implementation.

use std::cell::RefCell;

use serde::Serialize;

use crate::{crypto, pke, util::B32, MlKem768Params};

/// Symmetric-function choices for this keygen-only experiment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// Unmodified SHA3-512 G, SHAKE128 XOF, and SHAKE256 PRF.
    #[default]
    Standard,
    /// Replace XOF and PRF with the specified counter expansion; retain G.
    PoseidonExpand,
    /// Same bytes as `PoseidonExpand`, reusing the seed-dependent hash prefix.
    PoseidonExpandSharedPrefix,
    /// Also replace the key-generation seed expansion G.
    PoseidonKeygen,
    /// Same bytes as `PoseidonKeygen`, reusing the seed-dependent hash prefix.
    PoseidonKeygenSharedPrefix,
}

impl Backend {
    pub(crate) fn uses_poseidon_keygen(self) -> bool {
        matches!(
            self,
            Self::PoseidonKeygen | Self::PoseidonKeygenSharedPrefix
        )
    }

    pub(crate) fn uses_shared_prefix(self) -> bool {
        matches!(
            self,
            Self::PoseidonExpandSharedPrefix | Self::PoseidonKeygenSharedPrefix
        )
    }
}

/// Exact function-call counters; timings must be collected separately.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Diagnostics {
    pub g_calls: usize,
    pub xof_calls: usize,
    pub prf_calls: usize,
    pub poseidon_blocks: usize,
    pub g_bytes: usize,
    pub xof_bytes: usize,
    pub prf_bytes: usize,
    /// Requested bytes including the unchanged sampler's 96-byte buffering.
    pub xof_bytes_per_stream: Vec<usize>,
}

#[derive(Default)]
pub(crate) struct Context {
    pub backend: Backend,
    pub diagnostics: Diagnostics,
    pub seeds: Option<([u8; 32], [u8; 32])>,
}

thread_local! {
    pub(crate) static CONTEXT: RefCell<Context> = RefCell::new(Context::default());
}

struct RestoreContext(Option<Context>);

impl Drop for RestoreContext {
    fn drop(&mut self) {
        if let Some(previous) = self.0.take() {
            CONTEXT.with(|current| {
                current.replace(previous);
            });
        }
    }
}

/// Run one bounded experiment with thread-local, panic-safe backend selection.
pub(crate) fn with_backend<T>(backend: Backend, f: impl FnOnce() -> T) -> (T, Diagnostics) {
    let previous = CONTEXT.with(|current| {
        current.replace(Context {
            backend,
            ..Context::default()
        })
    });
    let restore = RestoreContext(Some(previous));
    let result = f();
    let diagnostics = CONTEXT.with(|current| current.borrow().diagnostics.clone());
    drop(restore);
    (result, diagnostics)
}

/// Public deterministic output for synthetic benchmark seeds only.
#[derive(Clone, Debug, Serialize)]
pub struct KeygenOutput {
    pub ek: Vec<u8>,
    pub dk_pke: Vec<u8>,
    pub rho: [u8; 32],
    pub sigma: [u8; 32],
    pub diagnostics: Diagnostics,
}

/// Execute K-PKE.KeyGen for ML-KEM-768 parameters using the chosen expansion.
///
/// This computes `(s_hat, t_hat || rho)`, not the full decapsulation-key wrapper.
/// Neither H nor J is changed or implemented by this research interface.
pub fn keygen(backend: Backend, d: [u8; 32]) -> KeygenOutput {
    let ((dk_pke, ek, rho, sigma), diagnostics) = with_backend(backend, || {
        let (dk, ek) = pke::DecryptionKey::<MlKem768Params>::generate(&B32::from(d));
        let (rho, sigma) = CONTEXT.with(|context| {
            context
                .borrow()
                .seeds
                .expect("K-PKE key generation invokes G exactly once")
        });
        (dk.as_bytes().to_vec(), ek.as_bytes().to_vec(), rho, sigma)
    });
    KeygenOutput {
        ek,
        dk_pke,
        rho,
        sigma,
        diagnostics,
    }
}

/// Functional K-PKE roundtrip under one candidate, not a CCA-security test.
pub fn pke_roundtrip(
    backend: Backend,
    d: [u8; 32],
    message: [u8; 32],
    randomness: [u8; 32],
) -> bool {
    with_backend(backend, || {
        let (dk, ek) = pke::DecryptionKey::<MlKem768Params>::generate(&B32::from(d));
        let ciphertext = ek.encrypt(&B32::from(message), &B32::from(randomness));
        dk.decrypt(&ciphertext).as_slice() == message
    })
    .0
}

/// Check the unchanged PKE encryption against a standard ACVP encapsulation.
///
/// G and H retain their standard meanings here; useful for an independent pin.
pub fn standard_pke_encrypt(ek: &[u8], message: [u8; 32]) -> Option<Vec<u8>> {
    let encoded = crate::param::EncodedEncryptionKey::<MlKem768Params>::try_from(ek).ok()?;
    Some(
        with_backend(Backend::Standard, || {
            use sha3::{Digest, Sha3_256, Sha3_512};
            let h = Sha3_256::digest(ek);
            let mut g = Sha3_512::new();
            g.update(message);
            g.update(h);
            let expanded = g.finalize();
            let coins = B32::try_from(&expanded[32..]).expect("G returns two 32-byte halves");
            let ek = pke::EncryptionKey::<MlKem768Params>::from_bytes(&encoded);
            ek.encrypt(&B32::from(message), &coins).to_vec()
        })
        .0,
    )
}

/// Observe the mode outside any experiment; regression tests check restoration.
pub fn current_backend() -> Backend {
    CONTEXT.with(|context| context.borrow().backend)
}

/// Expand one standard or candidate PRF invocation, for circuit comparison.
pub fn prf_bytes(backend: Backend, seed: [u8; 32], nonce: u8) -> Vec<u8> {
    with_backend(backend, || {
        crypto::PRF::<hybrid_array::typenum::U2>(&B32::from(seed), nonce).to_vec()
    })
    .0
}
