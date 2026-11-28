// -*- mode: rust; -*-
//
// This file is part of reddsa.
// Copyright (c) 2019-2021 Zcash Foundation
// See LICENSE for licensing information.
//
// Authors:
// - Deirdre Connolly <deirdre@zfnd.org>
// - Henry de Valence <hdevalence@hdevalence.ca>

use core::{
    convert::{TryFrom, TryInto},
    fmt,
    marker::PhantomData,
};

use crate::{
    private::SealedScalar, Error, Randomizer, SigType, Signature, SpendAuth, VerificationKey,
};

use group::{ff::PrimeField, GroupEncoding};
use rand_core::{CryptoRng, RngCore};
#[cfg(feature = "zeroize")]
use zeroize::{Zeroize, ZeroizeOnDrop};

struct SecretScalar<T: SigType>(T::Scalar);

#[cfg(feature = "zeroize")]
impl<T: SigType> Zeroize for SecretScalar<T> {
    fn zeroize(&mut self) {
        // SAFETY: `self.0` is an initialized, aligned scalar value.
        unsafe { core::ptr::write_volatile(&mut self.0, T::Scalar::default()) };
    }
}

#[cfg(feature = "zeroize")]
impl<T: SigType> Drop for SecretScalar<T> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(feature = "zeroize")]
impl<T: SigType> ZeroizeOnDrop for SecretScalar<T> {}

/// A RedDSA signing key.
pub struct SigningKey<T: SigType> {
    sk: SecretScalar<T>,
    pk: VerificationKey<T>,
}

#[cfg(feature = "zeroize")]
impl<T: SigType> ZeroizeOnDrop for SigningKey<T> {}

impl<T: SigType> fmt::Debug for SigningKey<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("sk", &"<redacted>")
            .field("pk", &self.pk)
            .finish()
    }
}

impl<T: SigType> From<&SigningKey<T>> for VerificationKey<T> {
    fn from(sk: &SigningKey<T>) -> VerificationKey<T> {
        sk.pk
    }
}

impl<T: SigType> From<SigningKey<T>> for [u8; 32] {
    fn from(sk: SigningKey<T>) -> [u8; 32] {
        let mut repr = sk.sk.0.to_repr();
        let bytes = repr.as_ref().try_into().unwrap();
        #[cfg(feature = "zeroize")]
        repr.as_mut().zeroize();
        bytes
    }
}

impl<T: SigType> TryFrom<[u8; 32]> for SigningKey<T> {
    type Error = Error;

    #[allow(unused_mut)]
    fn try_from(mut bytes: [u8; 32]) -> Result<Self, Self::Error> {
        // XXX-jubjub: this should not use CtOption
        let mut repr = <T::Scalar as PrimeField>::Repr::default();
        repr.as_mut().copy_from_slice(&bytes);
        #[cfg(feature = "zeroize")]
        bytes.zeroize();
        let maybe_sk = T::Scalar::from_repr(repr);
        #[cfg(feature = "zeroize")]
        repr.as_mut().zeroize();
        if maybe_sk.is_some().into() {
            let sk = SecretScalar(maybe_sk.unwrap());
            let pk = VerificationKey::from(&sk.0);
            Ok(SigningKey { sk, pk })
        } else {
            Err(Error::MalformedSigningKey)
        }
    }
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
struct SerdeHelper([u8; 32]);

impl<T: SigType> TryFrom<SerdeHelper> for SigningKey<T> {
    type Error = Error;

    fn try_from(mut helper: SerdeHelper) -> Result<Self, Self::Error> {
        core::mem::replace(&mut helper.0, [0; 32]).try_into()
    }
}

#[cfg(feature = "zeroize")]
impl Drop for SerdeHelper {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(feature = "serde")]
impl<T: SigType> serde::Serialize for SigningKey<T> {
    #[allow(unused_mut)]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut repr = self.sk.0.to_repr();
        let mut bytes: [u8; 32] = repr.as_ref().try_into().unwrap();
        #[cfg(feature = "zeroize")]
        repr.as_mut().zeroize();
        let helper = SerdeHelper(bytes);
        #[cfg(feature = "zeroize")]
        bytes.zeroize();
        serde::Serialize::serialize(&helper, serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de, T: SigType> serde::Deserialize<'de> for SigningKey<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let helper = <SerdeHelper as serde::Deserialize>::deserialize(deserializer)?;
        helper.try_into().map_err(serde::de::Error::custom)
    }
}

impl<T: SpendAuth> SigningKey<T> {
    /// Randomize this public key with the given `randomizer`.
    pub fn randomize(&self, randomizer: &Randomizer<T>) -> SigningKey<T> {
        let sk = SecretScalar(self.sk.0 + randomizer);
        let pk = VerificationKey::from(&sk.0);
        SigningKey { sk, pk }
    }
}

impl<T: SigType> SigningKey<T> {
    /// Generate a new signing key.
    pub fn new<R: RngCore + CryptoRng>(mut rng: R) -> SigningKey<T> {
        let sk = {
            let mut bytes = [0; 64];
            rng.fill_bytes(&mut bytes);
            let sk = SecretScalar(T::Scalar::from_bytes_wide(&bytes));
            #[cfg(feature = "zeroize")]
            bytes.zeroize();
            sk
        };
        let pk = VerificationKey::from(&sk.0);
        SigningKey { sk, pk }
    }

    /// Create a signature of type `T` on `msg` using this `SigningKey`.
    // Similar to signature::Signer but without boxed errors.
    pub fn sign<R: RngCore + CryptoRng>(&self, mut rng: R, msg: &[u8]) -> Signature<T> {
        use crate::HStar;

        // Choose a byte sequence uniformly at random of length
        // (\ell_H + 128)/8 bytes.  For RedJubjub and RedPallas this is
        // (512 + 128)/8 = 80.
        let mut random_bytes = [0; 80];
        rng.fill_bytes(&mut random_bytes);

        let nonce: SecretScalar<T> = SecretScalar(
            HStar::<T>::default()
            .update(&random_bytes[..])
            .update(&self.pk.bytes.bytes[..]) // XXX ugly
            .update(msg)
            .finalize(),
        );
        #[cfg(feature = "zeroize")]
        random_bytes.zeroize();

        let r: T::Point = T::basepoint() * nonce.0;
        let r_bytes: [u8; 32] = r.to_bytes().as_ref().try_into().unwrap();

        let c = HStar::<T>::default()
            .update(&r_bytes[..])
            .update(&self.pk.bytes.bytes[..]) // XXX ugly
            .update(msg)
            .finalize();

        let product: SecretScalar<T> = SecretScalar(c * self.sk.0);
        let s: T::Scalar = nonce.0 + product.0;
        let s_bytes = s.to_repr().as_ref().try_into().unwrap();

        Signature {
            r_bytes,
            s_bytes,
            _marker: PhantomData,
        }
    }
}
