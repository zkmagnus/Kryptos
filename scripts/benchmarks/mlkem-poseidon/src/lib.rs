//! Isolated performance research, not an approved KEM or production primitive.
//!
//! The lattice arithmetic and samplers are compiled verbatim from the vendored
//! ml-kem sources. Only their symmetric-function module is substituted here.
//! This package is a separate workspace; production dependencies are untouched.
#![allow(dead_code, non_snake_case)]

#[path = "../../../../vendor/registry/ml-kem/src/algebra.rs"]
#[allow(unstable_name_collisions)]
mod algebra;
#[path = "../../../../vendor/registry/ml-kem/src/compress.rs"]
#[allow(unstable_name_collisions)]
mod compress;
#[path = "../../../../vendor/registry/ml-kem/src/encode.rs"]
#[allow(unstable_name_collisions)]
mod encode;
#[path = "../../../../vendor/registry/ml-kem/src/param.rs"]
mod param;
#[path = "../../../../vendor/registry/ml-kem/src/pke.rs"]
mod pke;
#[path = "../../../../vendor/registry/ml-kem/src/util.rs"]
mod util;

pub mod cbd_circuit;
pub mod crypto;
pub mod encoding_circuit;
pub mod expansion;
pub mod keygen_chain;
pub mod keygen_proofs;
pub mod lattice_proofs;
pub mod matvec_circuit;
pub mod native;
pub mod ntt_circuit;
pub mod sample_ntt;
pub mod sample_ntt_circuit;
pub mod shake_baseline;

pub use native::{keygen, pke_roundtrip, Backend, Diagnostics, KeygenOutput};

use hybrid_array::typenum::{U10, U11, U2, U3, U4, U5};

#[derive(Clone, Debug, Default, PartialEq)]
struct MlKem512Params;

impl param::ParameterSet for MlKem512Params {
    type K = U2;
    type Eta1 = U3;
    type Eta2 = U2;
    type Du = U10;
    type Dv = U4;
}

#[derive(Clone, Debug, Default, PartialEq)]
struct MlKem768Params;

impl param::ParameterSet for MlKem768Params {
    type K = U3;
    type Eta1 = U2;
    type Eta2 = U2;
    type Du = U10;
    type Dv = U4;
}

#[derive(Clone, Debug, Default, PartialEq)]
struct MlKem1024Params;

impl param::ParameterSet for MlKem1024Params {
    type K = U4;
    type Eta1 = U2;
    type Eta2 = U2;
    type Du = U11;
    type Dv = U5;
}
