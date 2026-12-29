//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Public-key cryptography for Dash.

#![no_std]
#![cfg_attr(
  any(cpubits = "32", target_pointer_width = "32"),
  allow(
    long_running_const_eval,
    reason = "32-bit limbs make the curve constants slow to evaluate"
  )
)]

extern crate alloc;
extern crate self as dash_pkc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(all(
  not(any(doc, feature = "portable")),
  feature = "bls12",
  target_arch = "x86_64",
  not(all(
    target_feature = "adx",
    target_feature = "aes",
    target_feature = "avx",
    target_feature = "avx2",
    target_feature = "bmi1",
    target_feature = "bmi2",
    target_feature = "f16c",
    target_feature = "fma",
    target_feature = "lzcnt",
    target_feature = "movbe",
    target_feature = "xsave",
  ))
))]
compile_error!(concat!(
  "dash-pkc requires x86-64-v3, ADX and AES with `bls12`, build with ",
  "`-C target-cpu=x86-64-v3 -C target-feature=+adx,+aes` or enable `portable`",
));
#[cfg(all(
  not(any(doc, feature = "portable")),
  feature = "bls12",
  target_arch = "aarch64",
  not(all(target_feature = "neon", target_feature = "aes"))
))]
compile_error!(concat!(
  "dash-pkc requires NEON and AES with `bls12`, build with ",
  "`-C target-feature=+neon,+aes` or enable `portable`",
));

#[cfg(any(feature = "bls12", feature = "bls24", feature = "ecdsa", feature = "hke"))]
mod aes;
#[allow(unused_imports, reason = "ergonomic shim, exports may be unused")]
mod prelude;
#[cfg(any(feature = "bls12", feature = "bls24", feature = "hke"))]
mod sealed {
  /// Sealing marker for traits only this crate implements.
  pub trait Sealed {}
}
/// Emits the test fixtures that reach crate internals.
#[cfg(all(
  test,
  any(
    feature = "bls12",
    feature = "bls24",
    feature = "ecdsa",
    feature = "eddsa",
    feature = "mldsa",
    feature = "mlkem",
    feature = "slhdsa"
  )
))]
macro_rules! lib_only {
  ($($item:item)*) => { $($item)* };
}
#[cfg(test)]
#[cfg_attr(
  any(feature = "ecdsa", feature = "eddsa", feature = "mldsa"),
  expect(clippy::unwrap_used, reason = "test code")
)]
#[allow(dead_code, reason = "usage dependent on build flags")]
mod tests;

pub mod bls;
pub mod bls12;
pub mod bls24;
pub mod dh;
pub mod ecdsa;
pub mod eddsa;
pub mod hke;
pub mod mldsa;
pub mod mlkem;
#[cfg(feature = "rng")]
pub mod rng;
pub mod slhdsa;

#[doc(hidden)]
pub mod __deps {
  #[cfg(feature = "bls24")]
  pub use bells;
  #[cfg(feature = "bls12")]
  pub use blst;
  pub use dash_num;
  pub use dash_types;
  #[cfg(feature = "eddsa")]
  pub use ed25519_dalek;
  #[cfg(any(feature = "bls12", feature = "bls24"))]
  pub use ff;
  #[cfg(feature = "bls12")]
  pub use group;
  #[cfg(feature = "slhdsa")]
  pub use hybrid_array;
  #[cfg(feature = "mldsa")]
  pub use ml_dsa;
  #[cfg(feature = "mlkem")]
  pub use ml_kem;
  #[cfg(feature = "rng")]
  pub use rand_core;
  #[cfg(feature = "ecdsa")]
  pub use secp256k1;
  #[cfg(feature = "slhdsa")]
  pub use slh_dsa;
  #[cfg(feature = "bls12")]
  pub use subtle;
  pub use zeroize;
}

#[cfg(feature = "codec")]
#[doc(hidden)]
pub mod __private {
  pub use crate::ecdsa::EcdsaPkHash as __EcdsaPkHash;
  pub use crate::eddsa::EddsaPkHash as __EddsaPkHash;
}
