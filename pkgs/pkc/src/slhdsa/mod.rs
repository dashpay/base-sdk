//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA-SHA2-192s (FIPS 205) signatures.

mod public_bytes;
mod secret_bytes;

pub use public_bytes::{SlhDsaPkBytes, SLHDSA_PK_LEN};
pub use secret_bytes::{SlhDsaSkBytes, SLHDSA_SK_LEN};

cfg_if::cfg_if! {
  if #[cfg(feature = "slhdsa")] {
    #[doc(hidden)]
    mod assertions;
    mod public_ops;
    mod secret_ops;

    pub use public_ops::SlhDsaPublicKey;
    pub use secret_ops::SlhDsaSecretKey;
  }
}
