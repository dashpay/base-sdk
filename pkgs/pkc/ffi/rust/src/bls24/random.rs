//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Operations that draw from the operating system's random source, which
//! wasm32-unknown-unknown lacks.

use crate::bls24::secret::SecretKey;
use crate::status::code;

use dash_ffi_meta::memops::emit;
use dash_pkc::bls24::Bls24SecretKey;
use getrandom::SysRng;
use rand_core::{CryptoRng, UnwrapErr};

impl SecretKey {
  /// Generates a key from `rng`.
  pub(crate) fn generate(rng: &mut impl CryptoRng) -> Self {
    Self::new(&Bls24SecretKey::generate(rng))
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_generate(out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantee for `out`.
  code(unsafe { emit(out, SecretKey::generate(&mut UnwrapErr(SysRng))) })
}
