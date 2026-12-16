//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Operations that draw from the operating system's random source, which
//! wasm32-unknown-unknown lacks.

use crate::bls::id::ShareId;
use crate::bls24::secret::SecretKey;
use crate::prelude::*;
use crate::status::{code, Status};

use dash_ffi_meta::memops::{emit, emit_all, many, one};
use dash_pkc::bls24::Bls24SecretKey;
use getrandom::SysRng;
use rand_core::{CryptoRng, UnwrapErr};
use zeroize::Zeroizing;

impl SecretKey {
  /// Generates a key from `rng`.
  pub(crate) fn generate(rng: &mut impl CryptoRng) -> Self {
    Self::new(&Bls24SecretKey::generate(rng))
  }

  /// Splits the key into one share per id in `ids`, any `threshold` of which
  /// recover it, drawing the polynomial from `rng`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24SecretKey::split`] does, or as the parser does.
  pub(crate) fn split(&self, threshold: usize, ids: &[ShareId], rng: &mut impl CryptoRng) -> Result<Vec<Self>, Status> {
    let ids: Vec<_> = ids.iter().map(ShareId::to_pkc).collect();
    let shares = self.parse()?.split(threshold, &ids, rng)?;
    Ok(shares.into_iter().map(|share| Self::new(share.secret_key())).collect())
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_generate(out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantee for `out`.
  code(unsafe { emit(out, SecretKey::generate(&mut UnwrapErr(SysRng))) })
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_split(
  sk: *const SecretKey,
  threshold: usize,
  ids: *const ShareId,
  n: usize,
  out: *mut SecretKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `ids` and `out`.
  code((|| unsafe {
    let shares = Zeroizing::new(one(sk)?.split(threshold, many(ids, n)?, &mut UnwrapErr(SysRng))?);
    emit_all(out, &shares)
  })())
}
