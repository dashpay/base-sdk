//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Operations that draw from the operating system's random source, which
//! wasm32-unknown-unknown lacks.

use crate::bls::id::ShareId;
use crate::bls::scheme::parse_all;
use crate::bls24::public::PublicKey;
use crate::bls24::secret::SecretKey;
use crate::prelude::*;
use crate::status::{code, Status};

use dash_ffi_meta::memops::{emit, emit_all, many, messages, one};
use dash_ffi_meta::FfiInvalidInput;
use dash_pkc::bls24::{Bls24PublicKey, Bls24SecretKey};
use dash_pkc::dh::{Bls24EsEnvelope, Bls24EsMultiEnvelope, BLS24_MAX_MULTI_RECIPIENTS};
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

impl PublicKey {
  /// Encrypts `plaintext` to the key under an ephemeral key from `rng`,
  /// authenticating `aad` alongside it.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::encrypt_es_aes256gcm_hkdfsha256`] does, or as
  /// the parser does.
  pub(crate) fn encrypt_es_aes256gcm_hkdfsha256(
    &self,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut impl CryptoRng,
  ) -> Result<Bls24EsEnvelope, Status> {
    Ok(self.parse()?.encrypt_es_aes256gcm_hkdfsha256(plaintext, aad, rng)?)
  }

  /// Encrypts one plaintext per key in `recipients` under one ephemeral key
  /// from `rng`, authenticating `aad` alongside each.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256`] does,
  /// or as the parser does.
  pub(crate) fn encrypt_multi_es_aes256gcm_hkdfsha256(
    recipients: &[Self],
    plaintexts: &[&[u8]],
    aad: &[u8],
    rng: &mut impl CryptoRng,
  ) -> Result<Bls24EsMultiEnvelope, Status> {
    if plaintexts.len() != recipients.len() {
      return Err(Status::CountMismatch);
    }
    if recipients.len() > BLS24_MAX_MULTI_RECIPIENTS {
      return Err(Status::IndexTooLarge);
    }
    let keys = parse_all(recipients, Self::parse)?;
    let refs: Vec<_> = keys.iter().collect();
    Ok(Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(
      &refs, plaintexts, aad, rng,
    )?)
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

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256(
  pk: *const PublicKey,
  pt: *const u8,
  len: usize,
  aad: *const u8,
  aad_len: usize,
  eph_out: *mut PublicKey,
  ct_out: *mut u8,
) -> i32 {
  // SAFETY: the caller's guarantees for `pk`, `pt`, `aad`, `eph_out` and
  // `ct_out`.
  code((|| unsafe {
    let envelope =
      one(pk)?.encrypt_es_aes256gcm_hkdfsha256(many(pt, len)?, many(aad, aad_len)?, &mut UnwrapErr(SysRng))?;
    emit_envelope(eph_out, ct_out, envelope.ephemeral_pk(), envelope.ciphertext())
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_encrypt_multi_es_aes256gcm_hkdfsha256(
  recipients: *const PublicKey,
  n_recipients: usize,
  pts: *const u8,
  pt_lens: *const usize,
  n_pts: usize,
  aad: *const u8,
  aad_len: usize,
  eph_out: *mut PublicKey,
  cts_out: *mut u8,
) -> i32 {
  // SAFETY: the caller's guarantees for `recipients`, `pts`, `pt_lens`,
  // `aad`, `eph_out` and `cts_out`.
  code((|| unsafe {
    let multi = PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(
      many(recipients, n_recipients)?,
      &messages(pts, pt_lens, n_pts)?,
      many(aad, aad_len)?,
      &mut UnwrapErr(SysRng),
    )?;
    emit_envelope(eph_out, cts_out, multi.ephemeral_pk(), &multi.ciphertexts().concat())
  })())
}

/// Writes an envelope's ephemeral key `eph` and its ciphertexts `cts`, laid
/// end to end, or neither.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `eph_out` is null, or `cts_out` is null for
/// nonempty `cts`.
///
/// # Safety
///
/// Unless null, `eph_out` points to a writable, aligned key and `cts_out` to
/// `cts.len()` writable bytes.
unsafe fn emit_envelope(
  eph_out: *mut PublicKey,
  cts_out: *mut u8,
  eph: &Bls24PublicKey,
  cts: &[u8],
) -> Result<(), Status> {
  if eph_out.is_null() || (cts_out.is_null() && !cts.is_empty()) {
    return Err(FfiInvalidInput.into());
  }
  // SAFETY: the caller's guarantees for `eph_out` and `cts_out`.
  unsafe {
    emit::<_, Status>(eph_out, PublicKey::new(eph))?;
    emit_all(cts_out, cts)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::emit_envelope;
  use crate::bls24::public::PublicKey;
  use crate::prelude::*;
  use crate::status::Status;

  use dash_pkc::bls24::Bls24SecretKey;
  use dash_pkc::dh::BLS24_MAX_MULTI_RECIPIENTS;
  use getrandom::SysRng;
  use rand_core::UnwrapErr;
  use rstest::rstest;

  use core::ptr;

  #[rstest]
  fn emit_envelope_writes_neither_output_on_a_null_one() {
    let eph = Bls24SecretKey::from_ikm(&[7; 32]).unwrap().public_key();
    let sentinel = PublicKey::new(&Bls24SecretKey::from_ikm(&[9; 32]).unwrap().public_key());
    let mut eph_out = sentinel.clone();
    let mut cts_out = [0xa5u8; 4];
    // SAFETY: each output is null or a writable, aligned slot of its size.
    unsafe {
      let null_cts = emit_envelope(&mut eph_out, ptr::null_mut(), &eph, &[1, 2, 3, 4]);
      assert_eq!(null_cts, Err(Status::FfiInvalidInput));
      let null_eph = emit_envelope(ptr::null_mut(), cts_out.as_mut_ptr(), &eph, &[1, 2, 3, 4]);
      assert_eq!(null_eph, Err(Status::FfiInvalidInput));
    }
    assert_eq!(eph_out, sentinel);
    assert_eq!(cts_out, [0xa5; 4]);
  }

  #[rstest]
  #[case::differing_counts(1, Status::CountMismatch)]
  #[case::more_than_the_recipient_bound(BLS24_MAX_MULTI_RECIPIENTS + 1, Status::IndexTooLarge)]
  fn encrypt_multi_refuses(#[case] count: usize, #[case] status: Status) {
    let pk = PublicKey::new(&Bls24SecretKey::from_ikm(&[7; 32]).unwrap().public_key());
    let recipients = vec![pk; BLS24_MAX_MULTI_RECIPIENTS + 1];
    let plaintexts = vec![[0u8; 0].as_slice(); count];
    let rng = &mut UnwrapErr(SysRng);
    let multi = PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(&recipients, &plaintexts, &[], rng);
    assert_eq!(multi.err(), Some(status));
  }
}
