//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The C exports `dashpay/pkc/bls24.h` declares, under its contracts.

use crate::bls24::public::PublicKey;
use crate::bls24::secret::SecretKey;
use crate::bls24::signature::Signature;
use crate::status::code;

use dash_ffi_meta::memops::{array, emit, many, one};
use zeroize::Zeroize;

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_from_bytes(bytes: *const u8, out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantees for `bytes` and `out`.
  code((|| unsafe { emit(out, SecretKey::from_bytes(array(bytes)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_from_ikm(ikm: *const u8, len: usize, out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantees for `ikm` and `out`.
  code((|| unsafe { emit(out, SecretKey::from_ikm(many(ikm, len)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_zeroize(sk: *mut SecretKey) {
  // SAFETY: the caller's guarantee for `sk`.
  if let Some(sk) = unsafe { sk.as_mut() } {
    sk.zeroize();
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_public_key(sk: *const SecretKey, out: *mut PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `sk` and `out`.
  code((|| unsafe { emit(out, one(sk)?.public_key()?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_verify_pubkey(sk: *const SecretKey, pk: *const PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `sk` and `pk`.
  code((|| unsafe { one(sk)?.verify_pubkey(one(pk)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_from_bytes(bytes: *const u8, out: *mut PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `bytes` and `out`.
  code((|| unsafe { emit(out, PublicKey::from_bytes(array(bytes)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_from_bytes(bytes: *const u8, out: *mut Signature) -> i32 {
  // SAFETY: the caller's guarantees for `bytes` and `out`.
  code((|| unsafe { emit(out, Signature::from_bytes(array(bytes)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_sign_digest(
  sk: *const SecretKey,
  digest: *const u8,
  out: *mut Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `digest` and `out`.
  code((|| unsafe { emit(out, one(sk)?.sign_digest(array(digest)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_sign_message(
  sk: *const SecretKey,
  msg: *const u8,
  len: usize,
  out: *mut Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `msg` and `out`.
  code((|| unsafe { emit(out, one(sk)?.sign_message(many(msg, len)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_prove_possession(sk: *const SecretKey, out: *mut Signature) -> i32 {
  // SAFETY: the caller's guarantees for `sk` and `out`.
  code((|| unsafe { emit(out, one(sk)?.prove_possession()?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_verify_digest(
  pk: *const PublicKey,
  digest: *const u8,
  sig: *const Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `pk`, `digest` and `sig`.
  code((|| unsafe { one(pk)?.verify_digest(array(digest)?, one(sig)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_verify_message(
  pk: *const PublicKey,
  msg: *const u8,
  len: usize,
  sig: *const Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `pk`, `msg` and `sig`.
  code((|| unsafe { one(pk)?.verify_message(many(msg, len)?, one(sig)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_verify_possession(pk: *const PublicKey, pop: *const Signature) -> i32 {
  // SAFETY: the caller's guarantees for `pk` and `pop`.
  code((|| unsafe { one(pk)?.verify_possession(one(pop)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_add_tweak(
  sk: *const SecretKey,
  tweak: *const u8,
  out: *mut SecretKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `tweak` and `out`.
  code((|| unsafe { emit(out, one(sk)?.add_tweak(array(tweak)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_mul_tweak(
  sk: *const SecretKey,
  tweak: *const u8,
  out: *mut SecretKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `tweak` and `out`.
  code((|| unsafe { emit(out, one(sk)?.mul_tweak(array(tweak)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_negate(sk: *const SecretKey, out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantees for `sk` and `out`.
  code((|| unsafe { emit(out, one(sk)?.negate()?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_add_tweak(
  pk: *const PublicKey,
  tweak: *const u8,
  out: *mut PublicKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `pk`, `tweak` and `out`.
  code((|| unsafe { emit(out, one(pk)?.add_tweak(array(tweak)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_mul_tweak(
  pk: *const PublicKey,
  tweak: *const u8,
  out: *mut PublicKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `pk`, `tweak` and `out`.
  code((|| unsafe { emit(out, one(pk)?.mul_tweak(array(tweak)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_negate(pk: *const PublicKey, out: *mut PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `pk` and `out`.
  code((|| unsafe { emit(out, one(pk)?.negate()?) })())
}
