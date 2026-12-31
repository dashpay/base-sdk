//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The C exports `dashpay/pkc/bls12.h` declares, under the contracts it
//! documents.

use crate::bls::batch::total_len;
use crate::bls::id::ShareId;
use crate::bls12::public::PublicKey;
use crate::bls12::secret::SecretKey;
use crate::bls12::signature::Signature;
use crate::status::code;

use dash_ffi_meta::memops::{array, emit, emit_all, many, messages, one, wipe};
use dash_pkc::rng::RngOs;

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sk_from_bytes(
  scheme: i32,
  bytes: *const u8,
  mod_order: bool,
  out: *mut SecretKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `bytes` and `out`.
  code((|| unsafe {
    emit(out, SecretKey::from_bytes(scheme, array(bytes)?, mod_order)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sk_from_seed(
  scheme: i32,
  seed: *const u8,
  len: usize,
  out: *mut SecretKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `seed` and `out`.
  code((|| unsafe {
    emit(out, SecretKey::from_seed(scheme, many(seed, len)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sk_wipe(sk: *mut SecretKey) {
  // SAFETY: the caller's guarantee for `sk`, whose key may be unset.
  unsafe { wipe(sk) };
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sk_to_pk(sk: *const SecretKey, out: *mut PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `sk` and `out`.
  code((|| unsafe { emit(out, one(sk)?.to_pk()?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sk_aggregate(sks: *const SecretKey, n: usize, out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantees for `sks` and `out`.
  code((|| unsafe { emit(out, SecretKey::aggregate(many(sks, n)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sk_share(
  sks: *const SecretKey,
  n: usize,
  id: *const ShareId,
  out: *mut SecretKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `sks`, `id` and `out`.
  code((|| unsafe { emit(out, SecretKey::share(many(sks, n)?, one(id)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sk_recover(
  sks: *const SecretKey,
  ids: *const ShareId,
  n: usize,
  out: *mut SecretKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `sks`, `ids` and `out`.
  code((|| unsafe {
    emit(out, SecretKey::recover(many(sks, n)?, many(ids, n)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_pk_from_bytes(scheme: i32, bytes: *const u8, out: *mut PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `bytes` and `out`.
  code((|| unsafe { emit(out, PublicKey::from_bytes(scheme, array(bytes)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_pk_aggregate(pks: *const PublicKey, n: usize, out: *mut PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `pks` and `out`.
  code((|| unsafe { emit(out, PublicKey::aggregate(many(pks, n)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_pk_share(
  pks: *const PublicKey,
  n: usize,
  id: *const ShareId,
  out: *mut PublicKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `pks`, `id` and `out`.
  code((|| unsafe { emit(out, PublicKey::share(many(pks, n)?, one(id)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_pk_recover(
  pks: *const PublicKey,
  ids: *const ShareId,
  n: usize,
  out: *mut PublicKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `pks`, `ids` and `out`.
  code((|| unsafe {
    emit(out, PublicKey::recover(many(pks, n)?, many(ids, n)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sig_from_bytes(scheme: i32, bytes: *const u8, out: *mut Signature) -> i32 {
  // SAFETY: the caller's guarantees for `bytes` and `out`.
  code((|| unsafe { emit(out, Signature::from_bytes(scheme, array(bytes)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sig_aggregate(sigs: *const Signature, n: usize, out: *mut Signature) -> i32 {
  // SAFETY: the caller's guarantees for `sigs` and `out`.
  code((|| unsafe { emit(out, Signature::aggregate(many(sigs, n)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sig_share(
  sigs: *const Signature,
  n: usize,
  id: *const ShareId,
  out: *mut Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `sigs`, `id` and `out`.
  code((|| unsafe { emit(out, Signature::share(many(sigs, n)?, one(id)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sig_recover(
  sigs: *const Signature,
  ids: *const ShareId,
  n: usize,
  out: *mut Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `sigs`, `ids` and `out`.
  code((|| unsafe {
    emit(out, Signature::recover(many(sigs, n)?, many(ids, n)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sign(
  sk: *const SecretKey,
  msg: *const u8,
  len: usize,
  out: *mut Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `msg` and `out`.
  code((|| unsafe { emit(out, one(sk)?.sign(many(msg, len)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sign_as(
  sk: *const SecretKey,
  msg: *const u8,
  len: usize,
  out: *mut Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `msg` and `out`.
  code((|| unsafe { emit(out, one(sk)?.sign_as(many(msg, len)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_verify(
  pk: *const PublicKey,
  msg: *const u8,
  len: usize,
  sig: *const Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `pk`, `msg` and `sig`.
  code((|| unsafe { one(pk)?.verify(many(msg, len)?, one(sig)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_verify_as(
  pk: *const PublicKey,
  msg: *const u8,
  len: usize,
  sig: *const Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `pk`, `msg` and `sig`.
  code((|| unsafe { one(pk)?.verify_as(many(msg, len)?, one(sig)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_verify_aggregate(
  pks: *const PublicKey,
  n: usize,
  msgs: *const u8,
  msg_lens: *const usize,
  sig: *const Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `pks`, `msgs`, `msg_lens` and `sig`.
  code((|| unsafe {
    one(sig)?.verify_aggregate(many(pks, n)?, &messages(msgs, msg_lens, n)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_verify_aggregate_as(
  pks: *const PublicKey,
  n: usize,
  msgs: *const u8,
  msg_lens: *const usize,
  sig: *const Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `pks`, `msgs`, `msg_lens` and `sig`.
  code((|| unsafe {
    one(sig)?.verify_aggregate_as(many(pks, n)?, &messages(msgs, msg_lens, n)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_sig_verify_batch_digests(
  pks: *const PublicKey,
  digests: *const u8,
  sigs: *const Signature,
  n: usize,
  statuses: *mut i32,
) -> i32 {
  // SAFETY: the caller's guarantees for `pks`, `digests`, `sigs` and
  // `statuses`.
  code((|| unsafe {
    let digests = many(digests.cast::<[u8; 32]>(), n)?;
    let verified = Signature::verify_batch_digests(many(pks, n)?, digests, many(sigs, n)?, &mut RngOs)?;
    emit_all(statuses, &verified)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls12_pk_verify_batch_shares(
  id: *const ShareId,
  master_pks: *const PublicKey,
  master_lens: *const usize,
  shares: *const SecretKey,
  n: usize,
  statuses: *mut i32,
) -> i32 {
  // SAFETY: the caller's guarantees for `id`, `master_pks`, `master_lens`,
  // `shares` and `statuses`.
  code((|| unsafe {
    let lens = many(master_lens, n)?;
    let master_pks = many(master_pks, total_len(lens)?)?;
    emit_all(
      statuses,
      &PublicKey::verify_batch_shares(one(id)?, master_pks, lens, many(shares, n)?, &mut RngOs)?,
    )
  })())
}
