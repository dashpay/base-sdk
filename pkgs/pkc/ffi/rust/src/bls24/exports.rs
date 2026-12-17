//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The C exports `dashpay/pkc/bls24.h` declares, under its contracts.

use crate::bls::id::ShareId;
use crate::bls24::envelope::{envelope, multi_envelope};
use crate::bls24::public::PublicKey;
use crate::bls24::secret::SecretKey;
use crate::bls24::shared::Shared;
use crate::bls24::signature::Signature;
use crate::status::code;

use dash_ffi_meta::memops::{array, emit, emit_all, many, messages, one};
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

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_aggregate(sks: *const SecretKey, n: usize, out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantees for `sks` and `out`.
  code((|| unsafe { emit(out, SecretKey::aggregate(many(sks, n)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_aggregate(pks: *const PublicKey, n: usize, out: *mut PublicKey) -> i32 {
  // SAFETY: the caller's guarantees for `pks` and `out`.
  code((|| unsafe { emit(out, PublicKey::aggregate(many(pks, n)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_aggregate(sigs: *const Signature, n: usize, out: *mut Signature) -> i32 {
  // SAFETY: the caller's guarantees for `sigs` and `out`.
  code((|| unsafe { emit(out, Signature::aggregate(many(sigs, n)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_sub_insecure(
  sig: *const Signature,
  other: *const Signature,
  out: *mut Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `sig`, `other` and `out`.
  code((|| unsafe { emit(out, one(sig)?.sub_insecure(one(other)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_verify_aggregates_digests(
  sig: *const Signature,
  digests: *const u8,
  n_digests: usize,
  pks: *const PublicKey,
  n_pks: usize,
) -> i32 {
  // SAFETY: the caller's guarantees for `sig`, `digests` and `pks`.
  code((|| unsafe {
    one(sig)?.verify_aggregates_digests(many(digests.cast::<[u8; 32]>(), n_digests)?, many(pks, n_pks)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_verify_aggregates_messages(
  sig: *const Signature,
  msgs: *const u8,
  msg_lens: *const usize,
  n_msgs: usize,
  pks: *const PublicKey,
  n_pks: usize,
) -> i32 {
  // SAFETY: the caller's guarantees for `sig`, `msgs`, `msg_lens` and `pks`.
  code((|| unsafe {
    one(sig)?.verify_aggregates_messages(&messages(msgs, msg_lens, n_msgs)?, many(pks, n_pks)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_fast_verify_aggregates_digest(
  sig: *const Signature,
  digest: *const u8,
  pks: *const PublicKey,
  n_pks: usize,
) -> i32 {
  // SAFETY: the caller's guarantees for `sig`, `digest` and `pks`.
  code((|| unsafe {
    one(sig)?.fast_verify_aggregates_digest(array(digest)?, many(pks, n_pks)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_fast_verify_aggregates_message(
  sig: *const Signature,
  msg: *const u8,
  len: usize,
  pks: *const PublicKey,
  n_pks: usize,
) -> i32 {
  // SAFETY: the caller's guarantees for `sig`, `msg` and `pks`.
  code((|| unsafe {
    one(sig)?.fast_verify_aggregates_message(many(msg, len)?, many(pks, n_pks)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_derive_share(
  sks: *const SecretKey,
  n: usize,
  id: *const ShareId,
  out: *mut SecretKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `sks`, `id` and `out`.
  code((|| unsafe {
    emit(out, SecretKey::derive_share(many(sks, n)?, one(id)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_recover_shares(
  sks: *const SecretKey,
  ids: *const ShareId,
  n: usize,
  out: *mut SecretKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `sks`, `ids` and `out`.
  code((|| unsafe {
    emit(out, SecretKey::recover_shares(many(sks, n)?, many(ids, n)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_derive_share(
  pks: *const PublicKey,
  n: usize,
  id: *const ShareId,
  out: *mut PublicKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `pks`, `id` and `out`.
  code((|| unsafe {
    emit(out, PublicKey::derive_share(many(pks, n)?, one(id)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_recover_shares(
  pks: *const PublicKey,
  ids: *const ShareId,
  n: usize,
  out: *mut PublicKey,
) -> i32 {
  // SAFETY: the caller's guarantees for `pks`, `ids` and `out`.
  code((|| unsafe {
    emit(out, PublicKey::recover_shares(many(pks, n)?, many(ids, n)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_derive_share(
  sigs: *const Signature,
  n: usize,
  id: *const ShareId,
  out: *mut Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `sigs`, `id` and `out`.
  code((|| unsafe {
    emit(out, Signature::derive_share(many(sigs, n)?, one(id)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_recover_shares(
  sigs: *const Signature,
  ids: *const ShareId,
  n: usize,
  out: *mut Signature,
) -> i32 {
  // SAFETY: the caller's guarantees for `sigs`, `ids` and `out`.
  code((|| unsafe {
    emit(out, Signature::recover_shares(many(sigs, n)?, many(ids, n)?)?)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_dh_exchange(
  sk: *const SecretKey,
  peer: *const PublicKey,
  out: *mut Shared,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `peer` and `out`.
  code((|| unsafe { emit(out, one(sk)?.dh_exchange(one(peer)?)?) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_shared_zeroize(shared: *mut Shared) {
  // SAFETY: the caller's guarantee for `shared`.
  if let Some(shared) = unsafe { shared.as_mut() } {
    shared.zeroize();
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_es_envelope_check(eph: *const PublicKey, ct: *const u8, len: usize) -> i32 {
  // SAFETY: the caller's guarantees for `eph` and `ct`.
  code((|| unsafe { envelope(one(eph)?, many(ct, len)?).map(drop) })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_es_multi_envelope_check(
  eph: *const PublicKey,
  cts: *const u8,
  lens: *const usize,
  n: usize,
) -> i32 {
  // SAFETY: the caller's guarantees for `eph`, `cts` and `lens`.
  code((|| unsafe {
    multi_envelope(one(eph)?, &messages(cts, lens, n)?).map(drop)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_decrypt_es_aes256gcm_hkdfsha256(
  sk: *const SecretKey,
  eph: *const PublicKey,
  ct: *const u8,
  len: usize,
  index: usize,
  aad: *const u8,
  aad_len: usize,
  pt_out: *mut u8,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `eph`, `ct`, `aad` and
  // `pt_out`.
  code((|| unsafe {
    let envelope = envelope(one(eph)?, many(ct, len)?)?;
    let plaintext = one(sk)?.decrypt_es_aes256gcm_hkdfsha256(&envelope, index, many(aad, aad_len)?)?;
    emit_all(pt_out, &plaintext)
  })())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_decrypt_multi_es_aes256gcm_hkdfsha256(
  sk: *const SecretKey,
  eph: *const PublicKey,
  cts: *const u8,
  lens: *const usize,
  n: usize,
  index: usize,
  aad: *const u8,
  aad_len: usize,
  pt_out: *mut u8,
) -> i32 {
  // SAFETY: the caller's guarantees for `sk`, `eph`, `cts`, `lens`, `aad`
  // and `pt_out`.
  code((|| unsafe {
    let multi = multi_envelope(one(eph)?, &messages(cts, lens, n)?)?;
    let plaintext = one(sk)?.decrypt_multi_es_aes256gcm_hkdfsha256(&multi, index, many(aad, aad_len)?)?;
    emit_all(pt_out, &plaintext)
  })())
}
