//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Exports declared in headers for downstream use.

use crate::bls::id::ShareId;
use crate::bls24::decoded::DecodedKey;
use crate::bls24::envelope::{check_envelope, check_multi_envelope, check_recipients, envelope, multi_envelope};
use crate::bls24::public::PublicKey;
use crate::bls24::secret::SecretKey;
use crate::bls24::self_test::self_test;
use crate::bls24::shared::Shared;
use crate::bls24::signature::Signature;
use crate::prelude::*;
use crate::status::{code, Status};

use dash_ffi_meta::memops::{array, emit, emit_all, many, messages, one, wipe};
use dash_ffi_meta::FfiInvalidInput;
use dash_pkc::bls24::Bls24PublicKey;
use dash_pkc::dh::BLS24_TAG_LEN;
use getrandom::SysRng;
use rand_core::UnwrapErr;

/// Exports functions of the C interface, each returning the status of its
/// body, which runs under the contract defined in the headers.
macro_rules! export {
  ($(fn $name:ident($($arg:ident: $ty:ty),* $(,)?) { $($body:tt)* })*) => {$(
    #[no_mangle]
    pub unsafe extern "C" fn $name($($arg: $ty),*) -> i32 {
      // SAFETY: the caller's guarantees for every pointer the function takes.
      code((|| unsafe { $($body)* })())
    }
  )*};
}

export! {
  fn dashpkc_bls24_sk_from_bytes(bytes: *const u8, out: *mut SecretKey) {
    emit(out, SecretKey::from_bytes(array(bytes)?)?)
  }

  fn dashpkc_bls24_sk_from_ikm(ikm: *const u8, len: usize, out: *mut SecretKey) {
    emit(out, SecretKey::from_ikm(many(ikm, len)?)?)
  }
}

#[no_mangle]
pub extern "C" fn dashpkc_bls24_self_test() -> i32 {
  code(self_test())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_generate(out: *mut SecretKey) -> i32 {
  // SAFETY: the caller's guarantee for `out`.
  code(unsafe { emit(out, SecretKey::generate(&mut UnwrapErr(SysRng))) })
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_zeroize(sk: *mut SecretKey) {
  // SAFETY: the caller's guarantee for `sk`, whose key may be unset.
  unsafe { wipe(sk) };
}

export! {
  fn dashpkc_bls24_sk_public_key(sk: *const SecretKey, out: *mut PublicKey) {
    emit(out, one(sk)?.public_key()?)
  }

  fn dashpkc_bls24_sk_verify_pubkey(sk: *const SecretKey, pk: *const PublicKey) {
    one(sk)?.verify_pubkey(one(pk)?)
  }

  fn dashpkc_bls24_pk_from_bytes(bytes: *const u8, out: *mut PublicKey) {
    emit(out, PublicKey::from_bytes(array(bytes)?)?)
  }

  fn dashpkc_bls24_sig_from_bytes(bytes: *const u8, out: *mut Signature) {
    emit(out, Signature::from_bytes(array(bytes)?)?)
  }
}

export! {
  fn dashpkc_bls24_sk_sign_digest(sk: *const SecretKey, digest: *const u8, out: *mut Signature) {
    emit(out, one(sk)?.sign_digest(array(digest)?)?)
  }

  fn dashpkc_bls24_sk_sign_message(sk: *const SecretKey, msg: *const u8, len: usize, out: *mut Signature) {
    emit(out, one(sk)?.sign_message(many(msg, len)?)?)
  }

  fn dashpkc_bls24_sk_prove_possession(sk: *const SecretKey, out: *mut Signature) {
    emit(out, one(sk)?.prove_possession()?)
  }

  fn dashpkc_bls24_pk_verify_digest(pk: *const PublicKey, digest: *const u8, sig: *const Signature) {
    one(pk)?.verify_digest(array(digest)?, one(sig)?)
  }

  fn dashpkc_bls24_pk_verify_message(pk: *const PublicKey, msg: *const u8, len: usize, sig: *const Signature) {
    one(pk)?.verify_message(many(msg, len)?, one(sig)?)
  }

  fn dashpkc_bls24_pk_verify_possession(pk: *const PublicKey, pop: *const Signature) {
    one(pk)?.verify_possession(one(pop)?)
  }
}

export! {
  fn dashpkc_bls24_sk_add_tweak(sk: *const SecretKey, tweak: *const u8, out: *mut SecretKey) {
    emit(out, one(sk)?.add_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_sk_mul_tweak(sk: *const SecretKey, tweak: *const u8, out: *mut SecretKey) {
    emit(out, one(sk)?.mul_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_sk_negate(sk: *const SecretKey, out: *mut SecretKey) {
    emit(out, one(sk)?.negate()?)
  }

  fn dashpkc_bls24_pk_add_tweak(pk: *const PublicKey, tweak: *const u8, out: *mut PublicKey) {
    emit(out, one(pk)?.add_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_pk_mul_tweak(pk: *const PublicKey, tweak: *const u8, out: *mut PublicKey) {
    emit(out, one(pk)?.mul_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_pk_negate(pk: *const PublicKey, out: *mut PublicKey) {
    emit(out, one(pk)?.negate()?)
  }
}

export! {
  fn dashpkc_bls24_sk_aggregate(sks: *const SecretKey, n: usize, out: *mut SecretKey) {
    emit(out, SecretKey::aggregate(many(sks, n)?)?)
  }

  fn dashpkc_bls24_pk_aggregate(pks: *const PublicKey, n: usize, out: *mut PublicKey) {
    emit(out, PublicKey::aggregate(many(pks, n)?)?)
  }

  fn dashpkc_bls24_sig_aggregate(sigs: *const Signature, n: usize, out: *mut Signature) {
    emit(out, Signature::aggregate(many(sigs, n)?)?)
  }

  fn dashpkc_bls24_sig_sub_insecure(sig: *const Signature, other: *const Signature, out: *mut Signature) {
    emit(out, one(sig)?.sub_insecure(one(other)?)?)
  }

  fn dashpkc_bls24_sig_verify_batch_digests(
    pks: *const PublicKey,
    digests: *const u8,
    sigs: *const Signature,
    n: usize,
    statuses: *mut i32,
  ) {
    let (pks, digests, sigs) = (many(pks, n)?, many(digests.cast::<[u8; 32]>(), n)?, many(sigs, n)?);
    let results = Signature::verify_batch_digests(pks, digests, sigs, &mut UnwrapErr(SysRng));
    emit_all(statuses, &results)
  }

  fn dashpkc_bls24_sig_verify_aggregates_digests(
    sig: *const Signature,
    digests: *const u8,
    n_digests: usize,
    pks: *const PublicKey,
    n_pks: usize,
  ) {
    one(sig)?.verify_aggregates_digests(many(digests.cast::<[u8; 32]>(), n_digests)?, many(pks, n_pks)?)
  }

  fn dashpkc_bls24_sig_verify_aggregates_messages(
    sig: *const Signature,
    msgs: *const u8,
    msg_lens: *const usize,
    n_msgs: usize,
    pks: *const PublicKey,
    n_pks: usize,
  ) {
    one(sig)?.verify_aggregates_messages(&messages(msgs, msg_lens, n_msgs)?, many(pks, n_pks)?)
  }

  fn dashpkc_bls24_sig_fast_verify_aggregates_digest(
    sig: *const Signature,
    digest: *const u8,
    pks: *const PublicKey,
    n_pks: usize,
  ) {
    one(sig)?.fast_verify_aggregates_digest(array(digest)?, many(pks, n_pks)?)
  }

  fn dashpkc_bls24_sig_fast_verify_aggregates_message(
    sig: *const Signature,
    msg: *const u8,
    len: usize,
    pks: *const PublicKey,
    n_pks: usize,
  ) {
    one(sig)?.fast_verify_aggregates_message(many(msg, len)?, many(pks, n_pks)?)
  }
}

/// Reads a list of decoded keys.
///
/// # Errors
///
/// Returns `FfiInvalidInput` as [`many`] does, or for a null key.
///
/// # Safety
///
/// As [`many`] for `keys`, and each key that is not null is one
/// `dashpkc_bls24_pk_decode` wrote and nothing has freed.
unsafe fn decoded<'a>(keys: *const *const DecodedKey, n: usize) -> Result<Vec<&'a DecodedKey>, FfiInvalidInput> {
  // SAFETY: the caller's guarantees for the list and each of its keys.
  unsafe { many(keys, n)?.iter().map(|key| one(*key)).collect() }
}

export! {
  fn dashpkc_bls24_pk_decode(pk: *const PublicKey, out: *mut *mut DecodedKey) {
    // A null slot is refused before a key is boxed for it.
    if out.is_null() {
      return Err(Status::FfiInvalidInput);
    }
    emit(out, Box::into_raw(Box::new(DecodedKey::new(one(pk)?)?)))
  }

  fn dashpkc_bls24_pk_decoded_aggregate(keys: *const *const DecodedKey, n: usize, out: *mut PublicKey) {
    emit(out, DecodedKey::aggregate(&decoded(keys, n)?)?)
  }

  fn dashpkc_bls24_pk_decoded_derive_share(
    keys: *const *const DecodedKey,
    n: usize,
    id: *const ShareId,
    out: *mut PublicKey,
  ) {
    emit(out, DecodedKey::derive_share(&decoded(keys, n)?, one(id)?)?)
  }

  fn dashpkc_bls24_pk_decoded_verify_batch_digests(
    keys: *const *const DecodedKey,
    digests: *const u8,
    sigs: *const Signature,
    n: usize,
    statuses: *mut i32,
  ) {
    let (keys, digests, sigs) = (decoded(keys, n)?, many(digests.cast::<[u8; 32]>(), n)?, many(sigs, n)?);
    let results = DecodedKey::verify_batch_digests(&keys, digests, sigs, &mut UnwrapErr(SysRng));
    emit_all(statuses, &results)
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_decoded_free(key: *mut DecodedKey) {
  if !key.is_null() {
    // SAFETY: the caller passes a key `dashpkc_bls24_pk_decode` boxed, once.
    drop(unsafe { Box::from_raw(key) });
  }
}

export! {
  fn dashpkc_bls24_sk_split(
    sk: *const SecretKey,
    threshold: usize,
    ids: *const ShareId,
    n: usize,
    out: *mut SecretKey,
  ) {
    let shares = one(sk)?.split(threshold, many(ids, n)?, &mut UnwrapErr(SysRng))?;
    emit_all(out, &shares)
  }

  fn dashpkc_bls24_sk_derive_share(sks: *const SecretKey, n: usize, id: *const ShareId, out: *mut SecretKey) {
    emit(out, SecretKey::derive_share(many(sks, n)?, one(id)?)?)
  }

  fn dashpkc_bls24_sk_recover_shares(sks: *const SecretKey, ids: *const ShareId, n: usize, out: *mut SecretKey) {
    emit(out, SecretKey::recover_shares(many(sks, n)?, many(ids, n)?)?)
  }

  fn dashpkc_bls24_pk_derive_share(pks: *const PublicKey, n: usize, id: *const ShareId, out: *mut PublicKey) {
    emit(out, PublicKey::derive_share(many(pks, n)?, one(id)?)?)
  }

  fn dashpkc_bls24_pk_recover_shares(pks: *const PublicKey, ids: *const ShareId, n: usize, out: *mut PublicKey) {
    emit(out, PublicKey::recover_shares(many(pks, n)?, many(ids, n)?)?)
  }

  fn dashpkc_bls24_sig_derive_share(sigs: *const Signature, n: usize, id: *const ShareId, out: *mut Signature) {
    emit(out, Signature::derive_share(many(sigs, n)?, one(id)?)?)
  }

  fn dashpkc_bls24_sig_recover_shares(sigs: *const Signature, ids: *const ShareId, n: usize, out: *mut Signature) {
    emit(out, Signature::recover_shares(many(sigs, n)?, many(ids, n)?)?)
  }
}

export! {
  fn dashpkc_bls24_sk_dh_exchange(sk: *const SecretKey, peer: *const PublicKey, out: *mut Shared) {
    emit(out, one(sk)?.dh_exchange(one(peer)?)?)
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_shared_zeroize(shared: *mut Shared) {
  // SAFETY: the caller's guarantee for `shared`, whose secret may be unset.
  unsafe { wipe(shared) };
}

export! {
  fn dashpkc_bls24_es_envelope_check(eph: *const PublicKey, ct: *const u8, len: usize) {
    check_envelope(one(eph)?, many(ct, len)?).map(drop)
  }

  fn dashpkc_bls24_es_multi_envelope_check(eph: *const PublicKey, cts: *const u8, lens: *const usize, n: usize) {
    let eph = one(eph)?;
    check_recipients(n)?;
    check_multi_envelope(eph, &messages(cts, lens, n)?).map(drop)
  }

  fn dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256(
    pk: *const PublicKey,
    pt: *const u8,
    len: usize,
    aad: *const u8,
    aad_len: usize,
    eph_out: *mut PublicKey,
    ct_out: *mut u8,
  ) {
    check_outputs(eph_out, ct_out, [len])?;
    let envelope =
      one(pk)?.encrypt_es_aes256gcm_hkdfsha256(many(pt, len)?, many(aad, aad_len)?, &mut UnwrapErr(SysRng))?;
    emit_envelope(eph_out, ct_out, envelope.ephemeral_pk(), &[envelope.ciphertext()])
  }

  fn dashpkc_bls24_pk_encrypt_multi_es_aes256gcm_hkdfsha256(
    recipients: *const PublicKey,
    n_recipients: usize,
    pts: *const u8,
    pt_lens: *const usize,
    n_pts: usize,
    aad: *const u8,
    aad_len: usize,
    eph_out: *mut PublicKey,
    cts_out: *mut u8,
  ) {
    let recipients = many(recipients, n_recipients)?;
    if n_pts != n_recipients {
      return Err(Status::CountMismatch);
    }
    check_recipients(n_pts)?;
    let pts = messages(pts, pt_lens, n_pts)?;
    check_outputs(eph_out, cts_out, pts.iter().map(|pt| pt.len()))?;
    let multi = PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(
      recipients,
      &pts,
      many(aad, aad_len)?,
      &mut UnwrapErr(SysRng),
    )?;
    emit_envelope(eph_out, cts_out, multi.ephemeral_pk(), multi.ciphertexts())
  }

  fn dashpkc_bls24_sk_decrypt_es_aes256gcm_hkdfsha256(
    sk: *const SecretKey,
    eph: *const PublicKey,
    ct: *const u8,
    len: usize,
    index: usize,
    aad: *const u8,
    aad_len: usize,
    pt_out: *mut u8,
  ) {
    let envelope = envelope(one(eph)?, many(ct, len)?)?;
    let plaintext = one(sk)?.decrypt_es_aes256gcm_hkdfsha256(&envelope, index, many(aad, aad_len)?)?;
    emit_all(pt_out, &plaintext)
  }

  fn dashpkc_bls24_sk_decrypt_multi_es_aes256gcm_hkdfsha256(
    sk: *const SecretKey,
    eph: *const PublicKey,
    cts: *const u8,
    lens: *const usize,
    n: usize,
    index: usize,
    aad: *const u8,
    aad_len: usize,
    pt_out: *mut u8,
  ) {
    let eph = one(eph)?;
    check_recipients(n)?;
    let multi = multi_envelope(eph, &messages(cts, lens, n)?)?;
    let plaintext = one(sk)?.decrypt_multi_es_aes256gcm_hkdfsha256(&multi, index, many(aad, aad_len)?)?;
    emit_all(pt_out, &plaintext)
  }
}

/// Checks the slots for an envelope of plaintexts of `pt_lens` bytes, before
/// any plaintext is sealed.
///
/// # Errors
///
/// Returns `EnvelopeTooLarge` when the ciphertexts together overflow a length,
/// and `FfiInvalidInput` when `eph_out` is null, `cts_out` is null for nonempty
/// ciphertexts, or `eph_out` overlaps the bytes `cts_out` receives.
fn check_outputs(
  eph_out: *const PublicKey,
  cts_out: *const u8,
  pt_lens: impl IntoIterator<Item = usize>,
) -> Result<(), Status> {
  let len = pt_lens
    .into_iter()
    .try_fold(0usize, |sum, pt| sum.checked_add(pt)?.checked_add(BLS24_TAG_LEN))
    .ok_or(Status::EnvelopeTooLarge)?;
  let (eph_at, cts_at) = (eph_out.addr(), cts_out.addr());
  let overlaps =
    len != 0 && eph_at < cts_at.saturating_add(len) && cts_at < eph_at.saturating_add(size_of::<PublicKey>());
  if eph_out.is_null() || (cts_out.is_null() && len != 0) || overlaps {
    return Err(FfiInvalidInput.into());
  }
  Ok(())
}

/// Writes an envelope's ephemeral key `eph` and its ciphertexts `cts`, laid
/// end to end.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `eph_out` is null, or `cts_out` is null for
/// nonempty `cts`.
///
/// # Safety
///
/// `check_outputs` accepted `eph_out` and `cts_out` for the plaintexts of
/// `cts`. Unless null, `eph_out` points to a writable, aligned key and
/// `cts_out` to as many writable bytes as `cts` hold together.
unsafe fn emit_envelope(
  eph_out: *mut PublicKey,
  cts_out: *mut u8,
  eph: &Bls24PublicKey,
  cts: &[impl AsRef<[u8]>],
) -> Result<(), Status> {
  // SAFETY: the caller's guarantee for `eph_out`.
  unsafe { emit::<_, Status>(eph_out, PublicKey::new(eph))? };
  let mut at = 0;
  for ct in cts {
    // SAFETY: the caller's guarantee for `cts_out`, which holds each
    // ciphertext at the end of the ciphertexts before it.
    unsafe { emit_all::<_, Status>(cts_out.wrapping_add(at), ct.as_ref())? };
    at += ct.as_ref().len();
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  use dash_pkc::bls24::{BLS24_PK_LEN, BLS24_SK_LEN};
  use dash_pkc::dh::{BLS24_MAX_ENVELOPE_LEN, BLS24_MAX_MULTI_RECIPIENTS};
  use rstest::rstest;

  use core::mem::MaybeUninit;
  use core::ptr;

  /// Bytes sealing adds to a plaintext.
  const TAG_LEN: usize = 16;

  /// Parses the secret key of a small scalar and derives its public key.
  fn key(scalar: u8) -> (SecretKey, PublicKey) {
    let mut bytes = [0; BLS24_SK_LEN];
    bytes[BLS24_SK_LEN - 1] = scalar;
    let mut sk = MaybeUninit::uninit();
    let mut pk = MaybeUninit::uninit();
    // SAFETY: `bytes` holds a whole encoding, and each export writes its slot
    // before the slot is read.
    unsafe {
      assert_eq!(dashpkc_bls24_sk_from_bytes(bytes.as_ptr(), sk.as_mut_ptr()), 0);
      assert_eq!(dashpkc_bls24_sk_public_key(sk.as_ptr(), pk.as_mut_ptr()), 0);
      (sk.assume_init(), pk.assume_init())
    }
  }

  #[test]
  fn batch_reports_each_item_of_a_shared_key() {
    let ((sk1, pk1), (sk2, pk2)) = (key(1), key(2));
    let mut broken = pk1.clone();
    // SAFETY: `PublicKey` is its bytes, and the last of them stays in bounds.
    unsafe { *(&raw mut broken).cast::<u8>().add(size_of::<PublicKey>() - 1) ^= 1 };
    let digests: [[u8; 32]; 6] = core::array::from_fn(|index| [index as u8; 32]);
    let sign = |sk: &SecretKey, digest: &[u8; 32]| {
      let mut sig = MaybeUninit::uninit();
      // SAFETY: `digest` holds 32 bytes, and the export writes `sig`.
      unsafe {
        assert_eq!(dashpkc_bls24_sk_sign_digest(sk, digest.as_ptr(), sig.as_mut_ptr()), 0);
        sig.assume_init()
      }
    };
    let pks = [&pk1, &pk1, &broken, &pk2, &broken, &pk1].map(Clone::clone);
    let mut sigs: [Signature; 6] =
      core::array::from_fn(|index| sign(if index == 3 { &sk2 } else { &sk1 }, &digests[index]));
    sigs[5] = sign(&sk2, &digests[5]);
    let mut statuses = [-1; 6];
    // SAFETY: each array holds six items, and the export writes six statuses.
    let status = unsafe {
      dashpkc_bls24_sig_verify_batch_digests(
        pks.as_ptr(),
        digests.as_ptr().cast(),
        sigs.as_ptr(),
        6,
        statuses.as_mut_ptr(),
      )
    };
    assert_eq!(status, 0);
    let refused = Status::InvalidPublicKey as i32;
    assert_eq!(statuses, [0, 0, refused, 0, refused, Status::VerifyFailed as i32]);
  }

  #[test]
  fn envelope_refuses_a_ciphertext_overlapping_its_key() {
    /// A key slot followed by spare bytes, so a ciphertext starting inside
    /// the key has room for its whole length.
    #[repr(C)]
    struct Slots {
      eph: MaybeUninit<PublicKey>,
      tail: [u8; TAG_LEN],
    }

    let (_, pk) = key(1);
    let mut slots = Slots {
      eph: MaybeUninit::uninit(),
      tail: [0; TAG_LEN],
    };
    let base = (&raw mut slots).cast::<u8>();
    let seal = |ct_out: *mut u8| {
      // SAFETY: `ct_out` points into `slots`, which holds `TAG_LEN` writable
      // bytes past it, and the export refuses the overlap before writing.
      unsafe {
        dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256(
          &pk,
          core::ptr::null(),
          0,
          core::ptr::null(),
          0,
          base.cast::<PublicKey>(),
          ct_out,
        )
      }
    };

    assert_eq!(seal(base), Status::FfiInvalidInput as i32);
    assert_eq!(
      seal(base.wrapping_add(size_of::<PublicKey>() - 1)),
      Status::FfiInvalidInput as i32
    );
    assert_eq!(seal(base.wrapping_add(size_of::<PublicKey>())), 0);
  }

  /// The check exports bound the encoded envelope, whose key and length
  /// prefixes count against [`BLS24_MAX_ENVELOPE_LEN`] beside the ciphertexts.
  #[rstest]
  #[case::at_bound(0, 0)]
  #[case::past_bound(1, Status::EnvelopeTooLarge as i32)]
  fn envelope_checks_bound_the_encoded_length(#[case] over: usize, #[case] status: i32) {
    let (_, pk) = key(1);
    let cts = alloc::vec![0u8; BLS24_MAX_ENVELOPE_LEN];
    // A ciphertext past 64 KiB takes a 5-byte length prefix.
    let len = BLS24_MAX_ENVELOPE_LEN - BLS24_PK_LEN - 5 + over;
    // Two recipients add a 1-byte count, then a tag under a 1-byte prefix.
    let lens = [TAG_LEN, len - 2 - TAG_LEN];

    // SAFETY: `cts` holds `len` bytes, and as many as `lens` names.
    let (single, multi) = unsafe {
      (
        dashpkc_bls24_es_envelope_check(&pk, cts.as_ptr(), len),
        dashpkc_bls24_es_multi_envelope_check(&pk, cts.as_ptr(), lens.as_ptr(), lens.len()),
      )
    };
    assert_eq!((single, multi), (status, status));
  }

  #[test]
  fn envelope_refuses_overlapping_outputs_before_its_size() {
    let (_, pk) = key(1);
    // A plaintext as long as the largest envelope, which sealing refuses.
    let pt = alloc::vec![0u8; BLS24_MAX_ENVELOPE_LEN];
    let mut ct = alloc::vec![0u8; pt.len() + TAG_LEN];
    let mut eph = MaybeUninit::<PublicKey>::uninit();
    let seal = |eph_out: *mut PublicKey, ct_out: *mut u8| {
      // SAFETY: `pt` holds `pt.len()` bytes, `eph_out` a key, and `ct_out`
      // the bytes of the ciphertext, or overlaps `eph_out` for the refusal.
      unsafe {
        dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256(
          &pk,
          pt.as_ptr(),
          pt.len(),
          core::ptr::null(),
          0,
          eph_out,
          ct_out,
        )
      }
    };

    assert_eq!(
      seal(ct.as_mut_ptr().cast(), ct.as_mut_ptr()),
      Status::FfiInvalidInput as i32
    );
    assert_eq!(seal(eph.as_mut_ptr(), ct.as_mut_ptr()), Status::EnvelopeTooLarge as i32);
  }

  #[test]
  fn multi_envelope_opens_each_recipient_through_the_exports() {
    let ((sk1, pk1), (sk2, pk2)) = (key(1), key(2));
    let (recipients, aad) = ([pk1, pk2], *b"aad");
    let (pts, pt_lens) = ([1u8, 2, 3, 4, 5], [2usize, 3]);
    let ct_lens = pt_lens.map(|len| len + TAG_LEN);
    let mut eph = MaybeUninit::uninit();
    let mut cts = [0u8; 5 + 2 * TAG_LEN];
    let mut pt = [0u8; 3];

    let open = |sk: &SecretKey, eph: &PublicKey, cts: &[u8], n, index, pt: &mut [u8; 3]| {
      // SAFETY: every pointer covers the bytes its length names, `pt` holds
      // the plaintext of the second recipient, and a count past the bound is
      // refused before a length is read.
      unsafe {
        dashpkc_bls24_sk_decrypt_multi_es_aes256gcm_hkdfsha256(
          sk,
          eph,
          cts.as_ptr(),
          ct_lens.as_ptr(),
          n,
          index,
          aad.as_ptr(),
          aad.len(),
          pt.as_mut_ptr(),
        )
      }
    };

    // SAFETY: every pointer covers the bytes its length names, and `cts` holds
    // both plaintexts and a tag for each.
    let eph = unsafe {
      let sealed = dashpkc_bls24_pk_encrypt_multi_es_aes256gcm_hkdfsha256(
        recipients.as_ptr(),
        recipients.len(),
        pts.as_ptr(),
        pt_lens.as_ptr(),
        pt_lens.len(),
        aad.as_ptr(),
        aad.len(),
        eph.as_mut_ptr(),
        cts.as_mut_ptr(),
      );
      assert_eq!(sealed, 0);
      eph.assume_init()
    };

    assert_eq!(open(&sk1, &eph, &cts, 2, 1, &mut pt), Status::DecryptFailed as i32);
    assert_eq!(open(&sk2, &eph, &cts, 2, 2, &mut pt), Status::IndexOutOfRange as i32);
    assert_eq!(
      open(&sk2, &eph, &cts, BLS24_MAX_MULTI_RECIPIENTS + 1, 1, &mut pt),
      Status::IndexTooLarge as i32
    );
    assert_eq!(pt, [0; 3]);
    assert_eq!(open(&sk2, &eph, &cts, 2, 1, &mut pt), 0);
    assert_eq!(pt, [3, 4, 5]);
  }

  /// Signs `digest` with `sk`.
  fn sign(sk: &SecretKey, digest: &[u8; 32]) -> Signature {
    let mut sig = MaybeUninit::uninit();
    // SAFETY: `digest` holds 32 bytes, and the export writes `sig` before it
    // is read.
    unsafe {
      assert_eq!(dashpkc_bls24_sk_sign_digest(sk, digest.as_ptr(), sig.as_mut_ptr()), 0);
      sig.assume_init()
    }
  }

  #[test]
  fn a_decoded_key_works_as_the_key() {
    let ((sk1, pk1), (sk2, pk2)) = (key(2), key(3));
    let digests = [[5u8; 32], [6; 32]];
    let sigs = [sign(&sk1, &digests[0]), sign(&sk2, &digests[1])];
    let pks = [pk1, pk2];
    // SAFETY: `ShareId` is its bytes.
    let id = unsafe { core::mem::transmute::<[u8; 32], ShareId>([7; 32]) };
    let mut keys = [ptr::null_mut::<DecodedKey>(); 2];
    let mut out = [const { MaybeUninit::<PublicKey>::uninit() }; 4];
    let mut statuses = [-1i32; 2];
    // SAFETY: every list holds the items its count names, each export writes
    // its slots before they are read, and each key is freed once.
    unsafe {
      for (pk, key) in pks.iter().zip(&mut keys) {
        assert_eq!(dashpkc_bls24_pk_decode(pk, key), 0);
      }
      let list = keys.map(<*mut DecodedKey>::cast_const);
      let [sum, sum_decoded, share, share_decoded] = &mut out;
      assert_eq!(dashpkc_bls24_pk_aggregate(pks.as_ptr(), 2, sum.as_mut_ptr()), 0);
      assert_eq!(
        dashpkc_bls24_pk_decoded_aggregate(list.as_ptr(), 2, sum_decoded.as_mut_ptr()),
        0
      );
      assert_eq!(
        dashpkc_bls24_pk_derive_share(pks.as_ptr(), 2, &id, share.as_mut_ptr()),
        0
      );
      assert_eq!(
        dashpkc_bls24_pk_decoded_derive_share(list.as_ptr(), 2, &id, share_decoded.as_mut_ptr()),
        0
      );
      let [sum, sum_decoded, share, share_decoded] = out.map(|pk| pk.assume_init());
      assert_eq!(sum, sum_decoded);
      assert_eq!(share, share_decoded);

      let mut batch = |keys: [*const DecodedKey; 2]| {
        let status = dashpkc_bls24_pk_decoded_verify_batch_digests(
          keys.as_ptr(),
          digests.as_ptr().cast(),
          sigs.as_ptr(),
          2,
          statuses.as_mut_ptr(),
        );
        (status, statuses)
      };
      assert_eq!(batch(list), (0, [0, 0]));
      let failed = Status::VerifyFailed as i32;
      assert_eq!(batch([list[1], list[0]]), (0, [failed, failed]));
      assert_eq!(batch([list[0], ptr::null()]).0, Status::FfiInvalidInput as i32);
      for key in keys {
        dashpkc_bls24_pk_decoded_free(key);
      }
    }
  }

  #[test]
  fn decoding_refuses_a_malformed_key_and_a_null_slot() {
    let (_, mut pk) = key(1);
    let mut out = ptr::null_mut::<DecodedKey>();
    // SAFETY: `PublicKey` is its bytes, the export takes null pointers, and
    // freeing null has no effect.
    unsafe {
      assert_eq!(
        dashpkc_bls24_pk_decode(&pk, ptr::null_mut()),
        Status::FfiInvalidInput as i32
      );
      *(&raw mut pk).cast::<u8>().add(size_of::<PublicKey>() - 1) ^= 1;
      assert_eq!(dashpkc_bls24_pk_decode(&pk, &mut out), Status::InvalidPublicKey as i32);
      assert!(out.is_null());
      dashpkc_bls24_pk_decoded_free(out);
    }
  }

  #[test]
  fn a_batch_parses_a_repeated_key_once_and_reports_each_item() {
    let ((sk1, pk1), (_, pk2)) = (key(1), key(2));
    let digests = [[1u8; 32], [2; 32], [3; 32]];
    let sigs = [
      sign(&sk1, &digests[0]),
      sign(&sk1, &digests[1]),
      sign(&sk1, &digests[2]),
    ];
    let pks = [pk1.clone(), pk2, pk1];
    let mut statuses = [-1i32; 3];
    // SAFETY: every list holds three items, and `statuses` three slots.
    let status = unsafe {
      dashpkc_bls24_sig_verify_batch_digests(
        pks.as_ptr(),
        digests.as_ptr().cast(),
        sigs.as_ptr(),
        3,
        statuses.as_mut_ptr(),
      )
    };
    assert_eq!(status, 0);
    assert_eq!(statuses, [0, Status::VerifyFailed as i32, 0]);
  }
}
