//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Exports declared in headers for downstream use.

use crate::bls::batch::total_len;
use crate::bls::id::ShareId;
use crate::bls::parse_secrets;
use crate::bls24::batch::{verify_batch_digests, verify_batch_shares};
use crate::bls24::envelope::{check_recipients, envelope, multi_envelope};
use crate::bls24::handle::{Bls24Handle, Bls24PkHandle, Bls24SigHandle};
use crate::bls24::secret::SecretKey;
use crate::bls24::self_test::self_test;
use crate::bls24::shared::Shared;
use crate::prelude::*;
use crate::status::{code, Status};

use dash_ffi_meta::memops::{array, emit, emit_all, many, messages, one, wipe};
use dash_ffi_meta::FfiInvalidInput;
use dash_pkc::bls::BlsShareId;
use dash_pkc::bls24::{Bls24PkShare, Bls24PublicKey, Bls24SigShare, Bls24Signature};
use dash_pkc::dh::{Bls24EsEnvelope, Bls24EsMultiEnvelope, BLS24_TAG_LEN};
use dash_pkc::rng::RngOs;

use core::ptr;

/// Borrows the point behind a pointer.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `handle` is null.
///
/// # Safety
///
/// Unless null, `handle` is one [`give`] wrote and nothing has freed.
unsafe fn point<'a, T, const N: usize>(handle: *const Bls24Handle<T, N>) -> Result<&'a T, FfiInvalidInput> {
  // SAFETY: the caller's guarantee for `handle`.
  unsafe { one(handle) }.map(Bls24Handle::as_point)
}

/// Borrows the points behind `n` pointers.
///
/// # Errors
///
/// Returns `FfiInvalidInput` as [`many`] does, or for a null pointer.
///
/// # Safety
///
/// As [`many`] for `handles`, and as [`point`] for each of them.
unsafe fn points<'a, T, const N: usize>(
  handles: *const *const Bls24Handle<T, N>,
  n: usize,
) -> Result<Vec<&'a T>, FfiInvalidInput> {
  // SAFETY: the caller's guarantees for the list and each of its pointers.
  unsafe { many(handles, n)?.iter().map(|handle| point(*handle)).collect() }
}

/// Moves a point behind a pointer, which the matching export frees.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `out` is null.
///
/// # Safety
///
/// Unless null, `out` points to a writable, aligned pointer.
unsafe fn give<T, const N: usize>(
  out: *mut *mut Bls24Handle<T, N>,
  value: impl Into<Bls24Handle<T, N>>,
) -> Result<(), Status> {
  // A null slot is refused before a value is boxed for it.
  if out.is_null() {
    return Err(Status::FfiInvalidInput);
  }
  // SAFETY: the caller passes a writable, aligned pointer.
  unsafe { out.write(Box::into_raw(Box::new(value.into()))) };
  Ok(())
}

/// Frees a point, unless `handle` is null.
///
/// # Safety
///
/// Unless null, `handle` is one [`give`] wrote, and this frees it once.
unsafe fn free<T, const N: usize>(handle: *mut Bls24Handle<T, N>) {
  if !handle.is_null() {
    // SAFETY: the caller passes a point `give` boxed, once.
    drop(unsafe { Box::from_raw(handle) });
  }
}

/// Pairs each of `points` with the id at its index.
fn shares<T: Copy, S>(points: &[&T], ids: &[ShareId], share: impl Fn(BlsShareId, T) -> S) -> Vec<S> {
  points
    .iter()
    .zip(ids)
    .map(|(point, id)| share(id.to_pkc(), **point))
    .collect()
}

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

  fn dashpkc_bls24_sk_generate(out: *mut SecretKey) {
    emit(out, SecretKey::generate(&mut RngOs)?)
  }
}

#[no_mangle]
pub extern "C" fn dashpkc_bls24_self_test() -> i32 {
  code(self_test())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sk_zeroize(sk: *mut SecretKey) {
  // SAFETY: the caller's guarantee for `sk`, whose key may be unset.
  unsafe { wipe(sk) };
}

export! {
  fn dashpkc_bls24_sk_public_key(sk: *const SecretKey, out: *mut *mut Bls24PkHandle) {
    give(out, one(sk)?.public_key()?)
  }

  fn dashpkc_bls24_sk_verify_pubkey(sk: *const SecretKey, pk: *const Bls24PkHandle) {
    one(sk)?.verify_pubkey(point(pk)?)
  }

  fn dashpkc_bls24_pk_from_bytes(bytes: *const u8, out: *mut *mut Bls24PkHandle) {
    let bytes = array(bytes)?;
    give(out, Bls24Handle::decoded(Bls24PublicKey::from_bytes(bytes)?, *bytes))
  }

  fn dashpkc_bls24_sig_from_bytes(bytes: *const u8, out: *mut *mut Bls24SigHandle) {
    let bytes = array(bytes)?;
    give(out, Bls24Handle::decoded(Bls24Signature::from_bytes(bytes)?, *bytes))
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_as_bytes(pk: *const Bls24PkHandle) -> *const u8 {
  // SAFETY: the caller's guarantee for `pk`.
  unsafe { pk.as_ref() }.map_or(ptr::null(), |pk| pk.as_bytes(Bls24PublicKey::to_bytes).as_ptr())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_pk_free(pk: *mut Bls24PkHandle) {
  // SAFETY: the caller's guarantee for `pk`.
  unsafe { free(pk) };
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_as_bytes(sig: *const Bls24SigHandle) -> *const u8 {
  // SAFETY: the caller's guarantee for `sig`.
  unsafe { sig.as_ref() }.map_or(ptr::null(), |sig| sig.as_bytes(Bls24Signature::to_bytes).as_ptr())
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_sig_free(sig: *mut Bls24SigHandle) {
  // SAFETY: the caller's guarantee for `sig`.
  unsafe { free(sig) };
}

export! {
  fn dashpkc_bls24_sk_sign_digest(sk: *const SecretKey, digest: *const u8, out: *mut *mut Bls24SigHandle) {
    give(out, one(sk)?.sign_digest(array(digest)?)?)
  }

  fn dashpkc_bls24_sk_sign_message(sk: *const SecretKey, msg: *const u8, len: usize, out: *mut *mut Bls24SigHandle) {
    give(out, one(sk)?.sign_message(many(msg, len)?)?)
  }

  fn dashpkc_bls24_sk_prove_possession(sk: *const SecretKey, out: *mut *mut Bls24SigHandle) {
    give(out, one(sk)?.prove_possession()?)
  }

  fn dashpkc_bls24_pk_verify_digest(pk: *const Bls24PkHandle, digest: *const u8, sig: *const Bls24SigHandle) {
    Ok(point(pk)?.verify_digest(array(digest)?, point(sig)?)?)
  }

  fn dashpkc_bls24_pk_verify_message(pk: *const Bls24PkHandle, msg: *const u8, len: usize, sig: *const Bls24SigHandle) {
    Ok(point(pk)?.verify_message(many(msg, len)?, point(sig)?)?)
  }

  fn dashpkc_bls24_pk_verify_possession(pk: *const Bls24PkHandle, pop: *const Bls24SigHandle) {
    Ok(point(pk)?.verify_possession(point(pop)?)?)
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

  fn dashpkc_bls24_pk_add_tweak(pk: *const Bls24PkHandle, tweak: *const u8, out: *mut *mut Bls24PkHandle) {
    give(out, point(pk)?.add_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_pk_mul_tweak(pk: *const Bls24PkHandle, tweak: *const u8, out: *mut *mut Bls24PkHandle) {
    give(out, point(pk)?.mul_tweak(array(tweak)?)?)
  }

  fn dashpkc_bls24_pk_negate(pk: *const Bls24PkHandle, out: *mut *mut Bls24PkHandle) {
    give(out, point(pk)?.negate()?)
  }
}

export! {
  fn dashpkc_bls24_sk_aggregate(sks: *const SecretKey, n: usize, out: *mut SecretKey) {
    emit(out, SecretKey::aggregate(many(sks, n)?)?)
  }

  fn dashpkc_bls24_pk_aggregate(pks: *const *const Bls24PkHandle, n: usize, out: *mut *mut Bls24PkHandle) {
    give(out, Bls24PublicKey::aggregate(&points(pks, n)?)?)
  }

  fn dashpkc_bls24_sig_aggregate(sigs: *const *const Bls24SigHandle, n: usize, out: *mut *mut Bls24SigHandle) {
    give(out, Bls24Signature::aggregate(&points(sigs, n)?)?)
  }

  fn dashpkc_bls24_sig_sub_insecure(sig: *const Bls24SigHandle, other: *const Bls24SigHandle, out: *mut *mut Bls24SigHandle) {
    give(out, point(sig)?.sub_insecure(point(other)?)?)
  }

  fn dashpkc_bls24_sig_verify_batch_digests(
    pks: *const *const Bls24PkHandle,
    digests: *const u8,
    sigs: *const *const Bls24SigHandle,
    n: usize,
    statuses: *mut i32,
  ) {
    let (pks, digests, sigs) = (points(pks, n)?, many(digests.cast::<[u8; 32]>(), n)?, points(sigs, n)?);
    let items: Vec<_> = pks.iter().zip(digests).zip(sigs).map(|((pk, digest), sig)| (*pk, digest, sig)).collect();
    emit_all(statuses, &verify_batch_digests(&items, &mut RngOs)?)
  }

  fn dashpkc_bls24_sig_verify_aggregates_digests(
    sig: *const Bls24SigHandle,
    digests: *const u8,
    n_digests: usize,
    pks: *const *const Bls24PkHandle,
    n_pks: usize,
  ) {
    Ok(point(sig)?.verify_aggregates_digests(many(digests.cast::<[u8; 32]>(), n_digests)?, &points(pks, n_pks)?)?)
  }

  fn dashpkc_bls24_sig_verify_aggregates_messages(
    sig: *const Bls24SigHandle,
    msgs: *const u8,
    msg_lens: *const usize,
    n_msgs: usize,
    pks: *const *const Bls24PkHandle,
    n_pks: usize,
  ) {
    Ok(point(sig)?.verify_aggregates_messages(&messages(msgs, msg_lens, n_msgs)?, &points(pks, n_pks)?)?)
  }

  fn dashpkc_bls24_sig_fast_verify_aggregates_digest(
    sig: *const Bls24SigHandle,
    digest: *const u8,
    pks: *const *const Bls24PkHandle,
    n_pks: usize,
  ) {
    Ok(point(sig)?.fast_verify_aggregates_digest(array(digest)?, &points(pks, n_pks)?)?)
  }

  fn dashpkc_bls24_sig_fast_verify_aggregates_message(
    sig: *const Bls24SigHandle,
    msg: *const u8,
    len: usize,
    pks: *const *const Bls24PkHandle,
    n_pks: usize,
  ) {
    Ok(point(sig)?.fast_verify_aggregates_message(many(msg, len)?, &points(pks, n_pks)?)?)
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
    let shares = one(sk)?.split(threshold, many(ids, n)?, &mut RngOs)?;
    emit_all(out, &shares)
  }

  fn dashpkc_bls24_sk_derive_share(sks: *const SecretKey, n: usize, id: *const ShareId, out: *mut SecretKey) {
    emit(out, SecretKey::derive_share(many(sks, n)?, one(id)?)?)
  }

  fn dashpkc_bls24_sk_recover_shares(sks: *const SecretKey, ids: *const ShareId, n: usize, out: *mut SecretKey) {
    emit(out, SecretKey::recover_shares(many(sks, n)?, many(ids, n)?)?)
  }

  fn dashpkc_bls24_pk_derive_share(pks: *const *const Bls24PkHandle, n: usize, id: *const ShareId, out: *mut *mut Bls24PkHandle) {
    give(out, Bls24PublicKey::derive_share(&points(pks, n)?, &one(id)?.to_pkc())?)
  }

  fn dashpkc_bls24_pk_recover_shares(pks: *const *const Bls24PkHandle, ids: *const ShareId, n: usize, out: *mut *mut Bls24PkHandle) {
    let shares = shares(&points(pks, n)?, many(ids, n)?, Bls24PkShare::new);
    let refs: Vec<_> = shares.iter().collect();
    give(out, Bls24PublicKey::recover_shares(&refs)?)
  }

  fn dashpkc_bls24_pk_verify_batch_shares(
    id: *const ShareId,
    master_pks: *const *const Bls24PkHandle,
    master_lens: *const usize,
    shares: *const SecretKey,
    n: usize,
    statuses: *mut i32,
  ) {
    let lens = many(master_lens, n)?;
    let master_pks: Vec<_> = points(master_pks, total_len(lens)?)?.into_iter().copied().collect();
    let shares = parse_secrets(many(shares, n)?, SecretKey::parse)?;
    emit_all(statuses, &verify_batch_shares(one(id)?, &master_pks, lens, &shares, &mut RngOs)?)
  }

  fn dashpkc_bls24_sig_derive_share(sigs: *const *const Bls24SigHandle, n: usize, id: *const ShareId, out: *mut *mut Bls24SigHandle) {
    give(out, Bls24Signature::derive_share(&points(sigs, n)?, &one(id)?.to_pkc())?)
  }

  fn dashpkc_bls24_sig_recover_shares(sigs: *const *const Bls24SigHandle, ids: *const ShareId, n: usize, out: *mut *mut Bls24SigHandle) {
    let shares = shares(&points(sigs, n)?, many(ids, n)?, Bls24SigShare::new);
    let refs: Vec<_> = shares.iter().collect();
    give(out, Bls24Signature::recover_shares(&refs)?)
  }
}

export! {
  fn dashpkc_bls24_sk_dh_exchange(sk: *const SecretKey, peer: *const Bls24PkHandle, out: *mut Shared) {
    emit(out, one(sk)?.dh_exchange(point(peer)?)?)
  }
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_bls24_shared_zeroize(shared: *mut Shared) {
  // SAFETY: the caller's guarantee for `shared`, whose secret may be unset.
  unsafe { wipe(shared) };
}

export! {
  fn dashpkc_bls24_es_envelope_check(eph: *const Bls24PkHandle, ct: *const u8, len: usize) {
    point(eph)?;
    Ok(Bls24EsEnvelope::check_len(many(ct, len)?.len())?)
  }

  fn dashpkc_bls24_es_multi_envelope_check(eph: *const Bls24PkHandle, cts: *const u8, lens: *const usize, n: usize) {
    point(eph)?;
    check_recipients(n)?;
    let cts = messages(cts, lens, n)?;
    Ok(Bls24EsMultiEnvelope::check_lens(cts.iter().map(|ct| ct.len()))?)
  }

  fn dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256(
    pk: *const Bls24PkHandle,
    pt: *const u8,
    len: usize,
    aad: *const u8,
    aad_len: usize,
    eph_out: *mut *mut Bls24PkHandle,
    ct_out: *mut u8,
  ) {
    check_outputs(eph_out, ct_out, [len])?;
    let envelope =
      point(pk)?.encrypt_es_aes256gcm_hkdfsha256(many(pt, len)?, many(aad, aad_len)?, &mut RngOs)?;
    emit_envelope(eph_out, ct_out, envelope.ephemeral_pk(), &[envelope.ciphertext()])
  }

  fn dashpkc_bls24_pk_encrypt_multi_es_aes256gcm_hkdfsha256(
    recipients: *const *const Bls24PkHandle,
    n_recipients: usize,
    pts: *const u8,
    pt_lens: *const usize,
    n_pts: usize,
    aad: *const u8,
    aad_len: usize,
    eph_out: *mut *mut Bls24PkHandle,
    cts_out: *mut u8,
  ) {
    let recipients = points(recipients, n_recipients)?;
    if n_pts != n_recipients {
      return Err(Status::CountMismatch);
    }
    check_recipients(n_pts)?;
    let pts = messages(pts, pt_lens, n_pts)?;
    check_outputs(eph_out, cts_out, pts.iter().map(|pt| pt.len()))?;
    let multi = Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(
      &recipients,
      &pts,
      many(aad, aad_len)?,
      &mut RngOs,
    )?;
    emit_envelope(eph_out, cts_out, multi.ephemeral_pk(), multi.ciphertexts())
  }

  fn dashpkc_bls24_sk_decrypt_es_aes256gcm_hkdfsha256(
    sk: *const SecretKey,
    eph: *const Bls24PkHandle,
    ct: *const u8,
    len: usize,
    index: usize,
    aad: *const u8,
    aad_len: usize,
    pt_out: *mut u8,
  ) {
    let envelope = envelope(point(eph)?, many(ct, len)?)?;
    let plaintext = one(sk)?.decrypt_es_aes256gcm_hkdfsha256(&envelope, index, many(aad, aad_len)?)?;
    emit_all(pt_out, &plaintext)
  }

  fn dashpkc_bls24_sk_decrypt_multi_es_aes256gcm_hkdfsha256(
    sk: *const SecretKey,
    eph: *const Bls24PkHandle,
    cts: *const u8,
    lens: *const usize,
    n: usize,
    index: usize,
    aad: *const u8,
    aad_len: usize,
    pt_out: *mut u8,
  ) {
    let eph = point(eph)?;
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
  eph_out: *const *mut Bls24PkHandle,
  cts_out: *const u8,
  pt_lens: impl IntoIterator<Item = usize>,
) -> Result<(), Status> {
  let len = pt_lens
    .into_iter()
    .try_fold(0usize, |sum, pt| sum.checked_add(pt)?.checked_add(BLS24_TAG_LEN))
    .ok_or(Status::EnvelopeTooLarge)?;
  let (eph_at, cts_at) = (eph_out.addr(), cts_out.addr());
  let overlaps =
    len != 0 && eph_at < cts_at.saturating_add(len) && cts_at < eph_at.saturating_add(size_of::<*mut Bls24PkHandle>());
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
/// `cts`. Unless null, `eph_out` points to a writable, aligned pointer and
/// `cts_out` to as many writable bytes as `cts` hold together.
unsafe fn emit_envelope(
  eph_out: *mut *mut Bls24PkHandle,
  cts_out: *mut u8,
  eph: &Bls24PublicKey,
  cts: &[impl AsRef<[u8]>],
) -> Result<(), Status> {
  // SAFETY: the caller's guarantee for `eph_out`.
  unsafe { give(eph_out, *eph)? };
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

  use dash_pkc::bls::BLS_ID_LEN;
  use dash_pkc::bls24::{BLS24_PK_LEN, BLS24_SK_LEN};
  use dash_pkc::dh::{BLS24_MAX_ENVELOPE_LEN, BLS24_MAX_MULTI_RECIPIENTS};
  use rstest::rstest;

  use core::mem::MaybeUninit;

  /// Bytes sealing adds to a plaintext.
  const TAG_LEN: usize = 16;

  /// Parses the secret key of a small scalar and derives its public key.
  fn key(scalar: u8) -> (SecretKey, Box<Bls24PkHandle>) {
    let mut bytes = [0; BLS24_SK_LEN];
    bytes[BLS24_SK_LEN - 1] = scalar;
    let mut sk = MaybeUninit::uninit();
    let mut pk = ptr::null_mut();
    // SAFETY: `bytes` holds a whole encoding, each export writes its slot
    // before the slot is read, and the box takes over the key.
    unsafe {
      assert_eq!(dashpkc_bls24_sk_from_bytes(bytes.as_ptr(), sk.as_mut_ptr()), 0);
      assert_eq!(dashpkc_bls24_sk_public_key(sk.as_ptr(), &raw mut pk), 0);
      (sk.assume_init(), Box::from_raw(pk))
    }
  }

  #[test]
  fn batch_reports_each_item() {
    let ((sk1, pk1), (sk2, pk2)) = (key(1), key(2));
    let digests: [[u8; 32]; 4] = core::array::from_fn(|index| [index as u8; 32]);
    let pks = [&pk1, &pk1, &pk2, &pk1].map(|pk| &raw const **pk);
    let sigs = [(&sk1, 0), (&sk1, 0), (&sk2, 2), (&sk2, 3)].map(|(sk, index)| {
      let mut sig = ptr::null_mut();
      // SAFETY: the digest holds 32 bytes, the export writes `sig` before it
      // is read, and the box takes over the signature.
      unsafe {
        assert_eq!(
          dashpkc_bls24_sk_sign_digest(sk, digests[index].as_ptr(), &raw mut sig),
          0
        );
        Box::from_raw(sig)
      }
    });
    let sigs = sigs.each_ref().map(|sig| &raw const **sig);
    let mut statuses = [-1; 4];
    // SAFETY: each array holds four items, and the export writes four
    // statuses.
    let status = unsafe {
      dashpkc_bls24_sig_verify_batch_digests(
        pks.as_ptr(),
        digests.as_ptr().cast(),
        sigs.as_ptr(),
        4,
        statuses.as_mut_ptr(),
      )
    };
    assert_eq!(status, 0);
    let failed = Status::VerifyFailed as i32;
    assert_eq!(statuses, [0, failed, 0, failed]);
  }

  /// The polynomials 1 + 2x and 2 + x + x^2 are 5 and 8 at 2.
  #[test]
  fn share_batch_reports_each_dealer() {
    let [(sk5, _), (sk7, _), (sk8, _)] = [5, 7, 8].map(key);
    let [(_, pk1), (_, pk2)] = [1, 2].map(key);
    let mut bytes = [0u8; BLS_ID_LEN];
    bytes[BLS_ID_LEN - 1] = 2;
    let id = bytes.as_ptr().cast::<ShareId>();
    let master_pks = [&pk1, &pk2, &pk2, &pk1, &pk1, &pk1, &pk1, &pk2].map(|pk| &raw const **pk);
    let lens = [2, 3, 1, 2];
    let shares = [sk5, sk8.clone(), sk8, sk7];
    let verify = |lens: &[usize; 4], statuses: *mut i32| {
      // SAFETY: the id holds its bytes, each list holds the items its count
      // names, and `statuses` is null or holds four slots.
      unsafe {
        dashpkc_bls24_pk_verify_batch_shares(id, master_pks.as_ptr(), lens.as_ptr(), shares.as_ptr(), 4, statuses)
      }
    };
    let mut statuses = [-1; 4];
    assert_eq!(verify(&lens, statuses.as_mut_ptr()), 0);
    let (few, failed) = (Status::InsufficientCoefficients as i32, Status::VerifyFailed as i32);
    assert_eq!(statuses, [0, 0, few, failed]);

    let refused = Status::FfiInvalidInput as i32;
    assert_eq!(verify(&lens, ptr::null_mut()), refused);
    assert_eq!(verify(&[usize::MAX, 1, 0, 0], statuses.as_mut_ptr()), refused);
  }

  #[test]
  fn a_point_keeps_the_encoding_it_has() {
    let (_, made) = key(1);
    let mut parsed = ptr::null_mut();
    // SAFETY: each key outlives the borrow of its encoding, which spans
    // `BLS24_PK_LEN` bytes, and the box takes over the parsed key.
    unsafe {
      let encoded = dashpkc_bls24_pk_as_bytes(&*made);
      assert_eq!(dashpkc_bls24_pk_from_bytes(encoded, &raw mut parsed), 0);
      let parsed = Box::from_raw(parsed);
      let kept = array::<BLS24_PK_LEN>(dashpkc_bls24_pk_as_bytes(&*parsed));
      assert_eq!(kept, Ok(&parsed.as_point().to_bytes()));
      assert_eq!(kept, array(encoded));
    }
  }

  #[test]
  fn null_points_are_refused() {
    let (_, pk) = key(1);
    let list = [&raw const *pk, ptr::null()];
    let mut out = ptr::null_mut();
    let refused = Status::FfiInvalidInput as i32;
    // SAFETY: null is accepted wherever the contract says it is refused, and
    // the last call writes no key without a slot.
    unsafe {
      assert_eq!(dashpkc_bls24_pk_aggregate(list.as_ptr(), 2, &raw mut out), refused);
      assert_eq!(dashpkc_bls24_pk_negate(ptr::null(), &raw mut out), refused);
      assert_eq!(dashpkc_bls24_pk_negate(&*pk, ptr::null_mut()), refused);
      assert!(dashpkc_bls24_pk_as_bytes(ptr::null()).is_null());
      dashpkc_bls24_pk_free(out);
    }
    assert!(out.is_null());
  }

  #[test]
  fn envelope_refuses_a_ciphertext_overlapping_its_key() {
    /// A key slot followed by spare bytes, so a ciphertext starting inside
    /// the key has room for its whole length.
    #[repr(C)]
    struct Slots {
      eph: MaybeUninit<*mut Bls24PkHandle>,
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
          &*pk,
          ptr::null(),
          0,
          ptr::null(),
          0,
          base.cast::<*mut Bls24PkHandle>(),
          ct_out,
        )
      }
    };

    assert_eq!(seal(base), Status::FfiInvalidInput as i32);
    assert_eq!(
      seal(base.wrapping_add(size_of::<*mut Bls24PkHandle>() - 1)),
      Status::FfiInvalidInput as i32
    );
    assert_eq!(seal(base.wrapping_add(size_of::<*mut Bls24PkHandle>())), 0);
    // SAFETY: the last call wrote the key, which this frees once.
    unsafe { dashpkc_bls24_pk_free(slots.eph.assume_init()) };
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
        dashpkc_bls24_es_envelope_check(&*pk, cts.as_ptr(), len),
        dashpkc_bls24_es_multi_envelope_check(&*pk, cts.as_ptr(), lens.as_ptr(), lens.len()),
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
    let mut eph = ptr::null_mut();
    let seal = |eph_out: *mut *mut Bls24PkHandle, ct_out: *mut u8| {
      // SAFETY: `pt` holds `pt.len()` bytes, `eph_out` a pointer, and
      // `ct_out` the ciphertext, or overlaps `eph_out` for the refusal.
      unsafe {
        dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256(&*pk, pt.as_ptr(), pt.len(), ptr::null(), 0, eph_out, ct_out)
      }
    };

    assert_eq!(
      seal(ct.as_mut_ptr().cast(), ct.as_mut_ptr()),
      Status::FfiInvalidInput as i32
    );
    assert_eq!(seal(&raw mut eph, ct.as_mut_ptr()), Status::EnvelopeTooLarge as i32);
  }

  #[test]
  fn multi_envelope_opens_each_recipient_through_the_exports() {
    let ((sk1, pk1), (sk2, pk2)) = (key(1), key(2));
    let (recipients, aad) = ([&raw const *pk1, &raw const *pk2], *b"aad");
    let (pts, pt_lens) = ([1u8, 2, 3, 4, 5], [2usize, 3]);
    let ct_lens = pt_lens.map(|len| len + TAG_LEN);
    let mut eph = ptr::null_mut();
    let mut cts = [0u8; 5 + 2 * TAG_LEN];
    let mut pt = [0u8; 3];

    let open = |sk: &SecretKey, eph: &Bls24PkHandle, cts: &[u8], n, index, pt: &mut [u8; 3]| {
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

    // SAFETY: every pointer covers the bytes its length names, `cts` holds both
    // plaintexts and a tag for each, and the box takes over the key.
    let eph = unsafe {
      let sealed = dashpkc_bls24_pk_encrypt_multi_es_aes256gcm_hkdfsha256(
        recipients.as_ptr(),
        recipients.len(),
        pts.as_ptr(),
        pt_lens.as_ptr(),
        pt_lens.len(),
        aad.as_ptr(),
        aad.len(),
        &raw mut eph,
        cts.as_mut_ptr(),
      );
      assert_eq!(sealed, 0);
      Box::from_raw(eph)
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
}
