//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! What BLS12-381 operations take from the stack and leave on it.

#![cfg(all(feature = "bls", any(target_os = "linux", target_os = "macos")))]
#![expect(clippy::unwrap_used, unsafe_code, reason = "test code that reads the stack")]

use dash_dev::rng::RngSeeded;
use dash_pkc::__deps::blst::blst_p1;
use dash_pkc::bls::{BlsBlinding, BlsError, BlsScChia, BlsScIetf, BlsScheme};
use dash_pkc::bls12::{Bls12PublicKey, Bls12SecretKey, Bls12Signature};
use rstest::rstest;

use std::thread;

/// Runs `operation` on a thread with a stack of `size` bytes.
fn on_stack<T: Send + 'static>(size: usize, operation: impl FnOnce() -> T + Send + 'static) -> T {
  let thread = thread::Builder::new().stack_size(size).spawn(operation).unwrap();
  thread.join().unwrap()
}

/// The tables of the longest sum that stays on the calling thread take up to
/// 140 KiB, which belong on the heap.
#[test]
fn sums_fit_a_64k_thread_stack() {
  let sk = Bls12SecretKey::<BlsScIetf>::from_ikm(&[7; 32]).unwrap();
  let (pk, sig) = (sk.public_key(), sk.sign_digest(&[1; 32]));
  let sums = move || {
    let pk_sum = Bls12PublicKey::secure_aggregate(&[&pk; 31]).unwrap();
    (
      pk_sum,
      Bls12Signature::secure_aggregate(&[&sig; 31], &[&pk; 31]).unwrap(),
    )
  };
  assert_eq!(on_stack(64 * 1024, sums), sums());
}

/// A Diffie-Hellman product and the wipe after it take 33 KiB between them.
#[test]
fn shared_keys_fit_a_48k_thread_stack() {
  let sk = Bls12SecretKey::<BlsScIetf>::from_ikm(&[7; 32]).unwrap();
  let pk = Bls12SecretKey::<BlsScIetf>::from_ikm(&[8; 32]).unwrap().public_key();
  let shared = sk.dh_exchange(&pk).unwrap();
  on_stack(48 * 1024, move || assert_eq!(sk.dh_exchange(&pk).unwrap(), shared));
}

/// Length of the stack that [`residue`] reads.
const RESIDUE_LEN: usize = 128 * 1024;

/// Calls `operation` in a frame well below the reader's own.
#[inline(never)]
fn call_below<S, T>(operation: fn(&S) -> T, state: &S) -> T {
  let pad = std::hint::black_box([0u8; 4096]);
  let out = operation(state);
  std::hint::black_box(&pad);
  out
}

/// The result of `operation` and the stack that it leaves behind.
///
/// Dropping `state` would write over some of it, so the caller gets it back.
fn residue<S: Send + 'static, T: Send + 'static>(state: S, operation: fn(&S) -> T) -> (S, T, Vec<u8>) {
  on_stack(1024 * 1024, move || {
    let mut stack = vec![0u8; RESIDUE_LEN];
    let out = call_below(operation, &state);
    let frame = 0u8;
    let top = std::hint::black_box(&raw const frame) as usize;
    let bottom = std::ptr::with_exposed_provenance::<u8>(top - RESIDUE_LEN);
    // The stack of the thread is mapped well past `RESIDUE_LEN`.
    unsafe { std::ptr::copy_nonoverlapping(bottom, stack.as_mut_ptr(), RESIDUE_LEN) };
    (state, out, stack)
  })
}

/// Neither the shared point nor its encoding, which starts with the key of an
/// envelope, stays on the stack.
///
/// The operations of the scheme are called directly, as the methods on keys go
/// on to write over some of the stack.
fn assert_shared_secrets_are_wiped<S: BlsScheme + 'static>()
where
  S::InnerSk: Send,
  S::InnerPk: Send,
{
  let keys = [[7; 32], [8; 32]].map(|ikm| {
    let sk = S::sk_from_ikm(&ikm).unwrap();
    let pk = S::derive_pk(&sk);
    (sk, pk)
  });
  let (keys, sealed, after_encrypt) = residue(keys, |[(eph_sk, _), (_, pk)]| {
    S::encrypt_es_aes256cbc_unauth_rawdh_as::<S>(eph_sk, pk, &<[u8; 16]>::default(), &[9; 32]).unwrap()
  });
  let ((keys, _), opened, after_decrypt) = residue((keys, sealed), |([(_, eph_pk), (sk, _)], sealed)| {
    S::decrypt_es_aes256cbc_unauth_rawdh_as::<S>(sk, eph_pk, &<[u8; 16]>::default(), sealed).unwrap()
  });
  assert_eq!(*opened, [9; 32]);

  let [(eph_sk, _), (_, pk)] = &keys;
  let shared = S::dh_exchange(eph_sk, pk).unwrap();
  let point = blst_p1::from(S::pk_to_g1(&shared).unwrap());
  let x: Vec<u8> = point.x.l.iter().flat_map(|limb| limb.to_ne_bytes()).collect();
  for (secret, name) in [(&S::pk_to_bytes(&shared)[..32], "key"), (&x[..], "point")] {
    for (stack, operation) in [(&after_encrypt, "encryption"), (&after_decrypt, "decryption")] {
      let at = stack
        .windows(16)
        .position(|bytes| secret.windows(16).any(|part| part == bytes));
      assert_eq!(at.map(|at| RESIDUE_LEN - at), None, "{name} after {operation}");
    }
  }
}

/// The key that `dh_exchange` returns is the one copy of the shared point or
/// of its encoding, so nothing of either stays once the caller drops it.
fn assert_shared_keys_are_wiped<S: BlsScheme + 'static>()
where
  Bls12SecretKey<S>: Send,
  Bls12PublicKey<S>: Send,
{
  let sk = Bls12SecretKey::<S>::from_ikm(&[7; 32]).unwrap();
  let pk = Bls12SecretKey::<S>::from_ikm(&[8; 32]).unwrap().public_key();
  // The result drops where `dh_exchange` wrote it, as a move would copy it.
  let ((sk, pk), found, stack) = residue((sk, pk), |(sk, pk)| sk.dh_exchange(pk).is_ok());
  assert!(found);

  let shared = sk.dh_exchange(&pk).unwrap();
  let point = S::pk_to_g1(&S::pk_from_bytes(shared.as_bytes()).unwrap()).unwrap();
  let x: Vec<u8> = blst_p1::from(point)
    .x
    .l
    .iter()
    .flat_map(|limb| limb.to_ne_bytes())
    .collect();
  for (secret, name) in [(&shared.as_bytes()[..], "key"), (&x[..], "point")] {
    let at = stack
      .windows(16)
      .position(|bytes| secret.windows(16).any(|part| part == bytes));
    assert_eq!(at.map(|at| RESIDUE_LEN - at), None, "{name}");
  }
}

/// The key that `dh_bytes_as` returns in the layout of scheme `T` is the one
/// copy of the shared point or of its encoding as well.
fn assert_shared_layouts_are_wiped<S: BlsScheme + 'static, T: BlsScheme>()
where
  S::InnerSk: Send,
  S::InnerPk: Send,
{
  let sk = S::sk_from_ikm(&[7; 32]).unwrap();
  let pk = S::derive_pk(&S::sk_from_ikm(&[8; 32]).unwrap());
  // The result drops where `dh_bytes_as` wrote it, as a move would copy it.
  let ((sk, pk), found, stack) = residue((sk, pk), |(sk, pk)| S::dh_bytes_as::<T>(sk, pk).is_ok());
  assert!(found);

  let shared = S::dh_bytes_as::<T>(&sk, &pk).unwrap();
  let point = blst_p1::from(S::pk_to_g1(&S::dh_exchange(&sk, &pk).unwrap()).unwrap());
  let x: Vec<u8> = point.x.l.iter().flat_map(|limb| limb.to_ne_bytes()).collect();
  for (secret, name) in [(&shared.as_bytes()[..], "key"), (&x[..], "point")] {
    let at = stack
      .windows(16)
      .position(|bytes| secret.windows(16).any(|part| part == bytes));
    assert_eq!(at.map(|at| RESIDUE_LEN - at), None, "{name}");
  }
}

#[rstest]
#[case::chia(assert_shared_keys_are_wiped::<BlsScChia>)]
#[case::ietf(assert_shared_keys_are_wiped::<BlsScIetf>)]
#[case::chia_as_ietf(assert_shared_layouts_are_wiped::<BlsScChia, BlsScIetf>)]
#[case::ietf_as_chia(assert_shared_layouts_are_wiped::<BlsScIetf, BlsScChia>)]
fn shared_keys_are_wiped(#[case] assertion: fn()) {
  assertion();
}

/// The factor that `blind` returns is its one copy, so nothing of the scalar
/// or of its encoding stays once the caller drops it.
#[test]
fn blinding_factors_are_wiped() {
  type Key = Bls12PublicKey<BlsScIetf>;
  /// A factor for `pk`, which the seed of the generator fixes.
  fn blind(pk: &Key) -> Result<BlsBlinding<Key>, BlsError> {
    let blinded = BlsBlinding::blind(pk, b"DASH_PKC_TEST_BLIND_", b"abc", &mut RngSeeded(7));
    blinded.map(|(blinding, _)| blinding)
  }
  /// The scalar as the factor holds it.
  fn scalar(blinding: &BlsBlinding<Key>) -> Vec<u8> {
    let bytes = std::ptr::from_ref(blinding).cast::<u8>();
    unsafe { std::slice::from_raw_parts(bytes, size_of::<BlsBlinding<Key>>()) }.to_vec()
  }

  let pk = Bls12SecretKey::<BlsScIetf>::from_ikm(&[7; 32]).unwrap().public_key();
  let blinding = blind(&pk).unwrap();
  let (encoding, scalar) = (blinding.to_bytes().to_vec(), scalar(&blinding));
  assert_eq!(scalar.len(), 32);
  // The result drops where `blind` wrote it, as a move would copy it.
  let (_, made, stack) = residue(pk, |pk| {
    BlsBlinding::blind(pk, b"DASH_PKC_TEST_BLIND_", b"abc", &mut RngSeeded(7)).is_ok()
  });
  assert!(made);
  for (secret, name) in [(&encoding, "encoding"), (&scalar, "scalar")] {
    let at = stack
      .windows(16)
      .position(|bytes| secret.windows(16).any(|part| part == bytes));
    assert_eq!(at.map(|at| RESIDUE_LEN - at), None, "{name}");
  }
}

#[rstest]
#[case::chia(assert_shared_secrets_are_wiped::<BlsScChia>)]
#[case::ietf(assert_shared_secrets_are_wiped::<BlsScIetf>)]
fn shared_secrets_are_wiped(#[case] assertion: fn()) {
  assertion();
}
