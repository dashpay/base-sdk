//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! What BLS12-381 operations take from the stack.

#![cfg(all(feature = "bls", any(target_os = "linux", target_os = "macos")))]
#![expect(clippy::unwrap_used, reason = "test code")]

use dash_pkc::bls::{BlsScIetf, BlsShareId};
use dash_pkc::bls12::{Bls12PublicKey, Bls12SecretKey, Bls12Signature};
use dash_types::Numeric;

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
    let id = BlsShareId::from_lendian([3; 32]);
    let pk_sum = Bls12PublicKey::derive_share(&[&pk; 31], &id).unwrap();
    (pk_sum, Bls12Signature::derive_share(&[&sig; 31], &id).unwrap())
  };
  assert_eq!(on_stack(64 * 1024, sums), sums());
}
