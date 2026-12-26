//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS12-381 operations that stay on the calling thread.

#![cfg(all(feature = "bls", target_os = "linux"))]
#![expect(clippy::unwrap_used, reason = "test code")]

use dash_pkc::bls::BlsScChia;
use dash_pkc::bls12::Bls12SecretKey;

fn thread_count() -> usize {
  std::fs::read_dir("/proc/self/task").unwrap().count()
}

/// The thread pool of blst panics where the system refuses it a thread. The
/// pool lasts for the whole process, so these operations share one test.
#[test]
fn small_operations_start_no_threads() {
  let digest = [1; 32];
  let before = thread_count();

  let sk = Bls12SecretKey::<BlsScChia>::from_ikm(&[7; 32]).unwrap();
  sk.public_key()
    .verify_digest(&digest, &sk.sign_digest(&digest))
    .unwrap();
  assert_eq!(thread_count(), before, "Chia verification");
}
