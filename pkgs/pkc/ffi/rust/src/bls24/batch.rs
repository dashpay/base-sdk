//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Verification of many signatures at once.

use crate::prelude::*;
use crate::status::{code, Status};

use dash_pkc::bls24::{Bls24PublicKey, Bls24Signature};
use rand_core::TryCryptoRng;

/// Verifies each item of a key, a digest and a signature, with one pairing
/// check for all.
///
/// Returns the status of each item, zero for one that verifies.
///
/// # Errors
///
/// Returns `EntropyUnavailable` when `rng` fails.
pub(crate) fn verify_batch_digests(
  items: &[(&Bls24PublicKey, &[u8; 32], &Bls24Signature)],
  rng: &mut impl TryCryptoRng,
) -> Result<Vec<i32>, Status> {
  let results = Bls24Signature::verify_batch_digests(items, rng).map_err(|_| Status::EntropyUnavailable)?;
  Ok(
    results
      .into_iter()
      .map(|result| code(result.map_err(Status::from)))
      .collect(),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  use dash_dev::rng::{RngFailAfter, RngXkcd221};
  use dash_pkc::bls24::Bls24SecretKey;

  #[test]
  fn a_failed_draw_ends_the_batch() -> Result<(), Status> {
    let sk = Bls24SecretKey::from_ikm(&[7; 32])?;
    let pk = sk.public_key();
    let (digests, sigs) = ([[1; 32], [2; 32]], [1, 2].map(|byte| sk.sign_digest(&[byte; 32])));
    let items = [(&pk, &digests[0], &sigs[0]), (&pk, &digests[1], &sigs[1])];
    let verify = |draws| verify_batch_digests(&items, &mut RngFailAfter::new(draws, RngXkcd221));
    assert_eq!(verify(0), Err(Status::EntropyUnavailable));
    assert_eq!(verify(usize::MAX), Ok(Vec::from([0, 0])));
    Ok(())
  }
}
