//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Batch verification of BLS24-509 signatures.

use super::public_ops::Bls24PublicKey;
use super::sig_ops::Bls24Signature;
use crate::bls::BlsError;
use crate::prelude::*;

use bells::p509::{B24509PublicKey, B24509Signature};
use rand_core::CryptoRng;

impl Bls24Signature {
  /// Verify of each item of a key, a 32-byte hashed message and its
  /// signature, with one pairing check for all. An item takes a weight of
  /// 128 bits of `rng`, and a batch that fails is halved to find its failures.
  ///
  /// The output of `rng` must be unpredictable to whoever made the items.
  ///
  /// Returns the result of [`Bls24PublicKey::verify_digest`] for each item.
  pub fn verify_batch_digests<R: CryptoRng + ?Sized>(
    items: &[(&Bls24PublicKey, &[u8; 32], &Self)],
    rng: &mut R,
  ) -> Vec<Result<(), BlsError>> {
    let inner: Vec<(&B24509PublicKey, &[u8], &B24509Signature)> = items
      .iter()
      .map(|(pk, digest, sig)| (&pk.0, digest.as_slice(), &sig.0))
      .collect();
    B24509Signature::verify_batch(&inner, rng)
      .into_iter()
      .map(|result| result.map_err(|_| BlsError::VerifyFailed))
      .collect()
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::bls24::Bls24SecretKey;
  use crate::tests::bls24::SEEDS;

  use rstest::rstest;

  /// A batch reports each item as verifying it alone would.
  #[rstest]
  fn batches_agree_with_single_verification() {
    let sks: Vec<_> = SEEDS
      .iter()
      .map(|seed| Bls24SecretKey::from_ikm(seed).unwrap())
      .collect();
    let pks: Vec<_> = sks.iter().map(Bls24SecretKey::public_key).collect();
    let digests: Vec<[u8; 32]> = (0u8..3).map(|i| [i; 32]).collect();
    let mut sigs: Vec<_> = sks.iter().zip(&digests).map(|(sk, d)| sk.sign_digest(d)).collect();
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let items: Vec<_> = pks
      .iter()
      .zip(&digests)
      .zip(&sigs)
      .map(|((pk, d), sig)| (pk, d, sig))
      .collect();
    assert_eq!(
      Bls24Signature::verify_batch_digests(&items, &mut rng),
      [Ok(()), Ok(()), Ok(())]
    );
    sigs[1] = sks[1].sign_digest(&[9; 32]);
    let items: Vec<_> = pks
      .iter()
      .zip(&digests)
      .zip(&sigs)
      .map(|((pk, d), sig)| (pk, d, sig))
      .collect();
    assert_eq!(
      Bls24Signature::verify_batch_digests(&items, &mut rng),
      [Ok(()), Err(BlsError::VerifyFailed), Ok(())]
    );
    assert_eq!(Bls24Signature::verify_batch_digests(&[], &mut rng), []);
  }
}
