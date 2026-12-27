//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Batch verification of BLS24-509 signatures and secret key shares.

use super::public_ops::Bls24PublicKey;
use super::secret_ops::Bls24SecretKey;
use super::share_ops::id_scalar;
use super::sig_ops::Bls24Signature;
use crate::bls::{admit_share, impl_batch, verify_admitted, BlsError, BlsShareId, SharePoints};
use crate::prelude::*;

use bells::p509::{B24509PublicKey, B24509Signature, B24509G2};
use rand_core::TryCryptoRng;

impl Bls24Signature {
  /// Verify of each item of a key, a 32-byte hashed message and its
  /// signature, with one pairing check for all. An item takes a weight of
  /// 128 bits of `rng`, and a batch that fails is halved to find its failures.
  ///
  /// The output of `rng` must be unpredictable to whoever made the items.
  ///
  /// Returns the result of [`Bls24PublicKey::verify_digest`] for each item.
  ///
  /// # Errors
  ///
  /// Returns the failure of `rng`.
  pub fn verify_batch_digests<R: TryCryptoRng + ?Sized>(
    items: &[(&Bls24PublicKey, &[u8; 32], &Self)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), BlsError>>, R::Error> {
    let inner: Vec<(&B24509PublicKey, &[u8], &B24509Signature)> = items
      .iter()
      .map(|(pk, digest, sig)| (&pk.0, digest.as_slice(), &sig.0))
      .collect();
    let results = B24509Signature::verify_batch(&inner, rng)?;
    Ok(
      results
        .into_iter()
        .map(|result| result.map_err(|_| BlsError::VerifyFailed))
        .collect(),
    )
  }
}

impl Bls24PublicKey {
  /// Verifies secret key shares made for `id`, each against the master public
  /// keys of its dealer, with weights of 128 bits of `rng` that check all of
  /// them together. A batch that fails is halved to find its failures.
  ///
  /// The output of `rng` must be unpredictable to whoever made the items.
  ///
  /// Each result is `InsufficientCoefficients` for fewer than two master keys,
  /// `InvalidSecretKey` for a share of zero, `InvalidPublicKey` for a master
  /// key at infinity, or `VerifyFailed` for a share off the polynomial of its
  /// dealer.
  ///
  /// # Errors
  ///
  /// Returns `ZeroScalar` on the id zero, or `EntropyUnavailable` when `rng`
  /// fails.
  pub fn verify_batch_shares<R: TryCryptoRng + ?Sized>(
    id: &BlsShareId,
    items: &[(&[Self], &Bls24SecretKey)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), BlsError>>, BlsError> {
    let x = id_scalar(id)?;
    let points = items.iter().map(|(master_pks, share)| {
      let share = *share.public_key().0.as_point();
      admit_share(master_pks.len(), &share)?;
      let coefficients: Vec<B24509G2> = master_pks.iter().map(|pk| *pk.0.as_point()).collect();
      if coefficients.iter().any(B24509G2::is_infinity) {
        return Err(BlsError::InvalidPublicKey);
      }
      Ok((coefficients, share))
    });
    let points: Vec<Result<SharePoints<B24509G2>, BlsError>> = points.collect();
    verify_admitted(&x, points, rng)
  }
}

impl_batch!(Bls24PublicKey, Bls24SecretKey, Bls24Signature);

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::tests::bls::make_id;
  use crate::tests::bls24::SEEDS;

  use dash_dev::rng::RngSeeded;
  use rstest::rstest;
  use zeroize::Zeroize;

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
    let mut rng = RngSeeded(5);
    let items: Vec<_> = pks
      .iter()
      .zip(&digests)
      .zip(&sigs)
      .map(|((pk, d), sig)| (pk, d, sig))
      .collect();
    assert_eq!(
      Bls24Signature::verify_batch_digests(&items, &mut rng),
      Ok(vec![Ok(()), Ok(()), Ok(())])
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
      Ok(vec![Ok(()), Err(BlsError::VerifyFailed), Ok(())])
    );
    assert_eq!(Bls24Signature::verify_batch_digests(&[], &mut rng), Ok(vec![]));
  }

  /// A master key at infinity is refused as deriving a share from it is, even
  /// for a share on the polynomial.
  #[rstest]
  fn shares_refuse_master_keys_at_infinity() {
    let id = make_id(1);
    let share = Bls24SecretKey::from_ikm(&SEEDS[0]).unwrap();
    let mut wiped = share.clone();
    wiped.0.zeroize();
    let master_pks = [share.public_key(), wiped.public_key()];
    let refused = Err(BlsError::InvalidPublicKey);
    let derived = Bls24PublicKey::derive_share(&[&master_pks[0], &master_pks[1]], &id);
    assert_eq!(derived.map(|_| ()), refused);
    let items = [(master_pks.as_slice(), &share)];
    let verified = Bls24PublicKey::verify_batch_shares(&id, &items, &mut RngSeeded(7));
    assert_eq!(verified, Ok(vec![refused]));
  }
}
