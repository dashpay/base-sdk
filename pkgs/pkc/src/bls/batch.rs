//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Batch verification over any BLS curve.

use super::{BlsError, BlsShareId};
use crate::prelude::*;
use crate::sealed::Sealed;

use bells::util::batch;
use bells::util::MultiScalarMul;
use ff::PrimeField;
use group::Group;
use rand_core::TryCryptoRng;

/// The coefficients of a dealer and the point of the share it made.
pub(crate) type SharePoints<G> = (Vec<G>, G);

/// Refuses an item of `coefficients` master keys and the point `share` that no
/// check of its polynomial can accept.
///
/// # Errors
///
/// Returns `InsufficientCoefficients` for fewer than two master keys and
/// `InvalidSecretKey` for a share of zero.
pub(crate) fn admit_share<G: Group>(coefficients: usize, share: &G) -> Result<(), BlsError> {
  if coefficients < 2 {
    return Err(BlsError::InsufficientCoefficients);
  }
  if bool::from(share.is_identity()) {
    return Err(BlsError::InvalidSecretKey);
  }
  Ok(())
}

/// Checks the items that hold points together, and keeps the errors of the
/// items refused before.
///
/// # Errors
///
/// Returns `EntropyUnavailable` when `rng` fails.
pub(crate) fn verify_admitted<G, R>(
  id: &G::Scalar,
  items: Vec<Result<SharePoints<G>, BlsError>>,
  rng: &mut R,
) -> Result<Vec<Result<(), BlsError>>, BlsError>
where
  G: MultiScalarMul,
  G::Scalar: PrimeField,
  R: TryCryptoRng + ?Sized,
{
  let admitted = items.iter().flatten();
  let points: Vec<(&[G], G)> = admitted.map(|(coeffs, share)| (coeffs.as_slice(), *share)).collect();
  let mut verified = batch::verify_shares(id, &points, rng)
    .map_err(|_| BlsError::EntropyUnavailable)?
    .into_iter();
  let results = items.into_iter().map(|item| {
    item.and_then(|_| match verified.next() {
      Some(true) => Ok(()),
      _ => Err(BlsError::VerifyFailed),
    })
  });
  Ok(results.collect())
}

/// A public key type whose curve verifies signatures and secret key shares in
/// batches.
///
/// The output of `rng` must be unpredictable to whoever made the items, as a
/// maker who knows the weights of a batch can have it accept failing items.
pub trait BlsBatch: Sealed + Sized {
  /// Secret key of the curve.
  type SecretKey;
  /// Signature of the curve.
  type Signature;

  /// Verifies each item of a key, a 32-byte hashed message and its signature.
  ///
  /// # Errors
  ///
  /// Returns the failure of `rng`.
  fn verify_digests<R: TryCryptoRng + ?Sized>(
    items: &[(&Self, &[u8; 32], &Self::Signature)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), BlsError>>, R::Error>;

  /// Verifies secret key shares made for `id`, each against the master public
  /// keys of its dealer.
  ///
  /// # Errors
  ///
  /// Returns `ZeroScalar` on an id that is zero in the scalar field, or
  /// `EntropyUnavailable` when `rng` fails.
  fn verify_shares<R: TryCryptoRng + ?Sized>(
    id: &BlsShareId,
    items: &[(&[Self], &Self::SecretKey)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), BlsError>>, BlsError>;
}

/// Implements [`BlsBatch`] for a public key, over the batch methods of its
/// curve.
macro_rules! impl_batch {
  ($pk:ty, $sk:ty, $sig:ty) => {
    impl $crate::sealed::Sealed for $pk {}

    impl $crate::bls::BlsBatch for $pk {
      type SecretKey = $sk;
      type Signature = $sig;

      fn verify_digests<R: $crate::__deps::rand_core::TryCryptoRng + ?Sized>(
        items: &[(&Self, &[u8; 32], &$sig)],
        rng: &mut R,
      ) -> Result<$crate::prelude::Vec<Result<(), $crate::bls::BlsError>>, R::Error> {
        <$sig>::verify_batch_digests(items, rng)
      }

      fn verify_shares<R: $crate::__deps::rand_core::TryCryptoRng + ?Sized>(
        id: &$crate::bls::BlsShareId,
        items: &[(&[Self], &$sk)],
        rng: &mut R,
      ) -> Result<$crate::prelude::Vec<Result<(), $crate::bls::BlsError>>, $crate::bls::BlsError> {
        <$pk>::verify_batch_shares(id, items, rng)
      }
    }
  };
}

pub(crate) use impl_batch;

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  #[cfg(feature = "bls24")]
  use crate::bls24::Bls24SecretKey;
  use crate::tests::bls::{make_id, test_ikm};
  #[cfg(feature = "bls12")]
  use crate::{
    bls::{scheme_ops::BlsScheme, BlsScIetf},
    bls12::Bls12SecretKey,
  };

  use dash_dev::rng::{FailedDraw, RngFailAfter, RngSeeded};
  use rstest::rstest;
  #[cfg(feature = "bls24")]
  use zeroize::Zeroize;

  #[cfg(feature = "bls12")]
  type Ietf = Bls12SecretKey<BlsScIetf>;

  fn keys<K>(count: usize, from_ikm: impl Fn(&[u8]) -> Result<K, BlsError>) -> Vec<K> {
    (0..count).map(|i| from_ikm(&test_ikm(i)).unwrap()).collect()
  }

  /// Items share keys and messages. Swapping the signatures of two items keeps
  /// the plain sum of the batch, which the weights tell apart.
  fn assert_digests<K: BlsBatch>(keys: &[K], sign: impl Fn(usize, &[u8; 32]) -> K::Signature) {
    let digests = [[1u8; 32], [2u8; 32]];
    let picks = [(0, 0), (1, 0), (2, 0), (0, 1), (1, 1)];
    let sigs: Vec<K::Signature> = picks.iter().map(|(k, d)| sign(*k, &digests[*d])).collect();
    for swap in [None, Some((0, 1)), Some((2, 4))] {
      let mut order: Vec<usize> = (0..picks.len()).collect();
      let mut expected = vec![Ok(()); picks.len()];
      if let Some((a, b)) = swap {
        order.swap(a, b);
        expected[a] = Err(BlsError::VerifyFailed);
        expected[b] = Err(BlsError::VerifyFailed);
      }
      let items: Vec<(&K, &[u8; 32], &K::Signature)> = picks
        .iter()
        .zip(order)
        .map(|((k, d), sig)| (&keys[*k], &digests[*d], &sigs[sig]))
        .collect();
      assert_eq!(K::verify_digests(&items, &mut RngSeeded(7)), Ok(expected));
      let refused = K::verify_digests(&items, &mut RngFailAfter::new(0, RngSeeded(7)));
      assert_eq!(refused, Err(FailedDraw));
    }
    assert_eq!(K::verify_digests(&[], &mut RngSeeded(7)), Ok(vec![]));
  }

  /// Three dealers of two coefficients each. A share handed to the wrong
  /// dealer fails for both dealers it touches.
  fn assert_shares<K: BlsBatch>(
    keys: &[K],
    derive: impl Fn(usize, &BlsShareId) -> K::SecretKey,
    wipe: impl Fn(&mut K::SecretKey),
  ) {
    let id = make_id(9);
    let shares: Vec<K::SecretKey> = (0..3).map(|dealer| derive(dealer, &id)).collect();
    let vvecs: Vec<&[K]> = keys.chunks(2).collect();
    let run = |order: [usize; 3], id: &BlsShareId| {
      let items: Vec<(&[K], &K::SecretKey)> = vvecs.iter().zip(order).map(|(v, s)| (*v, &shares[s])).collect();
      K::verify_shares(id, &items, &mut RngSeeded(7))
    };
    let failed = Err(BlsError::VerifyFailed);
    assert_eq!(run([0, 1, 2], &id), Ok(vec![Ok(()); 3]));
    assert_eq!(run([1, 0, 2], &id), Ok(vec![failed, failed, Ok(())]));
    assert_eq!(run([0, 1, 2], &make_id(8)), Ok(vec![failed; 3]));
    assert_eq!(run([0, 1, 2], &make_id(0)), Err(BlsError::ZeroScalar));

    // Items refused on their own leave the results of the rest in place.
    let mut wiped = derive(0, &id);
    wipe(&mut wiped);
    let items = [
      (&keys[..1], &shares[0]),
      (vvecs[0], &shares[0]),
      (vvecs[0], &wiped),
      (&keys[..0], &wiped),
      (vvecs[1], &shares[0]),
      (vvecs[2], &shares[2]),
    ];
    let short = Err(BlsError::InsufficientCoefficients);
    assert_eq!(
      K::verify_shares(&id, &items, &mut RngSeeded(7)),
      Ok(vec![
        short,
        Ok(()),
        Err(BlsError::InvalidSecretKey),
        short,
        failed,
        Ok(())
      ])
    );
    let refused = K::verify_shares(&id, &items, &mut RngFailAfter::new(0, RngSeeded(7)));
    assert_eq!(refused, Err(BlsError::EntropyUnavailable));
  }

  #[cfg(feature = "bls12")]
  #[rstest]
  fn bls12_batches() {
    let sks = keys(6, Ietf::from_ikm);
    let pks: Vec<_> = sks.iter().map(Ietf::public_key).collect();
    assert_digests(&pks, |key, digest| sks[key].sign_digest(digest));
    assert_shares(
      &pks,
      |dealer, id| Ietf::derive_share(&[&sks[2 * dealer], &sks[2 * dealer + 1]], id).unwrap(),
      |sk| BlsScIetf::zeroize_sk(&mut sk.0),
    );
  }

  #[cfg(feature = "bls24")]
  #[rstest]
  fn bls24_batches() {
    let sks = keys(6, Bls24SecretKey::from_ikm);
    let pks: Vec<_> = sks.iter().map(Bls24SecretKey::public_key).collect();
    assert_digests(&pks, |key, digest| sks[key].sign_digest(digest));
    assert_shares(
      &pks,
      |dealer, id| Bls24SecretKey::derive_share(&[&sks[2 * dealer], &sks[2 * dealer + 1]], id).unwrap(),
      |sk| sk.0.zeroize(),
    );
  }
}
