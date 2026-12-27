//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Weighted checks that verify many items at once.

use super::threshold::{eval_poly_vartime, MultiScalarMul};
use crate::prelude::*;

use ff::PrimeField;
use group::Group;
use rand_core::TryCryptoRng;

use core::cmp::Reverse;

/// Returns `count` weights of 128 bits each.
///
/// Items weighted apart cancel each other's faults with a chance of `2^-128`,
/// provided their points lie in the prime-order subgroup.
///
/// # Errors
///
/// Returns the failure of `rng`.
///
/// # References
///
/// - Sections 3.3 and 3.5, "The Small Exponents Test" and "Prime versus non-prime order", "Fast Batch Verification for Modular Exponentiation and Digital Signatures", IACR ePrint 1998/007 <https://eprint.iacr.org/1998/007.ps>
fn random_weights<F: PrimeField, R: TryCryptoRng + ?Sized>(count: usize, rng: &mut R) -> Result<Vec<F>, R::Error> {
  (0..count)
    .map(|_| {
      let mut bytes = [0u8; 16];
      rng.try_fill_bytes(&mut bytes)?;
      Ok(F::from_u128(u128::from_be_bytes(bytes)))
    })
    .collect()
}

/// Returns the failures among `indices`, where `holds` checks any subset and
/// decides a single item exactly.
///
/// # Errors
///
/// Returns the error of `holds`, which ends the search.
fn find_failures<E, F: FnMut(&[usize]) -> Result<bool, E>>(indices: &[usize], holds: &mut F) -> Result<Vec<usize>, E> {
  let mut failures = Vec::new();
  if !indices.is_empty() && !holds(indices)? {
    let mut splits = indices.len().ilog2();
    settle(indices, &mut splits, holds, &mut failures)?;
  }
  Ok(failures)
}

/// Finds the failures of `indices`, items whose check failed.
///
/// A half that holds leaves the failure to the half beside it. Two halves that
/// fail are each searched while `splits` lasts, which finds a few failures in
/// a few checks. The items of later pairs are checked apart, which bounds the
/// checks of a batch where many items fail.
///
/// # Errors
///
/// Returns the error of `holds`, which ends the search.
fn settle<E, F: FnMut(&[usize]) -> Result<bool, E>>(
  indices: &[usize],
  splits: &mut u32,
  holds: &mut F,
  failures: &mut Vec<usize>,
) -> Result<(), E> {
  let (left, right) = indices.split_at(indices.len() / 2);
  if left.is_empty() {
    failures.extend(right);
  } else if holds(left)? {
    // A failure stands only on a failed check of the item itself.
    if right.len() > 1 || !holds(right)? {
      settle(right, splits, holds, failures)?;
    }
  } else if holds(right)? {
    settle(left, splits, holds, failures)?;
  } else if *splits > 0 {
    *splits -= 1;
    settle(left, splits, holds, failures)?;
    settle(right, splits, holds, failures)?;
  } else {
    for half in [left, right] {
      for index in half {
        if half.len() == 1 || !holds(core::slice::from_ref(index))? {
          failures.push(*index);
        }
      }
    }
  }
  Ok(())
}

/// A signature scheme over a pairing, as [`verify_sigs`] checks it.
///
/// Signatures and hashed messages share one group of the pairing. Keys take the
/// second group.
pub trait PairingScheme {
  /// Group of public keys.
  type Key: MultiScalarMul;
  /// Group of signatures and hashed messages.
  type Sig: MultiScalarMul<Scalar = <Self::Key as Group>::Scalar>;

  /// Returns bytes that only equal keys share.
  fn key_bytes(key: &Self::Key) -> Vec<u8>;

  /// Hashes `message` to the group of signatures.
  fn hash(message: &[u8]) -> Self::Sig;

  /// Whether `sig` paired with the generator equals the product of the
  /// pairings of `pairs`, each a hashed message and a key.
  fn holds(sig: &Self::Sig, pairs: &[(Self::Sig, Self::Key)]) -> bool;
}

/// The items of a batch, each with the first item of its key and of its
/// message, and the hash of each message.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct SigBatch<'a, 'b, S: PairingScheme> {
  /// The items of the batch.
  items: &'a [(S::Key, &'b [u8], S::Sig)],
  /// The first item of the key of each item.
  key_of: Vec<usize>,
  /// The first item of the message of each item.
  message_of: Vec<usize>,
  /// The hashed message at the first item of each message.
  hashes: Vec<S::Sig>,
}

impl<'a, 'b, S: PairingScheme> SigBatch<'a, 'b, S>
where
  <S::Key as Group>::Scalar: PrimeField,
{
  /// Classes the items by key and by message, and hashes each message once
  /// for every check of the batch.
  fn new(items: &'a [(S::Key, &'b [u8], S::Sig)]) -> Self {
    let mut first_key = BTreeMap::<Vec<u8>, usize>::new();
    let mut first_message = BTreeMap::<&[u8], usize>::new();
    let mut key_of = Vec::with_capacity(items.len());
    let mut message_of = Vec::with_capacity(items.len());
    let mut hashes = vec![S::Sig::identity(); items.len()];
    for (index, (key, message, _)) in items.iter().enumerate() {
      key_of.push(*first_key.entry(S::key_bytes(key)).or_insert(index));
      let first = *first_message.entry(message).or_insert(index);
      message_of.push(first);
      if first == index {
        hashes[index] = S::hash(message);
      }
    }
    Self {
      items,
      key_of,
      message_of,
      hashes,
    }
  }

  /// Whether the items at `indices` verify together. One item takes its exact
  /// check, and more take the check of their weighted sums
  /// `e(sum r_i sig_i, g) = prod e(r_i H(m_i), pk_i)`.
  ///
  /// # Errors
  ///
  /// Returns the failure of `rng`.
  fn holds<R: TryCryptoRng + ?Sized>(&self, indices: &[usize], rng: &mut R) -> Result<bool, R::Error> {
    let hash = |index: usize| self.hashes[self.message_of[index]];
    if let [index] = indices {
      let (key, _, sig) = &self.items[*index];
      return Ok(S::holds(sig, &[(hash(*index), *key)]));
    }
    let weights: Vec<<S::Key as Group>::Scalar> = random_weights(indices.len(), rng)?;
    let sigs: Vec<S::Sig> = indices.iter().map(|index| self.items[*index].2).collect();
    let sum = S::Sig::msm_vartime(&sigs, &weights);
    let weights_of = |places: &[usize]| -> Vec<_> { places.iter().map(|place| weights[*place]).collect() };
    let mut pairs = Vec::new();

    // A key of many items pairs with the sum of their weighted hashes. A
    // message over keys of one item each pairs with the sum of those keys.
    let mut by_key = BTreeMap::<usize, Vec<usize>>::new();
    for (place, index) in indices.iter().enumerate() {
      by_key.entry(self.key_of[*index]).or_default().push(place);
    }
    let mut by_message = BTreeMap::<usize, Vec<usize>>::new();
    by_key.retain(|_, places| match places.as_slice() {
      [place] => {
        let message = self.message_of[indices[*place]];
        by_message.entry(message).or_default().push(*place);
        false
      }
      _ => true,
    });
    for (message, places) in by_message {
      if let [place] = places.as_slice() {
        by_key.insert(self.key_of[indices[*place]], places);
        continue;
      }
      let keys: Vec<S::Key> = places.iter().map(|place| self.items[indices[*place]].0).collect();
      pairs.push((self.hashes[message], S::Key::msm_vartime(&keys, &weights_of(&places))));
    }
    for (key, places) in by_key {
      let hashes: Vec<S::Sig> = places.iter().map(|place| hash(indices[*place])).collect();
      pairs.push((S::Sig::msm_vartime(&hashes, &weights_of(&places)), self.items[key].0));
    }
    Ok(S::holds(&sum, &pairs))
  }
}

/// Whether each item, a key, a message and its signature, verifies under `S`.
///
/// Every point must lie in the prime-order subgroup, and a key that the scheme
/// refuses must be left out. The output of `rng` must be unpredictable to
/// whoever made the items.
///
/// # Errors
///
/// Returns the failure of `rng`.
///
/// # References
///
/// - "Fast verification of multiple BLS signatures" <https://ethresear.ch/t/fast-verification-of-multiple-bls-signatures/5407>
/// - `PAIRING_Aggregate_PK_in_G2` <https://github.com/supranational/blst/blob/54e6e556/src/aggregate.c#L98-L190>
pub fn verify_sigs<S, R>(items: &[(S::Key, &[u8], S::Sig)], rng: &mut R) -> Result<Vec<bool>, R::Error>
where
  S: PairingScheme,
  <S::Key as Group>::Scalar: PrimeField,
  R: TryCryptoRng + ?Sized,
{
  let batch = SigBatch::<S>::new(items);
  check_all(items.len(), &mut |indices| batch.holds(indices, rng))
}

/// Whether each of `count` items holds, where `holds` checks any subset.
///
/// # Errors
///
/// Returns the error of `holds`.
fn check_all<E, F: FnMut(&[usize]) -> Result<bool, E>>(count: usize, holds: &mut F) -> Result<Vec<bool>, E> {
  let indices: Vec<usize> = (0..count).collect();
  let mut results = vec![true; count];
  for index in find_failures(&indices, holds)? {
    results[index] = false;
  }
  Ok(results)
}

/// Whether each share is the value at `id` of its polynomial. An item holds
/// the coefficients of a polynomial, lowest first, and the share.
///
/// Every point must lie in the prime-order subgroup. The output of `rng` must
/// be unpredictable to whoever made the items.
///
/// # Errors
///
/// Returns the failure of `rng`.
pub fn verify_shares<G, R>(id: &G::Scalar, items: &[(&[G], G)], rng: &mut R) -> Result<Vec<bool>, R::Error>
where
  G: MultiScalarMul,
  G::Scalar: PrimeField,
  R: TryCryptoRng + ?Sized,
{
  let mut holds = |indices: &[usize]| {
    if let [index] = indices {
      let (coefficients, share) = items[*index];
      return Ok(eval_poly_vartime(coefficients, id) == share);
    }
    let weights = random_weights::<G::Scalar, R>(indices.len(), rng)?;
    // Longest polynomials first, so the items that have a coefficient lead.
    let mut order = indices.to_vec();
    order.sort_unstable_by_key(|index| Reverse(items[*index].0.len()));
    // Sums a point of each of the first `count` items under its weight.
    let sum = |count: usize, point: &dyn Fn(usize) -> G| {
      let points: Vec<G> = order[..count].iter().map(|index| point(*index)).collect();
      G::msm_vartime(&points, &weights[..count])
    };
    // The coefficients that one polynomial alone holds, past the length of the
    // second longest, take the cost of evaluating them and one product.
    let shared = items[order[1]].0.len();
    let tail = &items[order[0]].0[shared..];
    let tail = (!tail.is_empty()).then(|| eval_poly_vartime(tail, id) * weights[0]);
    let coefficients: Vec<G> = (0..shared)
      .map(|k| {
        let count = order.partition_point(|index| items[*index].0.len() > k);
        sum(count, &|index| items[index].0[k])
      })
      .chain(tail)
      .collect();
    Ok(eval_poly_vartime(&coefficients, id) == sum(order.len(), &|index| items[index].1))
  };
  check_all(items.len(), &mut holds)
}

#[cfg(test)]
mod tests {
  use super::*;

  use curve25519_dalek::{RistrettoPoint, Scalar};
  use dash_dev::rng::{FailedDraw, RngFailAfter, RngSeeded, RngXkcd221};
  use group::Group;
  use rstest::rstest;

  use core::cell::RefCell;
  use core::convert::Infallible;

  std::thread_local! {
    /// Number of points in each sum of products of the test.
    static SUMS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
  }

  impl MultiScalarMul for RistrettoPoint {
    fn msm_vartime(points: &[Self], scalars: &[Scalar]) -> Self {
      SUMS.with_borrow_mut(|sums| sums.push(points.len()));
      points.iter().zip(scalars).map(|(point, scalar)| point * scalar).sum()
    }
  }

  /// A check that draws nothing.
  fn ok(holds: bool) -> Result<bool, Infallible> {
    Ok(holds)
  }

  /// A weight takes all of its 128 bits from the generator.
  #[rstest]
  fn weights_are_full_width() {
    let weights: Vec<Scalar> = random_weights(2, &mut RngXkcd221).unwrap();
    assert_eq!(weights, [Scalar::from(u128::from_be_bytes([4; 16])); 2]);
  }

  /// Any set of bad items is found, wherever they fall in the halves.
  #[rstest]
  fn failures_are_found() {
    for len in 0..10usize {
      let indices: Vec<usize> = (0..len).collect();
      for bad in 0..1u32 << len {
        let is_bad = |index: &usize| bad >> index & 1 == 1;
        let expected: Vec<usize> = indices.iter().copied().filter(is_bad).collect();
        let found = find_failures(&indices, &mut |subset| ok(!subset.iter().any(is_bad))).unwrap();
        assert_eq!(found, expected);
      }
    }
  }

  /// An item that holds stays out of the failures even when a weighted check
  /// passes the half that holds the failure.
  #[rstest]
  fn failures_take_their_own_check() {
    let missed = |subset: &[usize]| subset == [0, 1] || !subset.contains(&0);
    assert_eq!(
      find_failures(&[0, 1, 2, 3], &mut |subset| ok(missed(subset))),
      Ok(vec![])
    );
  }

  /// A few failures cost a few checks, and any number of them costs little
  /// more than checking the items apart.
  #[rstest]
  #[case::honest(&[], 1, 0)]
  #[case::one(&[17], 20, 1)]
  #[case::one_per_half(&[0, 255], 34, 2)]
  #[case::four_apart(&[3, 90, 150, 201], 60, 4)]
  fn few_failures_take_few_checks(#[case] bad: &[usize], #[case] most: usize, #[case] alone: usize) {
    let indices: Vec<usize> = (0..256).collect();
    let mut sizes = Vec::new();
    let found = find_failures(&indices, &mut |subset| {
      sizes.push(subset.len());
      ok(!subset.iter().any(|index| bad.contains(index)))
    })
    .unwrap();
    assert_eq!(found, bad);
    assert!(sizes.len() <= most, "{}", sizes.len());
    assert!(sizes.iter().filter(|size| **size == 1).count() <= 2 * alone);
  }

  /// A batch of failures alone checks no item twice, and its weighted checks
  /// stay within a few times the size of the batch.
  #[rstest]
  fn all_failures_stay_bounded() {
    let indices: Vec<usize> = (0..256).collect();
    let (mut apart, mut weighted) = (vec![0; 256], 0);
    let found = find_failures(&indices, &mut |subset| {
      match subset {
        [index] => apart[*index] += 1,
        _ => weighted += subset.len(),
      }
      ok(false)
    })
    .unwrap();
    assert_eq!(found, indices);
    assert_eq!(apart, [1; 256]);
    assert!(weighted <= 4 * 256, "{weighted}");
  }

  /// A batch names the dealers whose share is off, also when the faults of
  /// two dealers cancel in a plain sum.
  #[rstest]
  #[case::none(&[])]
  #[case::one(&[(2, 5)])]
  #[case::cancelling(&[(1, 9), (3, -9)])]
  fn shares_match_their_polynomials(#[case] faults: &[(usize, i32)]) {
    let g = RistrettoPoint::generator();
    let id = Scalar::from(11u64);
    let polynomials: Vec<Vec<RistrettoPoint>> = (0..5u64)
      .map(|dealer| (1..=3 + dealer % 2).map(|k| g * Scalar::from(dealer * 7 + k)).collect())
      .collect();
    let mut items: Vec<(&[RistrettoPoint], RistrettoPoint)> = polynomials
      .iter()
      .map(|p| (p.as_slice(), eval_poly_vartime(p, &id)))
      .collect();
    let mut expected = vec![true; items.len()];
    for (index, fault) in faults {
      let shift = g * Scalar::from(fault.unsigned_abs());
      items[*index].1 += if *fault < 0 { -shift } else { shift };
      expected[*index] = false;
    }
    assert_eq!(verify_shares(&id, &items, &mut RngSeeded(3)), Ok(expected));
  }

  /// An honest batch takes one weighted check. Its sums hold the points that
  /// one polynomial alone has, each coefficient that polynomials share, the
  /// sums at the id and each share once. A constant takes no sum.
  #[rstest]
  #[case::even([2, 2, 2, 2], &[4, 4, 2, 4])]
  #[case::uneven([3, 4, 2, 4], &[4, 4, 3, 2, 4, 4])]
  #[case::one_long([3, 40, 2, 3], &[37, 4, 4, 3, 4, 4])]
  #[case::one_longer_by_one([3, 4, 2, 3], &[4, 4, 3, 4, 4])]
  #[case::one_long_over_empty([0, 40, 0, 0], &[40, 4])]
  fn honest_shares_take_one_check(#[case] lengths: [u64; 4], #[case] expected: &[usize]) {
    let id = Scalar::from(11u64);
    let polynomials = lengths.map(|len| -> Vec<RistrettoPoint> {
      (1..=len)
        .map(|k| RistrettoPoint::generator() * Scalar::from(k))
        .collect()
    });
    let items: Vec<(&[RistrettoPoint], RistrettoPoint)> = polynomials
      .iter()
      .map(|p| (p.as_slice(), eval_poly_vartime(p, &id)))
      .collect();
    SUMS.take();
    assert_eq!(verify_shares(&id, &items, &mut RngSeeded(3)), Ok(vec![true; 4]));
    assert_eq!(SUMS.take(), expected);
  }

  /// A draw that fails ends the batch in the first check and in a later one,
  /// and one item draws nothing.
  #[rstest]
  fn failed_draws_end_the_batch() {
    let (g, id) = (RistrettoPoint::generator(), Scalar::from(11u64));
    let (honest, off): (&[_], &[_]) = (&[g, g], &[g, g + g]);
    let items = [(honest, eval_poly_vartime(honest, &id)), (off, g), (off, g), (off, g)];
    let verify = |count: usize, draws| verify_shares(&id, &items[..count], &mut RngFailAfter::new(draws, RngSeeded(3)));
    assert_eq!(verify(4, 3), Err(FailedDraw));
    assert_eq!(verify(4, 5), Err(FailedDraw));
    assert_eq!(verify(4, 64), Ok(vec![true, false, false, false]));
    assert_eq!(verify(1, 0), Ok(vec![true]));
  }
}
