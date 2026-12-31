//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Lists and statuses of a batch of a given curve.

use crate::prelude::*;
use crate::status::{code, Status};

use dash_pkc::bls::BlsError;

/// Converts the result of each item to its status, zero on success.
pub(crate) fn statuses(results: Vec<Result<(), BlsError>>) -> Vec<i32> {
  results
    .into_iter()
    .map(|result| code(result.map_err(Status::from)))
    .collect()
}

/// Sums the lengths of lists.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when the sum overflows `usize`.
pub(crate) fn total_len(lens: &[usize]) -> Result<usize, Status> {
  lens
    .iter()
    .try_fold(0usize, |sum, len| sum.checked_add(*len))
    .ok_or(Status::FfiInvalidInput)
}

/// Pairs each share with the master public keys of its dealer. `master_pks`
/// lists the keys dealer by dealer, and `lens` holds the number of keys of each
/// dealer.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `lens` counts more keys than `master_pks`
/// holds.
pub(crate) fn by_dealer<'a, K, S>(
  master_pks: &'a [K],
  lens: &[usize],
  shares: &'a [S],
) -> Result<Vec<(&'a [K], &'a S)>, Status> {
  let mut rest = master_pks;
  let mut items = Vec::with_capacity(shares.len());
  for (len, share) in lens.iter().zip(shares) {
    let (dealer, others) = rest.split_at_checked(*len).ok_or(Status::FfiInvalidInput)?;
    items.push((dealer, share));
    rest = others;
  }
  Ok(items)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn counts_past_usize_are_refused() {
    assert_eq!(total_len(&[2, 0, 3]), Ok(5));
    assert_eq!(total_len(&[usize::MAX, 1]), Err(Status::FfiInvalidInput));
  }

  #[test]
  fn each_dealer_takes_its_own_keys() {
    let keys = [1, 2, 3];
    assert_eq!(
      by_dealer(&keys, &[1, 0, 2], &['a', 'b', 'c']),
      Ok(Vec::from([(&keys[..1], &'a'), (&[], &'b'), (&keys[1..], &'c')]))
    );
    assert_eq!(by_dealer(&keys, &[2, 2], &['a', 'b']), Err(Status::FfiInvalidInput));
  }
}
