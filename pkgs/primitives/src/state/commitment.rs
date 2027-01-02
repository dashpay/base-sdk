//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Check of the state that a coinbase transaction commits to.

use super::active::is_active;
use super::{CreditPool, SimplifiedMnList};
use crate::{CoinbaseCommitment, MerkleRoot};

use bitcoin_units::BlockHeight;
use dash_params::{BuriedDeployment, Network};
use dash_types::type_id::Unencodable;

/// Mismatch between a coinbase commitment and the state after its block.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum CommittedStateInvalid {
  /// `bad-cbtx-height`
  #[error("bad-cbtx-height: expected {expected}")]
  BadHeight { expected: BlockHeight },
  /// `bad-cbtx-mnmerkleroot`
  #[error("bad-cbtx-mnmerkleroot: expected {expected}")]
  BadMnListRoot { expected: MerkleRoot },
  /// `bad-cbtx-assetlocked-amount`
  #[error("bad-cbtx-assetlocked-amount: expected {expected}")]
  BadCreditPoolBalance { expected: i64 },
}

/// Checks `commitment` against the masternodes and the credit pool after the
/// block at `height`. Its quorums are left unchecked.
pub fn check_committed_state(
  network: Network,
  height: BlockHeight,
  commitment: &CoinbaseCommitment,
  mn_list: &SimplifiedMnList,
  credit_pool: &CreditPool,
) -> Option<CommittedStateInvalid> {
  if commitment.height() != height {
    return Some(CommittedStateInvalid::BadHeight { expected: height });
  }
  let expected = credit_pool.balance();
  if is_active(network, BuriedDeployment::V20, height) && commitment.credit_pool_balance() != Some(expected) {
    return Some(CommittedStateInvalid::BadCreditPoolBalance { expected });
  }
  let expected = mn_list.merkle_root();
  (commitment.merkle_root_mn_list() != expected).then_some(CommittedStateInvalid::BadMnListRoot { expected })
}

#[cfg(all(test, feature = "serde"))]
mod tests {
  use super::super::entry::tests::legacy_entry;
  use super::*;
  use crate::prelude::*;
  use crate::CbCommitmentVersion;

  use dash_pkc::bls::BlsSigBytes;
  use dash_types::Numeric;
  use rstest::rstest;

  /// The pool holds 100 duffs, and commits to that from v20.
  #[rstest]
  #[case::matches(1_987_776, 1, Some(100), None)]
  #[case::before_v20(1_987_775, 1, None, None)]
  #[case::other_balance(1_987_776, 1, Some(99), Some(CommittedStateInvalid::BadCreditPoolBalance { expected: 100 }))]
  #[case::no_balance(1_987_776, 1, None, Some(CommittedStateInvalid::BadCreditPoolBalance { expected: 100 }))]
  #[case::other_list(
    1_987_775,
    2,
    None,
    Some(CommittedStateInvalid::BadMnListRoot { expected: list(1).merkle_root() })
  )]
  fn commitment_matches_state(
    #[case] height: u32,
    #[case] committed: u8,
    #[case] balance: Option<i64>,
    #[case] expected: Option<CommittedStateInvalid>,
  ) {
    let height = BlockHeight::from_u32(height);
    let commitment = CoinbaseCommitment::new(
      CbCommitmentVersion::ClSigAndBalance,
      height,
      list(committed).merkle_root(),
      Some(MerkleRoot::ZERO),
      Some(0),
      Some(BlsSigBytes::default()),
      balance,
      None,
    );
    let pool = CreditPool::new(Network::Main, height, 100, 0, BTreeSet::new());
    let check = |height| check_committed_state(Network::Main, height, &commitment, &list(1), &pool);
    assert_eq!(check(height), expected);
    // A commitment does not get to choose the rules of another height.
    let next = BlockHeight::from_u32(height.to_u32() + 1);
    assert_eq!(check(next), Some(CommittedStateInvalid::BadHeight { expected: next }));
  }

  fn list(entry: u8) -> SimplifiedMnList {
    [legacy_entry(entry)].into_iter().collect()
  }
}
