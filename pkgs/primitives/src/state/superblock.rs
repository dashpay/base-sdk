//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Payment of the budget by superblocks.

use super::active::is_active;
use super::reward::superblock_limit;
use crate::{Transaction, TxOut};

use bitcoin_units::{BlockHeight, SignedAmount};
use dash_params::{BuriedDeployment, Network};
use dash_types::type_id::Unencodable;

/// Failure of a coinbase transaction to pay out the budget.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum SuperblockInvalid {
  /// There are fewer outputs than payments.
  #[error("{count} outputs cannot make all payments")]
  TooFewOutputs { count: usize },
  /// The payments add up to more than the block may pay.
  #[error("payments exceed the limit of {limit} duffs")]
  OverLimit { limit: i64 },
  /// The outputs add up to more than the reward and the payments.
  #[error("coinbase value exceeds {limit} duffs")]
  ValueTooHigh { limit: i64 },
  /// A payment has no matching output after the previous payment.
  #[error("payment {index} is missing")]
  MissingPayment { index: usize },
}

/// Checks that `coinbase`, in the superblock at `height`, makes the `payments`
/// of the winning trigger in their order.
///
/// `reward` is the subsidy of the block and its fees.
pub fn check_superblock(
  network: Network,
  height: BlockHeight,
  coinbase: &Transaction,
  payments: &[TxOut],
  reward: SignedAmount,
) -> Option<SuperblockInvalid> {
  let count = coinbase.outputs().len();
  if count < payments.len() {
    return Some(SuperblockInvalid::TooFewOutputs { count });
  }

  let limit = superblock_limit(network, height).to_sat();
  let mut paid = 0;
  for payment in payments {
    let amount = payment.value().to_sat();
    if amount > limit - paid {
      return Some(SuperblockInvalid::OverLimit { limit });
    }
    paid += amount;
  }

  let limit = reward.to_sat() + paid;
  let value: i128 = coinbase
    .outputs()
    .iter()
    .map(|output| i128::from(output.value().to_sat()))
    .sum();
  if value > i128::from(limit) {
    return Some(SuperblockInvalid::ValueTooHigh { limit });
  }

  // Before v24, equal payments in a row could share an output.
  let step = usize::from(is_active(network, BuriedDeployment::V24, height));
  let mut start = 0;
  for (index, payment) in payments.iter().enumerate() {
    let rest = coinbase.outputs().get(start..).unwrap_or_default();
    let Some(place) = rest.iter().position(|output| output == payment) else {
      return Some(SuperblockInvalid::MissingPayment { index });
    };
    start += place + step;
  }
  None
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::prelude::*;
  use crate::TxType;

  use bitcoin_primitives::script::ScriptPubKeyBuf;
  use rstest::rstest;

  const REWARD: i64 = 500;

  /// Outputs of a value in duffs and a script of one byte.
  fn outputs(outputs: &[(i64, u8)]) -> Vec<TxOut> {
    outputs
      .iter()
      .map(|&(duffs, script)| {
        let script = ScriptPubKeyBuf::from_bytes(vec![script]);
        TxOut::new(SignedAmount::from_sat(duffs).unwrap(), script)
      })
      .collect()
  }

  fn check(height: u32, coinbase: &[(i64, u8)], payments: &[(i64, u8)]) -> Option<SuperblockInvalid> {
    let coinbase = Transaction::new(3, TxType::Spend, Vec::new(), outputs(coinbase), 0, Vec::new());
    let reward = SignedAmount::from_sat(REWARD).unwrap();
    check_superblock(
      Network::Main,
      BlockHeight::from_u32(height),
      &coinbase,
      &outputs(payments),
      reward,
    )
  }

  /// The superblocks of mainnet on each side of v24.
  const BEFORE_V24: u32 = 155 * 16_616;
  const AFTER_V24: u32 = 156 * 16_616;

  /// The cases of `governance_superblock_tests` in the reference implementation
  /// at v24.1.0-rc.4, then those for order and value.
  #[rstest]
  #[case::shared_output(&[(499, 0x6a), (1, 1)], &[(1, 1), (1, 1)], Some(1), None)]
  #[case::own_outputs(&[(498, 0x6a), (1, 1), (1, 1)], &[(1, 1), (1, 1)], None, None)]
  #[case::other_order(&[(1, 2), (1, 1)], &[(1, 1), (1, 2)], Some(1), Some(1))]
  #[case::gaps(&[(1, 1), (9, 0x6a), (1, 2)], &[(1, 1), (1, 2)], None, None)]
  #[case::other_value(&[(2, 1)], &[(1, 1)], Some(0), Some(0))]
  #[case::other_script(&[(1, 2)], &[(1, 1)], Some(0), Some(0))]
  #[case::no_payments(&[(500, 0x6a)], &[], None, None)]
  fn payments_have_outputs(
    #[case] coinbase: &[(i64, u8)],
    #[case] payments: &[(i64, u8)],
    #[case] missing: Option<usize>,
    #[case] missing_before_v24: Option<usize>,
  ) {
    let expect = |index: Option<usize>| index.map(|index| SuperblockInvalid::MissingPayment { index });
    assert_eq!(check(AFTER_V24, coinbase, payments), expect(missing));
    assert_eq!(check(BEFORE_V24, coinbase, payments), expect(missing_before_v24));
  }

  /// Equal payments could share an output before v24, given enough others.
  #[rstest]
  fn payments_need_as_many_outputs() {
    for height in [BEFORE_V24, AFTER_V24] {
      let few = check(height, &[(1, 1)], &[(1, 1), (1, 1)]);
      assert_eq!(few, Some(SuperblockInvalid::TooFewOutputs { count: 1 }));
    }
  }

  #[rstest]
  fn payments_fit_the_limit() {
    let limit = superblock_limit(Network::Main, BlockHeight::from_u32(AFTER_V24)).to_sat();
    let over = Some(SuperblockInvalid::OverLimit { limit });
    for (payments, expected) in [([(limit - 1, 1), (1, 1)], None), ([(limit, 1), (1, 1)], over)] {
      assert_eq!(check(AFTER_V24, &payments, &payments), expected);
    }
  }

  #[rstest]
  fn value_covers_reward_and_payments() {
    let limit = REWARD + 10;
    assert_eq!(check(AFTER_V24, &[(500, 0x6a), (10, 1)], &[(10, 1)]), None);
    let over = check(AFTER_V24, &[(501, 0x6a), (10, 1)], &[(10, 1)]);
    assert_eq!(over, Some(SuperblockInvalid::ValueTooHigh { limit }));
  }
}
