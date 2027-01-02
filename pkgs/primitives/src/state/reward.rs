//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Block subsidies and their shares.

use super::active::is_active;

use bitcoin_units::{BlockHeight, SignedAmount};
use dash_num::CompactTarget;
use dash_params::{BuriedDeployment, Network, BRR_PERIODS_PERMILLE};
use dash_types::type_id::Unencodable;
use dash_types::Numeric;
use getset::CopyGetters;

/// Duffs in a DASH.
const COIN: i64 = 100_000_000;

/// The coins that a block brings into existence.
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, Unencodable)]
#[getset(get_copy = "pub")]
pub struct BlockSubsidy {
  /// The part that the coinbase transaction of the block may claim.
  block: SignedAmount,
  /// The part set aside for the superblock that ends the cycle.
  superblock: SignedAmount,
}

impl BlockSubsidy {
  /// Works out the subsidy at `height`, on top of a block with the difficulty
  /// target `prev_bits`.
  ///
  /// Returns `None` for the genesis block, whose output is a chain parameter.
  pub fn new(network: Network, height: BlockHeight, prev_bits: CompactTarget) -> Option<Self> {
    let prev_height = height.to_u32().checked_sub(1)?;
    let params = network.consensus();
    let is_v20 = is_active(network, BuriedDeployment::V20, height);

    let coins = if is_v20 {
      5
    } else {
      base_subsidy(prev_height, difficulty(network, prev_height, prev_bits))
    };
    let mut total = coins * COIN;
    for _ in 0..prev_height / params.subsidy_halving_interval.unsigned_abs() {
      let cut = total / 14;
      if cut == 0 {
        break;
      }
      total -= cut;
    }

    let superblock = match prev_height > params.budget_payments_start_block.to_u32() {
      true if is_v20 => total / 5,
      true => total / 10,
      false => 0,
    };
    Some(Self {
      block: amount(total - superblock),
      superblock: amount(superblock),
    })
  }
}

/// Difficulty relative to the compact target `0x1d00ffff`.
fn difficulty(network: Network, prev_height: u32, prev_bits: CompactTarget) -> f64 {
  let bits = prev_bits.to_base();
  let mantissa = f64::from(0xffff) / f64::from(bits & 0x00ff_ffff);
  // The first blocks of mainnet left out the exponent.
  if network == Network::Main && prev_height <= 4500 {
    return mantissa;
  }
  let exponent = bits >> 24;
  let easier = (29..exponent).fold(mantissa, |difficulty, _| difficulty / 256.0);
  (exponent..29).fold(easier, |difficulty, _| difficulty * 256.0)
}

/// Subsidy in whole DASH before v20, when it followed the difficulty.
fn base_subsidy(prev_height: u32, difficulty: f64) -> i64 {
  let square = |x: f64| x * x;
  if prev_height < 5465 {
    ((1111.0 / square(difficulty + 1.0)) as i64).clamp(1, 500)
  } else if prev_height < 17_000 || (difficulty <= 75.0 && prev_height < 24_000) {
    ((11_111.0 / square((difficulty + 51.0) / 6.0)) as i64).clamp(25, 500)
  } else {
    ((2_222_222.0 / square((difficulty + 2600.0) / 9.0)) as i64).clamp(5, 25)
  }
}

/// Whether the block at `height` may pay out the budget.
pub fn is_superblock(network: Network, height: BlockHeight) -> bool {
  let params = network.consensus();
  let cycle = params.superblock_cycle.unsigned_abs();
  height >= params.superblock_start.0 && height.to_u32().is_multiple_of(cycle)
}

/// The most that the block at `height` may pay to the budget, zero unless it is
/// a superblock.
pub fn superblock_limit(network: Network, height: BlockHeight) -> SignedAmount {
  if !is_superblock(network, height) {
    return SignedAmount::ZERO;
  }
  let params = network.consensus();
  let bits = if params.pow_allow_min_difficulty_blocks {
    params.pow_limit.compact(false)
  } else {
    CompactTarget::new(1)
  };
  let subsidy = BlockSubsidy::new(network, height, bits).map_or(0, |subsidy| subsidy.superblock.to_sat());
  amount(subsidy * i64::from(params.superblock_cycle))
}

/// The share of `reward` that the block at `height` owes to its masternode,
/// including the part for Platform.
///
/// The reward is the subsidy of the block, with or without its fees.
pub fn masternode_share(network: Network, height: BlockHeight, reward: SignedAmount) -> SignedAmount {
  let params = network.consensus();
  let (height, reward) = (height.to_u32(), reward.to_sat());
  let brr_height = params.brr_height.to_u32();
  let cycle = params.superblock_cycle.unsigned_abs();
  // Reallocation starts with the superblock cycle after its activation.
  let realloc_start = brr_height - brr_height % cycle + cycle;
  if height < brr_height || height < realloc_start {
    let has_passed = |periods: u32| {
      let start = params.masternode_payments_increase_block.to_u32();
      height > start + periods * params.masternode_payments_increase_period.unsigned_abs()
    };
    let twentieths = [0, 1, 2].into_iter().filter(|&periods| has_passed(periods)).count();
    let fortieths = [3, 4, 5, 6, 7, 9]
      .into_iter()
      .filter(|&periods| has_passed(periods))
      .count();
    return amount(reward / 5 + twentieths as i64 * (reward / 20) + fortieths as i64 * (reward / 40));
  }
  if is_active(network, BuriedDeployment::V20, BlockHeight::from_u32(height)) {
    return amount(reward * 3 / 4);
  }
  let period = (height - realloc_start) / (cycle * 3);
  let permille = BRR_PERIODS_PERMILLE
    .get(period as usize)
    .or(BRR_PERIODS_PERMILLE.last());
  amount(permille.map_or(0, |&permille| reward * i64::from(permille) / 1000))
}

/// The part of a masternode share that goes to the credit pool for Platform. It
/// applies from the masternode reward reallocation.
///
/// The share must come from the subsidy alone, as fees stay with the
/// masternode.
pub fn platform_share(masternode_share: SignedAmount) -> SignedAmount {
  amount(masternode_share.to_sat() * 375 / 1000)
}

/// Wraps an amount that is a part of the coins in existence.
fn amount(duffs: i64) -> SignedAmount {
  SignedAmount::from_sat(duffs).unwrap_or(SignedAmount::MAX)
}

#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::super::testing::mainnet_blocks;
  use super::*;
  use crate::prelude::*;

  use rstest::rstest;

  /// Mainnet vectors from `block_subsidy_test` of the reference implementation
  /// at v24.1.0-rc.4, by height of the previous block. All are from
  /// before v20.
  #[rstest]
  #[case::without_exponent(0x1c4a_47c4, 4249, 50_000_000_000)]
  #[case::with_exponent(0x1c4a_47c4, 4501, 5_600_000_000)]
  #[case::early_ages(0x1c29_ec00, 5464, 2_100_000_000)]
  #[case::cpu_era(0x1c29_ec00, 5465, 12_200_000_000)]
  #[case::cpu_era_easy(0x1c08_ba34, 17_588, 6_100_000_000)]
  #[case::gpu_era(0x1b10_cf42, 99_999, 500_000_000)]
  #[case::before_reduction(0x1b11_548e, 210_239, 500_000_000)]
  #[case::reduction(0x1b10_d50b, 210_240, 464_285_715)]
  #[case::budget(0x1b10_d50b, 420_480, 388_010_205)]
  fn subsidy_matches_vectors(#[case] prev_bits: u32, #[case] prev_height: u32, #[case] expected: i64) {
    let height = BlockHeight::from_u32(prev_height + 1);
    let subsidy = BlockSubsidy::new(Network::Main, height, CompactTarget::new(prev_bits)).unwrap();
    assert_eq!(subsidy.block().to_sat(), expected);
  }

  /// The easiest target of testnet gives 25 DASH before v20 and 5 from then on,
  /// cut four times. The superblock part grows from a tenth to a fifth.
  #[rstest]
  #[case::before_v20(905_099, 1_672_799_096, 185_866_566)]
  #[case::v20(905_100, 297_386_508, 74_346_626)]
  fn v20_fixes_the_subsidy(#[case] height: u32, #[case] block: i64, #[case] superblock: i64) {
    let bits = Network::Testnet3.consensus().pow_limit.compact(false);
    let subsidy = BlockSubsidy::new(Network::Testnet3, BlockHeight::from_u32(height), bits).unwrap();
    assert_eq!(
      (subsidy.block().to_sat(), subsidy.superblock().to_sat()),
      (block, superblock)
    );
  }

  /// The superblock part is a tenth of 400327990 duffs, the subsidy after the
  /// reduction that follows the `budget` vector.
  #[rstest]
  #[case::first(631_408, 40_032_799 * 16_616)]
  #[case::other_block(631_409, 0)]
  #[case::before_the_first(614_792, 0)]
  fn superblock_limit_covers_a_cycle(#[case] height: u32, #[case] expected: i64) {
    let limit = superblock_limit(Network::Main, BlockHeight::from_u32(height));
    assert_eq!(limit.to_sat(), expected);
  }

  /// Mined blocks claim the subsidy with some fees and pay the masternode its
  /// share, in one output or two. The burn to Platform comes from the subsidy
  /// alone.
  #[rstest]
  fn mined_blocks_split_the_reward() {
    let blocks = mainnet_blocks();
    for (&height, block) in &blocks {
      // The corpus lacks some of the previous blocks. Their targets do not
      // matter, as the subsidy is at its least for all targets of the time.
      let previous = blocks.get(&(height - 1)).unwrap_or(block);
      let bits = CompactTarget::new(previous.header().bits());
      let height = BlockHeight::from_u32(height);
      let subsidy = BlockSubsidy::new(Network::Main, height, bits).unwrap().block();
      let values: Vec<_> = block.transactions()[0]
        .outputs()
        .iter()
        .map(|out| out.value().to_sat())
        .collect();
      let reward: i64 = values.iter().sum();
      assert!((0..COIN).contains(&(reward - subsidy.to_sat())), "{height}: fees");

      let share = masternode_share(Network::Main, height, amount(reward)).to_sat();
      let platform = platform_share(masternode_share(Network::Main, height, subsidy)).to_sat();
      let has_platform = is_active(Network::Main, BuriedDeployment::MnRr, height);
      assert_eq!(values.contains(&platform), has_platform, "{height}: Platform");
      let masternode = if has_platform { share - platform } else { share };
      let pays = |values: &[i64]| values.iter().sum::<i64>() == masternode;
      assert!(
        values.windows(1).any(pays) || values.windows(2).any(pays),
        "{height}: masternode"
      );
    }
  }
}
