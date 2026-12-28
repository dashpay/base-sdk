//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Heights at which quorum types run and rotate.

use crate::consensus::ConsensusParams;
use crate::llmq::{LlmqParams, LlmqType};

/// Height of the testnet block after which [`LlmqType::Llmq25_67`] runs.
const LLMQ_25_67_HEIGHT: u32 = 847_000;

impl LlmqType {
  /// Blocks between the base block of a quorum and its work block, whose
  /// masternode list the members are drawn from. Before v20, quorums that do
  /// not rotate take the list of the base block.
  pub const WORK_BLOCK_DEPTH: u32 = 8;

  /// Blocks from the one whose chain names the active quorums to the height
  /// that is signed. Members then agree on the quorums as the tip changes.
  pub const SIGN_HEIGHT_OFFSET: u32 = 8;
}

impl LlmqParams {
  /// Whether the block at `height` may carry the commitment of a quorum.
  pub fn is_mining_height(&self, height: u32) -> bool {
    let window = u32::from(self.dkg_mining_window_start)..=u32::from(self.dkg_mining_window_end);
    let place = height.checked_rem(u32::from(self.dkg_interval));
    place.is_some_and(|place| window.contains(&place))
  }
}

impl ConsensusParams {
  /// Whether sessions of `llmq_type` count in the block that follows
  /// `prev_height`.
  ///
  /// Returns `None` for [`LlmqType::LlmqTestV17`], which a signalled deployment
  /// enables on regtest. Heights leave its state open.
  pub fn is_llmq_enabled(&self, llmq_type: LlmqType, prev_height: u32) -> Option<bool> {
    if !self.llmqs.contains(&llmq_type) {
      return Some(false);
    }
    let height = prev_height.saturating_add(1);
    let has_rotation = height >= self.dip0024_height.to_u32();
    Some(match llmq_type {
      // Rotated quorums replace these, except where another use remains.
      LlmqType::Llmq50_60 | LlmqType::LlmqTestInstantsend => {
        let is_replaced = has_rotation && prev_height >= self.dip0024_quorums_height.to_u32();
        !is_replaced || [self.llmq_type_chain_locks, self.llmq_type_dip0024_instant_send].contains(&llmq_type)
      }
      LlmqType::Llmq60_75 | LlmqType::LlmqTestDip0024 | LlmqType::LlmqDevnetDip0024 => has_rotation,
      LlmqType::Llmq100_67 => height >= self.dip0020_height.to_u32(),
      LlmqType::Llmq25_67 => prev_height >= LLMQ_25_67_HEIGHT,
      LlmqType::LlmqTestV17 => return None,
      _ => true,
    })
  }

  /// Whether quorums of `llmq_type` rotate in the cycle that holds `height`.
  ///
  /// Rotation must be active before the cycle starts.
  pub fn is_llmq_rotating(&self, llmq_type: LlmqType, height: u32) -> bool {
    let Some(params) = self.llmq(llmq_type).filter(|params| params.use_rotation) else {
      return false;
    };
    let place = height.checked_rem(u32::from(params.dkg_interval));
    let cycle = place.map_or(0, |place| height - place);
    cycle > 0 && cycle >= self.dip0024_height.to_u32()
  }

  /// Whether the rotation cycle at `cycle_height` drops earlier members that
  /// left the masternode list. Cycles before that draw from them too.
  pub fn drops_removed_members(&self, cycle_height: u32) -> bool {
    cycle_height.saturating_add(1) >= self.removed_members_height.to_u32()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Network;

  use rstest::rstest;

  /// Each type starts or ends one block after `last`, the height of the last
  /// block that leaves the earlier state in place.
  #[rstest]
  #[case::replaced_by_rotation(Network::Main, LlmqType::Llmq50_60, 1_738_697, true)]
  #[case::rotation(Network::Main, LlmqType::Llmq60_75, 1_737_790, false)]
  #[case::platform(Network::Main, LlmqType::Llmq100_67, 1_516_030, false)]
  #[case::testnet_rotation(Network::Testnet3, LlmqType::Llmq60_75, 769_698, false)]
  #[case::testnet_platform(Network::Testnet3, LlmqType::Llmq25_67, 846_999, false)]
  #[case::regtest_replaced(Network::Regtest, LlmqType::LlmqTestInstantsend, 0, true)]
  fn types_switch_once(#[case] network: Network, #[case] llmq_type: LlmqType, #[case] last: u32, #[case] before: bool) {
    let consensus = &network.chain().consensus;
    assert_eq!(consensus.is_llmq_enabled(llmq_type, last), Some(before));
    assert_eq!(consensus.is_llmq_enabled(llmq_type, last + 1), Some(!before));
  }

  /// ChainLocks keep using the type on testnet that rotation replaced on
  /// mainnet.
  #[rstest]
  #[case::chainlocks_on_testnet(Network::Testnet3, LlmqType::Llmq50_60, Some(true))]
  #[case::replaced_on_mainnet(Network::Main, LlmqType::Llmq50_60, Some(false))]
  #[case::absent_from_mainnet(Network::Main, LlmqType::Llmq25_67, Some(false))]
  #[case::signalled(Network::Regtest, LlmqType::LlmqTestV17, None)]
  #[case::unknown(Network::Main, LlmqType::LlmqNone, Some(false))]
  fn types_at_the_tip(#[case] network: Network, #[case] llmq_type: LlmqType, #[case] state: Option<bool>) {
    assert_eq!(network.chain().consensus.is_llmq_enabled(llmq_type, 3_000_000), state);
  }

  /// The window includes both of its ends, in every interval.
  #[rstest]
  #[case::before(24 + 9, 24, false)]
  #[case::first(24 + 10, 24, true)]
  #[case::last(24 + 18, 24, true)]
  #[case::after(24 + 19, 24, false)]
  #[case::no_interval(10, 0, false)]
  fn commitments_are_mined_in_the_window(#[case] height: u32, #[case] dkg_interval: u16, #[case] is_mined: bool) {
    let params = LlmqParams {
      dkg_interval,
      ..LlmqParams::LLMQ_50_60
    };
    assert_eq!(params.is_mining_height(height), is_mined);
  }

  /// Rotation starts with a whole cycle. The testnet activation height falls
  /// inside the cycle of 769536, which therefore stays unrotated.
  #[rstest]
  #[case::before(Network::Main, LlmqType::Llmq60_75, 1_737_791, false)]
  #[case::first_cycle(Network::Main, LlmqType::Llmq60_75, 1_737_792, true)]
  #[case::straddling_cycle(Network::Testnet3, LlmqType::Llmq60_75, 769_823, false)]
  #[case::next_cycle(Network::Testnet3, LlmqType::Llmq60_75, 769_824, true)]
  #[case::first_blocks(Network::Regtest, LlmqType::LlmqTestDip0024, 23, false)]
  #[case::other_type(Network::Main, LlmqType::Llmq400_60, 2_000_000, false)]
  fn rotation_starts_with_a_cycle(
    #[case] network: Network,
    #[case] llmq_type: LlmqType,
    #[case] height: u32,
    #[case] rotates: bool,
  ) {
    assert_eq!(network.chain().consensus.is_llmq_rotating(llmq_type, height), rotates);
  }

  /// Mainnet starts with the cycle whose next block activates v19, and testnet
  /// with its first.
  #[rstest]
  #[case::mainnet_before(Network::Main, 1_899_072 - 288, false)]
  #[case::mainnet_first(Network::Main, 1_899_072, true)]
  #[case::testnet(Network::Testnet3, 769_824, true)]
  #[case::regtest(Network::Regtest, 24, true)]
  fn removed_members_are_dropped(#[case] network: Network, #[case] cycle_height: u32, #[case] is_dropped: bool) {
    assert_eq!(
      network.chain().consensus.drops_removed_members(cycle_height),
      is_dropped
    );
  }
}
