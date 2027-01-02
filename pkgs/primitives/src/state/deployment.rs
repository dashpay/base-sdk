//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Activation of the rule changes that blocks signal for (BIP9).

use super::active::is_active;
use crate::prelude::*;
use crate::{Block, SpecialPayload, Transaction, TxType, VERSIONBITS_NUM_BITS};

use bitcoin_units::BlockHeight;
use dash_params::{Bip9Deployment, BuriedDeployment, Network};
use dash_types::{impl_new, type_id::Unencodable};
use getset::{CopyGetters, Getters};

/// The top three bits of a block version.
const TOP_MASK: u32 = 0xe000_0000;

/// The value of the top three bits in a block version that signals.
const TOP_BITS: u32 = 0x2000_0000;

/// How far a deployment has come, for all blocks of a period.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Unencodable)]
pub enum DeploymentState {
  /// Signalling has not started.
  Defined,
  /// Blocks signal.
  Started {
    /// Height of the first block of the first period in this state.
    since: BlockHeight,
  },
  /// Enough blocks signalled.
  LockedIn,
  /// The rules hold.
  Active,
  /// Too few blocks signalled in time.
  Failed,
}

impl_new! {
/// What a period of blocks says about a deployment.
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, Unencodable)]
#[getset(get_copy = "pub")]
pub struct DeploymentPeriod {
  /// Height of the last block.
  end: BlockHeight,
  /// Median time past of the last block.
  median_time: i64,
  /// Number of blocks for which [`is_signalling`] holds.
  signals: u32,
  /// Height of the masternode signal for the bit of the deployment, as in
  /// [`HardForkSignals`] at the last block.
  signal_height: Option<BlockHeight>,
}
}

impl DeploymentState {
  /// State of the first period of the chain.
  pub fn genesis(deployment: &Bip9Deployment) -> Self {
    match deployment.start_time {
      Bip9Deployment::ALWAYS_ACTIVE => Self::Active,
      Bip9Deployment::NEVER_ACTIVE => Self::Failed,
      _ => Self::Defined,
    }
  }

  /// State of the period that follows `period`, which is in this state.
  #[must_use]
  pub fn next(self, network: Network, deployment: &Bip9Deployment, period: &DeploymentPeriod) -> Self {
    let next_height = period.end.to_u32().saturating_add(1);
    match self {
      Self::Defined => {
        let is_signalled = !deployment.use_ehf || period.signal_height.is_some_and(|height| height <= period.end);
        let is_past_start =
          period.median_time >= deployment.start_time && period.end >= network.consensus().min_bip9_warning_height;
        if is_signalled && is_past_start {
          Self::Started {
            since: BlockHeight::from_u32(next_height),
          }
        } else {
          self
        }
      }
      Self::Started { since } => {
        let elapsed = next_height.saturating_sub(since.to_u32());
        let attempt = (elapsed / deployment_window(network, deployment).max(1)).saturating_sub(1);
        if i64::from(period.signals) >= deployment_threshold(network, deployment, attempt) {
          Self::LockedIn
        } else if period.median_time >= deployment.timeout {
          Self::Failed
        } else {
          self
        }
      }
      Self::LockedIn if next_height >= deployment.min_activation_height.to_u32() => Self::Active,
      Self::LockedIn | Self::Active | Self::Failed => self,
    }
  }
}

/// Whether a block of `version` signals for `deployment`.
pub fn is_signalling(deployment: &Bip9Deployment, version: i32) -> bool {
  let version = version as u32;
  version & TOP_MASK == TOP_BITS && version & deployment_mask(deployment) != 0
}

/// The bit that blocks set in their version for `deployment`.
fn deployment_mask(deployment: &Bip9Deployment) -> u32 {
  1u32.checked_shl(deployment.bit.unsigned_abs()).unwrap_or(0)
}

/// Number of blocks in a period of `deployment`. A period starts at each
/// multiple of it.
pub fn deployment_window(network: Network, deployment: &Bip9Deployment) -> u32 {
  match u32::try_from(deployment.window_size) {
    Ok(window) if window > 0 => window,
    _ => network.consensus().miner_confirmation_window,
  }
}

/// Number of blocks that must signal in a period, after `attempt` periods
/// without enough signals. It falls with each attempt.
pub fn deployment_threshold(network: Network, deployment: &Bip9Deployment, attempt: u32) -> i64 {
  if deployment.threshold_start == 0 {
    return network.consensus().rule_change_activation_threshold.into();
  }
  if deployment.threshold_min == 0 || deployment.falloff_coeff == 0 {
    return deployment.threshold_start;
  }
  let window = i64::from(deployment_window(network, deployment));
  let squared = i64::from(attempt).saturating_mul(attempt.into());
  let falloff = squared.saturating_mul(window) / 100 / deployment.falloff_coeff;
  deployment
    .threshold_min
    .max(deployment.threshold_start.saturating_sub(falloff))
}

/// Failure to connect the masternode signals of a block.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum HardForkSignalInvalid {
  /// `bad-mnhf-duplicates-in-block`
  #[error("bad-mnhf-duplicates-in-block: {bit}")]
  DuplicateInBlock { bit: u8 },
  /// `bad-mnhf-duplicate`
  #[error("bad-mnhf-duplicate: {bit}")]
  Duplicate { bit: u8 },
  /// `bad-mnhf-non-mn-fork`
  #[error("bad-mnhf-non-mn-fork: {bit}")]
  NotSignallable { bit: u8 },
}

/// The version bits that masternodes have signalled for, with the heights of
/// the blocks that hold the signals.
#[derive(Clone, Debug, Default, Eq, Getters, Hash, PartialEq, Unencodable)]
pub struct HardForkSignals {
  /// Heights by version bit.
  #[getset(get = "pub")]
  heights: BTreeMap<u8, BlockHeight>,
}

impl HardForkSignals {
  /// Adds the signals of the block at `height`, whose median time past is
  /// `median_time`. The transactions must be valid by themselves.
  ///
  /// Signals last from v20 on. Before v20, each block drops the signals of
  /// earlier blocks.
  ///
  /// # Errors
  ///
  /// Returns `DuplicateInBlock` and `Duplicate` for a repeated signal, and
  /// `NotSignallable` for a bit that [`is_signallable`] rules out.
  pub fn connect(
    &mut self,
    network: Network,
    block: &Block,
    height: BlockHeight,
    median_time: i64,
  ) -> Result<(), HardForkSignalInvalid> {
    let mut bits = BTreeSet::new();
    let is_signal = |tx: &&Transaction| tx.tx_type() == TxType::MnhfSignal;
    for tx in block.transactions().iter().skip(1).filter(is_signal) {
      if let Some(Ok(SpecialPayload::MnhfSignal(signal))) = tx.decode_payload() {
        let bit = signal.version_bit();
        if !bits.insert(bit) {
          return Err(HardForkSignalInvalid::DuplicateInBlock { bit });
        }
      }
    }
    let has_lasted = is_active(network, BuriedDeployment::V20, height);
    for &bit in &bits {
      if has_lasted && self.heights.contains_key(&bit) {
        return Err(HardForkSignalInvalid::Duplicate { bit });
      }
      if !is_signallable(network, bit, median_time) {
        return Err(HardForkSignalInvalid::NotSignallable { bit });
      }
    }
    if !has_lasted {
      self.heights.clear();
    }
    // A signal is void for a deployment that starts after it.
    bits.retain(|&bit| deployments_on(network, bit).all(|deployment| median_time >= deployment.start_time));
    self.heights.extend(bits.into_iter().map(|bit| (bit, height)));
    Ok(())
  }
}

/// Whether masternodes may signal for `bit` at `median_time`.
///
/// A transaction is checked at the median time past of the previous block, and
/// a block at its own median time past. Bits without a deployment at that time
/// pass.
pub fn is_signallable(network: Network, bit: u8, median_time: i64) -> bool {
  bit < VERSIONBITS_NUM_BITS
    && deployments_on(network, bit)
      .find(|deployment| (deployment.start_time..=deployment.timeout).contains(&median_time))
      .is_none_or(|deployment| deployment.use_ehf)
}

/// The deployments of `network` that use `bit`.
fn deployments_on(network: Network, bit: u8) -> impl Iterator<Item = &'static Bip9Deployment> {
  let all = &network.consensus().deployments;
  [&all.test_dummy, &all.evo_shares, &all.relay_fee, &all.pqai]
    .into_iter()
    .filter(move |deployment| deployment.bit == i32::from(bit))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{BlockHeader, MnHardFork};

  use dash_llmq::QrHash;
  use dash_pkc::bls::BlsSigBytes;
  use dash_types::codec::BaseCodec;
  use rstest::rstest;

  /// The deployment of `versionbits_test` in the reference implementation at
  /// v24.1.0-rc.4.
  const DEPLOYMENT: Bip9Deployment = Bip9Deployment {
    bit: 8,
    start_time: 10_000,
    timeout: 20_000,
    min_activation_height: BlockHeight::from_u32(0),
    window_size: 1000,
    threshold_start: 900,
    threshold_min: 0,
    falloff_coeff: 0,
    use_ehf: false,
  };

  /// Blocks up to a height, with their time and whether they signal.
  type Run = (usize, i64, bool);

  /// State of each period after the first, by its initial.
  fn states(deployment: &Bip9Deployment, runs: &[Run]) -> String {
    let mut blocks = Vec::new();
    for &(height, time, signals) in runs {
      blocks.resize(height, (time, signals));
    }
    let mut state = DeploymentState::genesis(deployment);
    let mut end = 0;
    let next = blocks.as_chunks::<1000>().0.iter().map(|period| {
      end += 1000;
      let mut times: Vec<_> = period.iter().rev().take(11).map(|block| block.0).collect();
      times.sort_unstable();
      let period = DeploymentPeriod {
        end: BlockHeight::from_u32(end - 1),
        median_time: times[5],
        signals: period.iter().filter(|block| block.1).count() as u32,
        signal_height: None,
      };
      state = state.next(Network::Regtest, deployment, &period);
      format!("{state:?}").remove(0)
    });
    next.collect()
  }

  /// The chains of `versionbits_test`, without the runs that end at a height
  /// where nothing changes.
  #[rstest]
  #[case::fails_after_timeout(
    &[(989, 989, true), (1000, 20_000, true), (1999, 30_001, false), (4000, 30_002, true)],
    "SFFF",
    "SFFF"
  )]
  #[case::one_signal_short(
    &[(1000, 9999, true), (2000, 10_000, true), (2051, 10_010, false), (2950, 10_020, true),
      (3000, 20_000, false), (4000, 20_010, true)],
    "DSFF",
    "DSFF"
  )]
  #[case::locks_in_at_timeout(
    &[(1000, 9999, true), (2000, 10_000, true), (3000, 30_000, true), (24_000, 30_001, false)],
    "DSLAAAAAAAAAAAAAAAAAAAAA",
    "DSLLLLLLLLLLLLAAAAAAAAAA"
  )]
  #[case::just_enough_signals(
    &[(1000, 9999, true), (2000, 10_000, true), (2050, 10_010, false), (2950, 10_020, true),
      (2999, 19_999, false), (3000, 29_999, false), (4000, 30_001, false)],
    "DSLA",
    "DSLL"
  )]
  #[case::fails_after_many_periods(
    &[(1000, 1000, false), (2000, 2000, false), (5000, 10_000, false), (6000, 20_000, false), (8000, 20_000, true)],
    "DDSSSFFF",
    "DDSSSFFF"
  )]
  fn states_follow_the_reference(#[case] runs: &[Run], #[case] expected: &str, #[case] expected_delayed: &str) {
    let delayed = Bip9Deployment {
      min_activation_height: BlockHeight::from_u32(15_000),
      ..DEPLOYMENT
    };
    assert_eq!(states(&DEPLOYMENT, runs), expected);
    assert_eq!(states(&delayed, runs), expected_delayed);
  }

  /// A deployment for masternodes starts after the period that their signal is
  /// in, and none starts below the warning height.
  #[rstest]
  #[case::no_signal(Network::Regtest, 999, None, false)]
  #[case::signal(Network::Regtest, 999, Some(999), true)]
  #[case::later_signal(Network::Regtest, 999, Some(1000), false)]
  #[case::below_warning_height(Network::Main, 2_589_999, Some(999), false)]
  #[case::above_warning_height(Network::Main, 2_590_999, Some(999), true)]
  fn masternodes_start_signalling(
    #[case] network: Network,
    #[case] end: u32,
    #[case] signal: Option<u32>,
    #[case] starts: bool,
  ) {
    let deployment = Bip9Deployment {
      use_ehf: true,
      ..DEPLOYMENT
    };
    let period = DeploymentPeriod {
      end: BlockHeight::from_u32(end),
      median_time: 10_000,
      signals: 0,
      signal_height: signal.map(BlockHeight::from_u32),
    };
    let since = BlockHeight::from_u32(end + 1);
    let expected = if starts {
      DeploymentState::Started { since }
    } else {
      DeploymentState::Defined
    };
    let state = DeploymentState::genesis(&deployment);
    assert_eq!(state.next(network, &deployment, &period), expected);
  }

  /// The threshold of `evo_shares` on testnet falls from 80 to its least of 60
  /// after ten attempts, as in `dynamic_activation_thresholds_tests`.
  #[rstest]
  #[case::first(0, 80)]
  #[case::rounded_down(4, 77)]
  #[case::after_nine(9, 64)]
  #[case::after_ten(10, 60)]
  #[case::least(11, 60)]
  #[case::largest(u32::MAX, 60)]
  fn threshold_falls_to_its_least(#[case] attempt: u32, #[case] expected: i64) {
    let deployment = &Network::Testnet3.consensus().deployments.evo_shares;
    assert_eq!(deployment_threshold(Network::Testnet3, deployment, attempt), expected);
  }

  /// `evo_shares` on testnet needs 80 of 100 blocks in its first period, and 77
  /// in its fifth.
  #[rstest]
  #[case::first_short(199, 79, false)]
  #[case::first(199, 80, true)]
  #[case::fifth_short(599, 76, false)]
  #[case::fifth(599, 77, true)]
  fn later_periods_need_fewer_signals(#[case] end: u32, #[case] signals: u32, #[case] locks_in: bool) {
    let deployment = &Network::Testnet3.consensus().deployments.evo_shares;
    let started = DeploymentState::Started {
      since: BlockHeight::from_u32(100),
    };
    let period = DeploymentPeriod {
      end: BlockHeight::from_u32(end),
      median_time: deployment.start_time,
      signals,
      signal_height: None,
    };
    let expected = if locks_in { DeploymentState::LockedIn } else { started };
    assert_eq!(started.next(Network::Testnet3, deployment, &period), expected);
  }

  #[rstest]
  #[case::bit(0x2000_0100, true)]
  #[case::other_bit(0x2000_0200, false)]
  #[case::other_top_bits(0x6000_0100, false)]
  #[case::no_top_bits(0x100, false)]
  fn signalling_needs_the_top_bits(#[case] version: i32, #[case] expected: bool) {
    assert_eq!(is_signalling(&DEPLOYMENT, version), expected);
  }

  /// Bit 1 of testnet, which no deployment takes, on each side of v20.
  #[rstest]
  fn signals_last_from_v20() {
    let mut signals = HardForkSignals::default();
    for (height, bits, expected) in [
      (905_097, &[1][..], Ok(1)),
      (905_098, &[1], Ok(1)),
      (905_099, &[2], Ok(1)),
      (905_100, &[1], Ok(2)),
      (905_101, &[2], Err(HardForkSignalInvalid::Duplicate { bit: 2 })),
    ] {
      let outcome = signals.connect(Network::Testnet3, &block_with(bits), BlockHeight::from_u32(height), 0);
      assert_eq!(outcome.map(|()| signals.heights().len()), expected, "{height}");
    }
  }

  /// A block with a masternode signal for each of `bits`.
  fn block_with(bits: &[u8]) -> Block {
    let coinbase = Transaction::new(1, TxType::Spend, Vec::new(), Vec::new(), 0, Vec::new());
    let signals = bits.iter().map(|&bit| {
      let mut payload = Vec::new();
      MnHardFork::new(1, bit, QrHash::default(), BlsSigBytes::default()).encode(&mut payload);
      Transaction::new(3, TxType::MnhfSignal, Vec::new(), Vec::new(), 0, payload)
    });
    Block::new(BlockHeader::default(), [coinbase].into_iter().chain(signals).collect())
  }

  /// `evo_shares` takes bit 14 on mainnet from its start time to its timeout.
  /// No deployment takes bit 1, and `test_dummy` takes no signals
  /// from masternodes.
  #[rstest]
  #[case::at_start(&[14], 1_794_182_400, Ok(true))]
  #[case::before_start(&[14], 1_794_182_399, Ok(false))]
  #[case::at_timeout(&[14], 1_857_340_800, Ok(true))]
  #[case::after_timeout(&[14], 1_857_340_801, Ok(true))]
  #[case::unknown_bit(&[1, 14], 1_794_182_400, Ok(true))]
  #[case::miner_deployment(&[28], 1_794_182_400, Err(HardForkSignalInvalid::NotSignallable { bit: 28 }))]
  #[case::out_of_bounds(&[29], 1_794_182_400, Err(HardForkSignalInvalid::NotSignallable { bit: 29 }))]
  #[case::twice(&[14, 14], 1_794_182_400, Err(HardForkSignalInvalid::DuplicateInBlock { bit: 14 }))]
  fn signals_connect(
    #[case] bits: &[u8],
    #[case] median_time: i64,
    #[case] expected: Result<bool, HardForkSignalInvalid>,
  ) {
    let height = BlockHeight::from_u32(2_600_000);
    let mut signals = HardForkSignals::default();
    let outcome = signals.connect(Network::Main, &block_with(bits), height, median_time);
    let is_kept = signals.heights().get(&bits[0]) == Some(&height);
    assert_eq!(outcome.map(|()| is_kept), expected);
    if is_kept {
      let next = signals.connect(Network::Main, &block_with(&bits[..1]), height, median_time);
      assert_eq!(next, Err(HardForkSignalInvalid::Duplicate { bit: bits[0] }));
      assert_eq!(
        signals.connect(Network::Main, &block_with(&[]), height, median_time),
        Ok(())
      );
    }
  }
}
