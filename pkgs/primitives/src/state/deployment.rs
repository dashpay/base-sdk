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
use dash_types::type_id::Unencodable;
use getset::Getters;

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
