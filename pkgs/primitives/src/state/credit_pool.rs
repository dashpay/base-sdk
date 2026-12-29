//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The credit pool, which holds the coins locked for Platform.

use super::active::is_active;
use super::reward::{masternode_share, platform_share};
use crate::prelude::*;
use crate::{Block, SpecialPayload, Transaction, TxType};

use bitcoin_units::{BlockHeight, SignedAmount};
use dash_params::{BuriedDeployment, Network};
use dash_script::Opcode;
use dash_types::type_id::Unencodable;
use dash_types::Numeric;
use getset::{CopyGetters, Getters};

/// Drop of the pool allowed within a window, in percent.
const MAX_DROP_PERCENT: i64 = 20;

/// Drop of the pool that is always allowed within a window, 2000 DASH.
const MIN_DROP: i64 = 2000 * 100_000_000;

/// Failure to connect a block to the credit pool.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum CreditPoolInvalid {
  /// `failed-creditpool-lock-payload` or `failed-creditpool-unlock-payload`
  #[error("failed-creditpool-payload")]
  BadPayload,
  /// `failed-creditpool-lock-invalid`
  #[error("failed-creditpool-lock-invalid")]
  NoLockOutput,
  /// `failed-creditpool-unlock-txout-outofrange`
  #[error("failed-creditpool-unlock-txout-outofrange: {value}")]
  NegativeOutput { value: i64 },
  /// `failed-creditpool-unlock-too-much`
  #[error("failed-creditpool-unlock-too-much: {limit}")]
  UnlockTooMuch { limit: i64 },
  /// `failed-creditpool-unlock-duplicated-index`
  #[error("failed-creditpool-unlock-duplicated-index: {index}")]
  DuplicateIndex { index: u64 },
  /// `failed-creditpool-lock-overflow` or `failed-checkcreditpooldiff`
  #[error("failed-creditpool-overflow")]
  Overflow,
}

/// The credit pool after a block. It is empty until v20.
#[derive(Clone, CopyGetters, Debug, Default, Eq, Getters, Hash, PartialEq, Unencodable)]
pub struct CreditPool {
  /// Coins in the pool, in duffs.
  #[getset(get_copy = "pub")]
  balance: i64,
  /// The most that the next block may withdraw, in duffs.
  #[getset(get_copy = "pub")]
  limit: i64,
  /// Indexes of all withdrawals so far.
  #[getset(get = "pub")]
  indexes: BTreeSet<u64>,
}

impl CreditPool {
  /// The pool after the block at `height`, from the `balance` that its coinbase
  /// transaction records and the `indexes` of all withdrawals up to it.
  ///
  /// `window_start` is the balance after the block `credit_pool_period_blocks`
  /// lower, or zero if there is no such balance.
  pub fn new(network: Network, height: BlockHeight, balance: i64, window_start: i64, indexes: BTreeSet<u64>) -> Self {
    let limit = if is_active(network, BuriedDeployment::V24, height) {
      unlock_limit(balance, window_start)
    } else {
      balance
    };
    Self {
      balance,
      limit,
      indexes,
    }
  }

  /// Moves the pool on to the block at `height`, which has the subsidy
  /// `subsidy`. A failure leaves the pool unchanged.
  ///
  /// `window_start` has the meaning given in [`CreditPool::new`].
  ///
  /// # Errors
  ///
  /// Returns `BadPayload` for a malformed payload, `NoLockOutput` for a deposit
  /// that burns nothing, `NegativeOutput`, `UnlockTooMuch` and `DuplicateIndex`
  /// for a withdrawal, and `Overflow` for the balance.
  pub fn connect(
    &mut self,
    network: Network,
    block: &Block,
    height: BlockHeight,
    subsidy: SignedAmount,
    window_start: i64,
  ) -> Result<(), CreditPoolInvalid> {
    if !is_active(network, BuriedDeployment::V20, height) {
      return Ok(());
    }

    let (mut locked, mut unlocked) = (0i64, 0i64);
    let mut added = BTreeSet::new();
    let moves_coins = |tx: &&Transaction| matches!(tx.tx_type(), TxType::AssetLock | TxType::AssetUnlock);
    for tx in block.transactions().iter().skip(1).filter(moves_coins) {
      match tx.decode_payload() {
        Some(Ok(SpecialPayload::AssetLock(_))) => {
          let amount = locked_amount(tx).ok_or(CreditPoolInvalid::NoLockOutput)?;
          locked = locked.checked_add(amount).ok_or(CreditPoolInvalid::Overflow)?;
        }
        Some(Ok(SpecialPayload::AssetUnlock(unlock))) => {
          let limit = self.limit;
          let amounts = tx.outputs().iter().map(|output| output.value().to_sat());
          if let Some(value) = amounts.clone().find(|value| value.is_negative()) {
            return Err(CreditPoolInvalid::NegativeOutput { value });
          }
          unlocked = amounts
            .chain([i64::from(unlock.fee())])
            .try_fold(unlocked, i64::checked_add)
            .filter(|&unlocked| unlocked <= limit)
            .ok_or(CreditPoolInvalid::UnlockTooMuch { limit })?;
          let index = unlock.index();
          if self.indexes.contains(&index) || !added.insert(index) {
            return Err(CreditPoolInvalid::DuplicateIndex { index });
          }
        }
        _ => return Err(CreditPoolInvalid::BadPayload),
      }
    }

    let platform = if is_active(network, BuriedDeployment::MnRr, height) {
      platform_share(masternode_share(network, height, subsidy)).to_sat()
    } else {
      0
    };
    // Withdrawals come off first, as deposits could overflow before them.
    let balance = [-unlocked, locked, platform]
      .into_iter()
      .try_fold(self.balance, i64::checked_add)
      .ok_or(CreditPoolInvalid::Overflow)?;

    let mut indexes = core::mem::take(&mut self.indexes);
    indexes.extend(added);
    *self = Self::new(network, height, balance, window_start, indexes);
    Ok(())
  }
}

/// The deposit of an asset lock, the first output that burns coins.
fn locked_amount(tx: &Transaction) -> Option<i64> {
  let burn = tx
    .outputs()
    .iter()
    .find(|output| output.script_pubkey().as_bytes().first() == Some(&Opcode::Return.to_base()))?;
  Some(burn.value().to_sat())
}

/// The most that a block may withdraw from a pool of `balance` from v24 on.
///
/// The pool may fall below its balance at the start of the window by the
/// allowed drop. What it gained since then can go too.
fn unlock_limit(balance: i64, window_start: i64) -> i64 {
  let allowed_drop = (window_start.saturating_mul(MAX_DROP_PERCENT) / 100).max(MIN_DROP);
  let dropped = window_start.saturating_sub(balance);
  allowed_drop.saturating_sub(dropped).max(0).min(balance)
}

#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::super::testing::mainnet_blocks;
  use super::super::BlockSubsidy;
  use super::*;
  use crate::{AssetLock, AssetUnlock, BlockHeader, TxOut};

  use bitcoin_primitives::script::ScriptPubKeyBuf;
  use dash_llmq::QrHash;
  use dash_num::CompactTarget;
  use dash_pkc::bls::BlsSigBytes;
  use dash_types::codec::BaseCodec;
  use rstest::rstest;

  const DASH: i64 = 100_000_000;

  /// Vectors of `UnlockLimitV24` from `evo_assetlocks_tests` of the reference
  /// implementation at v24.1.0-rc.4.
  #[rstest]
  #[case::drop_of_a_fifth(15_000 * DASH, 15_000 * DASH, 3000 * DASH)]
  #[case::least_drop(5000 * DASH, 5000 * DASH, 2000 * DASH)]
  #[case::no_upper_bound(40_000 * DASH, 40_000 * DASH, 8000 * DASH)]
  #[case::part_used(14_000 * DASH, 15_000 * DASH, 2000 * DASH)]
  #[case::one_duff_left(12_000 * DASH + 1, 15_000 * DASH, 1)]
  #[case::used_up(12_000 * DASH, 15_000 * DASH, 0)]
  #[case::overdrawn(11_000 * DASH, 15_000 * DASH, 0)]
  #[case::small_pool(100 * DASH, 100 * DASH, 100 * DASH)]
  #[case::gained(16_000 * DASH, 15_000 * DASH, 4000 * DASH)]
  #[case::gained_a_lot(45_000 * DASH, 40_000 * DASH, 13_000 * DASH)]
  #[case::empty_after_drop(0, 5000 * DASH, 0)]
  #[case::new_pool(123 * DASH, 0, 123 * DASH)]
  #[case::rounded_down(10_000 * DASH + 4, 10_000 * DASH + 4, 2000 * DASH)]
  #[case::rounded_up(10_000 * DASH + 5, 10_000 * DASH + 5, 2000 * DASH + 1)]
  fn unlock_limit_matches_vectors(#[case] balance: i64, #[case] window_start: i64, #[case] expected: i64) {
    assert_eq!(unlock_limit(balance, window_start), expected);
  }

  /// The window limits the pool from v24.
  #[rstest]
  #[case::before_v24(2_588_543, 15_000 * DASH)]
  #[case::v24(2_588_544, 3000 * DASH)]
  fn limit_starts_with_v24(#[case] height: u32, #[case] expected: i64) {
    let height = BlockHeight::from_u32(height);
    let pool = CreditPool::new(Network::Main, height, 15_000 * DASH, 15_000 * DASH, BTreeSet::new());
    assert_eq!(pool.limit(), expected);
  }

  fn balance_of(block: &Block) -> Option<i64> {
    match block.transactions()[0].decode_payload() {
      Some(Ok(SpecialPayload::CoinbaseCommitment(commitment))) => commitment.credit_pool_balance(),
      _ => None,
    }
  }

  /// Each mined block records the balance that follows from the previous block.
  #[rstest]
  fn mined_blocks_record_the_balance() {
    let blocks = mainnet_blocks();
    let mut checked = Vec::new();
    for (&height, block) in &blocks {
      let (Some(previous), Some(balance)) = (blocks.get(&(height - 1)), balance_of(block)) else {
        continue;
      };
      let bits = CompactTarget::new(previous.header().bits());
      let height = BlockHeight::from_u32(height);
      let subsidy = BlockSubsidy::new(Network::Main, height, bits).unwrap().block();
      let start = balance_of(previous).unwrap_or(0);
      let mut pool = CreditPool::new(Network::Main, height, start, 0, BTreeSet::new());
      assert_eq!(pool.connect(Network::Main, block, height, subsidy, 0), Ok(()));
      assert_eq!(pool.balance(), balance, "{height}");
      checked.push(height.to_u32());
    }
    assert_eq!(
      checked,
      [1_987_776, 1_987_777, 2_128_896, 2_128_897, 2_201_472, 2_201_473]
    );
  }

  fn output(duffs: i64, script: &[u8]) -> TxOut {
    TxOut::new(
      SignedAmount::from_sat(duffs).unwrap(),
      ScriptPubKeyBuf::from_bytes(script.to_vec()),
    )
  }

  fn special(tx_type: TxType, outputs: Vec<TxOut>, payload: &impl BaseCodec) -> Transaction {
    let mut raw = Vec::new();
    payload.encode(&mut raw);
    Transaction::new(3, tx_type, Vec::new(), outputs, 0, raw)
  }

  /// Withdraws `duffs` and a fee of 1.
  fn unlock(index: u64, duffs: i64) -> Transaction {
    let payload = AssetUnlock::new(1, index, 1, 0, QrHash::default(), BlsSigBytes::default());
    special(TxType::AssetUnlock, vec![output(duffs, &[0x51])], &payload)
  }

  /// Deposits `duffs` in the second of three outputs.
  fn lock(duffs: i64) -> Transaction {
    let outputs = vec![output(5, &[0x51]), output(duffs, &[0x6a]), output(7, &[0x6a])];
    special(TxType::AssetLock, outputs, &AssetLock::new(1, Vec::new()))
  }

  /// The cap of a fifth first holds for the second block of v24. Blocks before
  /// v20 leave the pool unchanged.
  #[rstest]
  #[case::before_v20(1_987_775, 6000 * DASH, Ok(15_000 * DASH))]
  #[case::first_of_v24(2_588_544, 6000 * DASH, Ok(9000 * DASH - 1))]
  #[case::second_of_v24(2_588_545, 6000 * DASH, Err(CreditPoolInvalid::UnlockTooMuch { limit: 3000 * DASH }))]
  #[case::within_the_cap(2_588_545, 3000 * DASH - 1, Ok(12_000 * DASH))]
  fn activations_change_the_limit(
    #[case] height: u32,
    #[case] withdrawn: i64,
    #[case] expected: Result<i64, CreditPoolInvalid>,
  ) {
    let start = 15_000 * DASH;
    let [previous, height] = [height - 1, height].map(BlockHeight::from_u32);
    let mut pool = CreditPool::new(Network::Main, previous, start, start, BTreeSet::new());
    let coinbase = Transaction::new(3, TxType::Spend, Vec::new(), Vec::new(), 0, Vec::new());
    let block = Block::new(BlockHeader::default(), vec![coinbase, unlock(1, withdrawn)]);
    let outcome = pool.connect(Network::Main, &block, height, SignedAmount::ZERO, start);
    assert_eq!(outcome.map(|()| pool.balance()), expected);
  }

  /// The pool starts with 100 duffs and withdrawal 7. A deposit in the block
  /// adds nothing to what the block may withdraw.
  #[rstest]
  #[case::empty(vec![], Ok(100))]
  #[case::deposits(vec![lock(10), lock(20)], Ok(130))]
  #[case::withdrawals(vec![unlock(1, 49), unlock(2, 49)], Ok(0))]
  #[case::fee_counts(vec![unlock(1, 100)], Err(CreditPoolInvalid::UnlockTooMuch { limit: 100 }))]
  #[case::deposit_first(vec![lock(10), unlock(1, 100)], Err(CreditPoolInvalid::UnlockTooMuch { limit: 100 }))]
  #[case::negative(vec![unlock(1, -10)], Err(CreditPoolInvalid::NegativeOutput { value: -10 }))]
  #[case::used_index(vec![unlock(7, 1)], Err(CreditPoolInvalid::DuplicateIndex { index: 7 }))]
  #[case::index_twice(vec![unlock(1, 1), unlock(1, 1)], Err(CreditPoolInvalid::DuplicateIndex { index: 1 }))]
  #[case::no_burn(
    vec![special(TxType::AssetLock, vec![output(1, &[0x51])], &AssetLock::new(1, Vec::new()))],
    Err(CreditPoolInvalid::NoLockOutput)
  )]
  #[case::bad_payload(vec![special(TxType::AssetUnlock, vec![], &0u8)], Err(CreditPoolInvalid::BadPayload))]
  fn blocks_move_the_pool(#[case] transactions: Vec<Transaction>, #[case] expected: Result<i64, CreditPoolInvalid>) {
    let height = BlockHeight::from_u32(2_000_000);
    let mut pool = CreditPool::new(Network::Main, height, 100, 0, BTreeSet::from([7]));
    let before = pool.clone();
    let coinbase = Transaction::new(3, TxType::Spend, Vec::new(), Vec::new(), 0, Vec::new());
    let block = Block::new(BlockHeader::default(), [vec![coinbase], transactions.clone()].concat());
    let outcome = pool.connect(Network::Main, &block, height, SignedAmount::ZERO, 0);
    assert_eq!(outcome.map(|()| pool.balance()), expected);
    if outcome.is_err() {
      assert_eq!(pool, before);
    } else {
      let withdrawn = transactions
        .iter()
        .filter(|tx| tx.tx_type() == TxType::AssetUnlock)
        .count();
      assert_eq!(pool.indexes().len(), 1 + withdrawn);
    }
  }
}
