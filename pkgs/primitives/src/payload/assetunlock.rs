//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! AssetUnlock (type 9): Platform to L1.

use crate::codec::codec_payload;
use crate::rules::TxContext;
use crate::sign::tx_hash_with;
use crate::Transaction;

use dash_llmq::{llmq_sig_hash, request_id, QrHash};
use dash_num::Hash256;
use dash_params::LlmqType;
use dash_pkc::bls::BlsSigBytes;
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::Checkable;
use getset::CopyGetters;

use core::fmt;

/// Prefix of the request id of an asset unlock.
const REQUEST_ID_PREFIX: &str = "plwdtx";

codec_payload! {
/// AssetUnlock: Platform-to-L1 (type 9).
#[derive(Clone, CopyGetters, Debug, Eq, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct AssetUnlock {
  /// Payload version.
  #[getset(get_copy = "pub")]
  version: u8,
  /// Monotonic withdrawal sequence number.
  #[getset(get_copy = "pub")]
  index: u64,
  /// Duffs deducted from withdrawal.
  #[getset(get_copy = "pub")]
  fee: u32,
  /// Requested block height.
  #[getset(get_copy = "pub")]
  requested_height: u32,
  /// Quorum hash.
  #[getset(get_copy = "pub")]
  quorum_hash: QrHash,
  /// Quorum BLS authorization signature.
  #[getset(get_copy = "pub")]
  quorum_sig: BlsSigBytes,
}
}

/// Asset unlock validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Unencodable)]
pub enum AssetUnlockInvalid {
  /// `bad-assetunlocktx-version`
  #[error("bad-assetunlocktx-version: {version}")]
  BadVersion { version: u8 },
  /// `bad-txns-assetunlock-fee-outofrange`
  #[error("bad-txns-assetunlock-fee-outofrange: {fee}")]
  FeeOutOfRange { fee: u32 },
  /// `bad-assetunlocktx-have-input`
  #[error("bad-assetunlocktx-have-input")]
  HaveInput,
  /// `bad-assetunlocktx-too-many-outs`
  #[error("bad-assetunlocktx-too-many-outs: {count}")]
  TooManyOutputs { count: usize },
  /// `bad-assetunlock-too-late`
  #[error("bad-assetunlock-too-late: requested at {requested_height}")]
  OutsideWindow { requested_height: u32 },
}

impl Checkable for AssetUnlock {
  type Error = AssetUnlockInvalid;

  /// Checks the rules on the payload alone. The check of the transaction covers
  /// its inputs and outputs.
  fn check(&self) -> Option<Self::Error> {
    if self.version == 0 || self.version > 2 {
      return Some(AssetUnlockInvalid::BadVersion { version: self.version });
    }

    if self.fee == 0 {
      return Some(AssetUnlockInvalid::FeeOutOfRange { fee: self.fee });
    }

    None
  }
}

impl AssetUnlock {
  /// The most outputs an asset unlock pays.
  pub const MAX_OUTPUT_COUNT: usize = 32;

  /// Number of blocks that may hold the withdrawal, counted from the block
  /// after the requested height.
  pub const WINDOW: u32 = 48;

  /// Checks that the block is in the window of the withdrawal.
  pub(crate) fn check_at(&self, ctx: &TxContext) -> Option<AssetUnlockInvalid> {
    let requested_height = self.requested_height;
    let age = ctx.height().to_u32().checked_sub(requested_height);
    let is_open = age.is_some_and(|age| (1..=Self::WINDOW).contains(&age));
    (!is_open).then_some(AssetUnlockInvalid::OutsideWindow { requested_height })
  }

  /// Checks that `tx` spends nothing and pays few enough outputs.
  pub(crate) fn check_carrier(tx: &Transaction) -> Option<AssetUnlockInvalid> {
    if !tx.inputs().is_empty() {
      return Some(AssetUnlockInvalid::HaveInput);
    }
    let count = tx.outputs().len();
    (count > Self::MAX_OUTPUT_COUNT).then_some(AssetUnlockInvalid::TooManyOutputs { count })
  }

  /// The id of the signing request, from the withdrawal index.
  pub fn request_id(&self) -> Hash256 {
    request_id(REQUEST_ID_PREFIX, &self.index)
  }

  /// The message hash the quorum signs for this payload carried by `tx`.
  pub fn msg_hash(&self, tx: &Transaction) -> Hash256 {
    let unsigned = Self {
      quorum_sig: BlsSigBytes::default(),
      ..self.clone()
    };
    tx_hash_with(tx, &unsigned)
  }

  /// The digest the signing quorum of `llmq_type` signs for this payload
  /// carried by `tx`.
  pub fn sig_hash(&self, tx: &Transaction, llmq_type: LlmqType) -> Hash256 {
    llmq_sig_hash(
      llmq_type.into(),
      &self.quorum_hash,
      &self.request_id(),
      &self.msg_hash(tx),
    )
  }
}

impl fmt::Display for AssetUnlock {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "AssetUnlock {{ v{}, index: {} }}", self.version, self.index,)
  }
}

#[cfg(all(test, feature = "serde"))]
mod tests {
  use super::*;

  use bitcoin_units::BlockHeight;
  use dash_dev::{assert_serde_rt, check_sptx, Corpus};
  use dash_params::Network;
  use rstest::rstest;

  #[rstest]
  fn corpus_assetunlock() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "assetunlock");
    let items = corpus.entries::<AssetUnlock>("assetunlock", check_sptx);
    assert_serde_rt("assetunlock", &items);
  }

  #[rstest]
  #[case::v1(1, 1, None)]
  #[case::v2(2, 1, None)]
  #[case::v0(0, 1, Some(AssetUnlockInvalid::BadVersion { version: 0 }))]
  #[case::v3(3, 1, Some(AssetUnlockInvalid::BadVersion { version: 3 }))]
  #[case::v255(255, 1, Some(AssetUnlockInvalid::BadVersion { version: 255 }))]
  #[case::zero_fee(1, 0, Some(AssetUnlockInvalid::FeeOutOfRange { fee: 0 }))]
  #[case::v2_zero_fee(2, 0, Some(AssetUnlockInvalid::FeeOutOfRange { fee: 0 }))]
  fn check(#[case] version: u8, #[case] fee: u32, #[case] expected: Option<AssetUnlockInvalid>) {
    let unlock = AssetUnlock::new(version, 0, fee, 0, QrHash::default(), BlsSigBytes::default());
    assert_eq!(unlock.check(), expected);
  }

  /// The window ends with block 148 for a request at height 100.
  #[rstest]
  #[case::same_block(100, false)]
  #[case::first(101, true)]
  #[case::last(148, true)]
  #[case::expired(149, false)]
  fn withdrawals_have_a_window(#[case] height: u32, #[case] is_open: bool) {
    let unlock = AssetUnlock::new(1, 0, 1, 100, QrHash::default(), BlsSigBytes::default());
    let ctx = TxContext::new(Network::Main, BlockHeight::from_u32(height));
    let error = AssetUnlockInvalid::OutsideWindow { requested_height: 100 };
    assert_eq!(unlock.check_at(&ctx), (!is_open).then_some(error));
  }
}
