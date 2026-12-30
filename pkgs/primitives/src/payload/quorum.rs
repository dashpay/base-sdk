//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! LLMQ final commitment payload (type 6).

use crate::codec::impl_payload;
use crate::hash_impl;
use crate::rules::TxContext;

use dash_llmq::QrCommitment;
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{impl_new, Checkable};
use getset::{CopyGetters, Getters};

use core::fmt;

impl_new! {
/// Tx-level wrapper for QrCommitment (type 6).
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct QcTx {
  /// Payload version.
  #[getset(get_copy = "pub")]
  version: u16,
  /// Block height.
  #[getset(get_copy = "pub")]
  height: bitcoin_units::BlockHeight,
  /// The commitment itself.
  #[getset(get = "pub")]
  commitment: QrCommitment,
}
}

impl_payload!(QcTx);

impl QcTx {
  /// The payload version in use.
  pub const CURRENT_VERSION: u16 = 1;

  /// Checks that the height is that of the block.
  pub(crate) fn check_at(&self, ctx: &TxContext) -> Option<QcTxInvalid> {
    (self.height != ctx.height()).then_some(QcTxInvalid::BadHeight { height: self.height })
  }
}

impl BaseCodec for QcTx {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    Ok(Self {
      version: u16::decode(data)?,
      height: bitcoin_units::BlockHeight::from_u32(u32::decode(data)?),
      commitment: QrCommitment::decode(data)?,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.version.encode(buf);
    self.height.to_u32().encode(buf);
    self.commitment.encode(buf);
  }
}

/// Final commitment validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Unencodable)]
pub enum QcTxInvalid {
  /// `bad-qc-quorum-index`
  #[error("bad-qc-quorum-index")]
  BadQuorumIndex,
  /// The payload version is not in use.
  #[error("bad-qc-version: {version}")]
  BadPayloadVersion { version: u16 },
  /// `bad-qc-height`
  #[error("bad-qc-height: {height}")]
  BadHeight { height: bitcoin_units::BlockHeight },
}

impl Checkable for QcTx {
  type Error = QcTxInvalid;

  fn check(&self) -> Option<Self::Error> {
    if self.commitment.is_indexed() != self.commitment.quorum_index().is_some() {
      return Some(QcTxInvalid::BadQuorumIndex);
    }
    if self.version != Self::CURRENT_VERSION {
      return Some(QcTxInvalid::BadPayloadVersion { version: self.version });
    }
    None
  }
}

hash_impl!(QcTx);

impl fmt::Display for QcTx {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "QcTx {{ v{}, height: {} }}", self.version, self.height,)
  }
}

#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::prelude::*;

  use dash_dev::{assert_serde_rt, check_sptx, Corpus};
  use dash_llmq::{DynBitset, QrHash, QrType, QrVvecHash};
  use dash_params::Network;
  use dash_pkc::bls::{BlsPkBytes, BlsSigBytes};
  use dash_types::Numeric;
  use rstest::rstest;

  #[rstest]
  fn corpus_qctx() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "qctx");
    let items = corpus.entries::<QcTx>("qctx", check_sptx);
    assert_serde_rt("qctx", &items);
  }

  #[rstest]
  fn height_is_that_of_the_block() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "qctx");
    let (_, qctx) = corpus.entries::<QcTx>("qctx", |_, _, _| {}).pop_first().unwrap();
    let height = qctx.height();
    let next = bitcoin_units::BlockHeight::from_u32(height.to_u32() + 1);
    assert_eq!(qctx.check_at(&TxContext::new(Network::Main, height)), None);
    let expected = Some(QcTxInvalid::BadHeight { height });
    assert_eq!(qctx.check_at(&TxContext::new(Network::Main, next)), expected);
  }

  #[rstest]
  #[case::zero(0, Some(QcTxInvalid::BadPayloadVersion { version: 0 }))]
  #[case::current(1, None)]
  #[case::next(2, Some(QcTxInvalid::BadPayloadVersion { version: 2 }))]
  fn only_current_payload_version_passes(#[case] version: u16, #[case] expected: Option<QcTxInvalid>) {
    let commitment = QrCommitment::new(
      3,
      QrType::new(100),
      QrHash::ZERO,
      None,
      DynBitset::new(3, vec![0]).unwrap(),
      DynBitset::new(3, vec![0]).unwrap(),
      BlsPkBytes::default(),
      QrVvecHash::ZERO,
      BlsSigBytes::default(),
      BlsSigBytes::default(),
    );
    let tx = QcTx::new(version, bitcoin_units::BlockHeight::from_u32(1), commitment);
    assert_eq!(tx.check(), expected);
  }
}
