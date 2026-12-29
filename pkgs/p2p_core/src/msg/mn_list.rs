//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Simplified masternode list.

use crate::codec::codec_p2p;
use crate::prelude::*;

use dash_llmq::{QrCommitment, QrHash};
use dash_params::LlmqType;
use dash_pkc::bls::BlsSigBytes;
use dash_primitives::{BlockHash, SimplifiedMnListEntry, Transaction, TxHash};
use dash_types::type_id::TypeId;
use getset::{CopyGetters, Getters};

use core::fmt;

codec_p2p! {
/// Deleted quorum identifier (type + hash).
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct DeletedQuorum {
  /// LLMQ type.
  #[getset(get_copy = "pub")]
  llmq_type: LlmqType,
  /// Quorum hash.
  #[cfg_attr(feature = "serde", serde(rename = "hash"))]
  #[getset(get_copy = "pub")]
  quorum_hash: QrHash,
}
}

codec_p2p! {
/// Requests a masternode list diff between two blocks.
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct GetMnListDiff {
  /// Base block hash (beginning of range).
  #[getset(get_copy = "pub")]
  base_block_hash: BlockHash,
  /// Target block hash (end of range).
  #[getset(get_copy = "pub")]
  block_hash: BlockHash,
}
}

codec_p2p! {
/// Response carrying the masternode list diff.
#[derive(Clone, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct MnListDiff {
  /// The full diff payload.
  #[getset(get = "pub")]
  payload: MnListDiffPayload,
}
}

codec_p2p! {
/// Full masternode list diff payload.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct MnListDiffPayload {
  /// Serialisation version.
  #[getset(get_copy = "pub")]
  version: u16,
  /// Base block hash (start of the diff range).
  #[getset(get_copy = "pub")]
  base_block_hash: BlockHash,
  /// Target block hash (end of the diff range).
  #[getset(get_copy = "pub")]
  block_hash: BlockHash,
  /// Number of transactions in the coinbase merkle proof.
  #[getset(get_copy = "pub")]
  total_transactions: u32,
  /// Merkle branch hashes.
  #[getset(get = "pub")]
  merkle_hashes: Vec<TxHash>,
  /// Merkle branch flag bytes.
  #[cfg_attr(feature = "serde", serde(with = "dash_types::serialize::hex"))]
  #[getset(get = "pub")]
  merkle_flags: Vec<u8>,
  /// Coinbase transaction (carries the MN list commitment).
  #[getset(get = "pub")]
  cb_tx: Transaction,
  /// ProTxHashes of removed masternodes.
  #[getset(get = "pub")]
  deleted_mns: Vec<TxHash>,
  /// New or updated masternode entries.
  #[getset(get = "pub")]
  mn_list: Vec<SimplifiedMnListEntry>,
  /// Removed quorums.
  #[getset(get = "pub")]
  deleted_quorums: Vec<DeletedQuorum>,
  /// New quorum final commitments.
  #[getset(get = "pub")]
  new_quorums: Vec<QrCommitment>,
  /// Chainlock signature mappings.
  #[getset(get = "pub")]
  quorum_cl_sigs: Vec<QuorumClSig>,
}
}

impl fmt::Display for MnListDiffPayload {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "mnlistdiff v{}: {}..{} ({} MNs, {} deleted)",
      self.version,
      self.base_block_hash,
      self.block_hash,
      self.mn_list.len(),
      self.deleted_mns.len(),
    )
  }
}

codec_p2p! {
/// Chainlock signature entry in the MN list diff.
///
/// Each entry maps a BLS signature to the indices (within
/// `new_quorums`) of the quorums it covers.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct QuorumClSig {
  /// BLS signature.
  #[getset(get_copy = "pub")]
  sig: BlsSigBytes,
  /// Indices into the `new_quorums` vector.
  #[getset(get = "pub")]
  index_set: Vec<u16>,
}
}

#[cfg(all(test, feature = "serde"))]
mod tests {
  use super::*;

  use dash_dev::{assert_serde_rt, check_wire, Corpus};
  use rstest::rstest;

  #[rstest]
  fn corpus_mnlistdiff() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "mnlistdiff");
    let items = corpus.entries::<MnListDiffPayload>("mnlistdiff", check_wire);
    assert_serde_rt("mnlistdiff", &items);
  }
}
