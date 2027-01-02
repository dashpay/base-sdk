//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Simplified masternode list.

use crate::codec::codec_p2p;
use crate::msg::bloom::MAX_BLOCK_TRANSACTIONS;
use crate::prelude::*;

use dash_llmq::merkle::{MerkleProofError, PartialMerkleTree};
use dash_llmq::{QrCommitment, QrHash};
use dash_params::LlmqType;
use dash_pkc::bls::BlsSigBytes;
use dash_primitives::{
  BlockHash, CoinbaseCommitment, MerkleRoot, SimplifiedMnList, SimplifiedMnListEntry, SpecialPayload, Transaction,
  TxHash,
};
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::Hashable;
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

/// Failure to prove a [`MnListDiffPayload`] or the list it leads to.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum MnListDiffInvalid {
  /// The proof of the coinbase transaction is malformed.
  #[error(transparent)]
  BadTree(#[from] MerkleProofError),
  /// The proof places no coinbase transaction in the block.
  #[error("coinbase transaction is not proven by the block header")]
  UnprovenCoinbase,
  /// The payload of the coinbase transaction does not read.
  #[error("coinbase transaction has a malformed payload")]
  BadPayload,
  /// The coinbase transaction commits to no list.
  #[error("coinbase transaction commits to no masternode list")]
  NoCommitment,
  /// The root of the list differs from the root in the coinbase commitment.
  #[error("masternode list does not match its merkle root")]
  WrongList,
}

impl MnListDiffPayload {
  /// The partial merkle tree that proves [`Self::cb_tx`].
  pub fn coinbase_proof(&self) -> PartialMerkleTree {
    let hashes = self.merkle_hashes.iter().map(|&hash| hash.into()).collect();
    PartialMerkleTree::from_flags(self.total_transactions, &self.merkle_flags, hashes)
  }

  /// Reads the coinbase commitment of the target block and proves it against
  /// `header_root`, the merkle root in the header of that block.
  ///
  /// # Errors
  ///
  /// Returns `BadTree` for a malformed proof, `UnprovenCoinbase` when it leads
  /// to another root or to anything but the coinbase transaction, `BadPayload`
  /// when the commitment does not read, and `NoCommitment` without one.
  pub fn prove_coinbase(&self, header_root: &MerkleRoot) -> Result<CoinbaseCommitment, MnListDiffInvalid> {
    let (root, matches) = self.coinbase_proof().extract_matches(MAX_BLOCK_TRANSACTIONS)?;
    // An input rules out a transaction of 64 bytes, the size of two nodes.
    let is_proven = self.cb_tx.is_coinbase() && matches == [(0, self.cb_tx.hash().into())];
    if !is_proven || *header_root != root.into() {
      return Err(MnListDiffInvalid::UnprovenCoinbase);
    }
    match self.cb_tx.decode_payload() {
      Some(Ok(SpecialPayload::CoinbaseCommitment(commitment))) => Ok(commitment),
      Some(Err(_)) => Err(MnListDiffInvalid::BadPayload),
      _ => Err(MnListDiffInvalid::NoCommitment),
    }
  }

  /// Applies the diff to `base`, the list at its base block, and checks the
  /// outcome against the target block, whose header holds `header_root`.
  ///
  /// This proves the masternodes alone. The versions of their entries are not
  /// hashed, and the quorums and signatures in the diff are left unchecked.
  ///
  /// # Errors
  ///
  /// Returns the errors of [`Self::prove_coinbase`], and `WrongList` when the
  /// outcome does not match the root in the coinbase commitment.
  pub fn apply(
    &self,
    base: &SimplifiedMnList,
    header_root: &MerkleRoot,
  ) -> Result<SimplifiedMnList, MnListDiffInvalid> {
    let commitment = self.prove_coinbase(header_root)?;
    let mut list = base.clone();
    list.update(&self.deleted_mns, self.mn_list.iter().cloned());
    if list.merkle_root() != commitment.merkle_root_mn_list() {
      return Err(MnListDiffInvalid::WrongList);
    }
    Ok(list)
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
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;

  use dash_dev::{assert_serde_rt, check_wire, vec_from_hex, Corpus};
  use dash_num::Hash256;
  use dash_primitives::{NetInfo, OutPoint, TxIn, TxType};
  use dash_types::codec::BaseCodec;
  use dash_types::Numeric;
  use rstest::{fixture, rstest};

  #[rstest]
  fn corpus_mnlistdiff() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "mnlistdiff");
    let items = corpus.entries::<MnListDiffPayload>("mnlistdiff", check_wire);
    assert_serde_rt("mnlistdiff", &items);
  }

  #[fixture]
  fn paloma() -> [MnListDiffPayload; 2] {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "mnlistdiff");
    corpus
      .value::<[String; 2]>("paloma")
      .map(|raw| MnListDiffPayload::decode(&mut &vec_from_hex(&raw)[..]).unwrap())
  }

  /// The root that the proof leads to, used as the root of the header.
  fn header_root(diff: &MnListDiffPayload) -> MerkleRoot {
    diff.coinbase_proof().extract_matches(10).unwrap().0.into()
  }

  /// The coinbase commitments confirm the entries and their hashes.
  #[rstest]
  fn diffs_lead_to_the_committed_lists(paloma: [MnListDiffPayload; 2]) {
    let [first, second] = paloma;
    let list = first.apply(&SimplifiedMnList::default(), &header_root(&first)).unwrap();
    assert!(list
      .entries()
      .values()
      .any(|entry| matches!(entry.net_info(), NetInfo::Extended(_))));
    let root = header_root(&second);
    assert_eq!(second.apply(&list, &root).as_ref(), Ok(&list));
    let other_base = second.apply(&SimplifiedMnList::default(), &root);
    assert_eq!(other_base, Err(MnListDiffInvalid::WrongList));

    // The diff has to undo an extra entry and an outdated entry.
    let [extra, outdated] = [0, 1].map(|i| first.mn_list[i].clone());
    let mut base = SimplifiedMnList::default();
    let kept = first.mn_list[2..].iter().cloned();
    base.update(
      &[],
      kept.chain([
        with_ids(&extra, TxHash::ZERO),
        with_ids(&outdated, outdated.pro_reg_tx_hash()),
      ]),
    );
    let mut diff = second;
    diff.mn_list = vec![extra, outdated];
    assert_eq!(diff.apply(&base, &root), Err(MnListDiffInvalid::WrongList));
    diff.deleted_mns = vec![TxHash::ZERO];
    assert_eq!(diff.apply(&base, &root), Ok(list));
  }

  /// `entry` under another registration, with no confirmation yet.
  fn with_ids(entry: &SimplifiedMnListEntry, pro_reg_tx_hash: TxHash) -> SimplifiedMnListEntry {
    SimplifiedMnListEntry::new(
      entry.version(),
      pro_reg_tx_hash,
      BlockHash::ZERO,
      entry.net_info().clone(),
      entry.operator_key(),
      entry.voting_key_id(),
      entry.is_valid(),
      entry.mn_type(),
      entry.platform_http_port(),
      entry.platform_node_id(),
    )
  }

  /// `diff` with `cb_tx` as the only transaction of its block.
  fn with_coinbase(diff: &MnListDiffPayload, cb_tx: Transaction) -> MnListDiffPayload {
    MnListDiffPayload {
      total_transactions: 1,
      merkle_hashes: vec![cb_tx.hash()],
      merkle_flags: vec![1],
      cb_tx,
      ..diff.clone()
    }
  }

  #[rstest]
  #[case::commitment(TxType::CoinbaseCommitment, OutPoint::new(TxHash::ZERO, u32::MAX), 0, None)]
  #[case::spends_a_coin(
    TxType::CoinbaseCommitment,
    OutPoint::new(TxHash::ZERO, 0),
    0,
    Some(MnListDiffInvalid::UnprovenCoinbase)
  )]
  #[case::cut_payload(
    TxType::CoinbaseCommitment,
    OutPoint::new(TxHash::ZERO, u32::MAX),
    1,
    Some(MnListDiffInvalid::BadPayload)
  )]
  #[case::plain_coinbase(
    TxType::Spend,
    OutPoint::new(TxHash::ZERO, u32::MAX),
    0,
    Some(MnListDiffInvalid::NoCommitment)
  )]
  fn coinbase_must_commit(
    paloma: [MnListDiffPayload; 2],
    #[case] tx_type: TxType,
    #[case] spent: OutPoint,
    #[case] cut: usize,
    #[case] expected: Option<MnListDiffInvalid>,
  ) {
    let [diff, _] = paloma;
    let payload = diff.cb_tx.extra_payload();
    let payload = payload[..payload.len() - cut].to_vec();
    let input = TxIn::new(spent, Default::default(), 0);
    let cb_tx = Transaction::new(3, tx_type, vec![input], diff.cb_tx.outputs().to_vec(), 0, payload);
    let diff = with_coinbase(&diff, cb_tx);
    assert_eq!(diff.prove_coinbase(&header_root(&diff)).err(), expected);
  }

  #[rstest]
  fn coinbase_is_proven_at_place_zero(paloma: [MnListDiffPayload; 2]) {
    let [diff, other] = paloma;
    let root = header_root(&diff);
    assert_eq!(
      diff.prove_coinbase(&MerkleRoot::ZERO),
      Err(MnListDiffInvalid::UnprovenCoinbase)
    );
    let mut swapped = diff.clone();
    swapped.cb_tx = other.cb_tx;
    assert_eq!(swapped.prove_coinbase(&root), Err(MnListDiffInvalid::UnprovenCoinbase));

    let leaves = [(Hash256::ZERO, false), (diff.cb_tx.hash().into(), true)];
    let tree = PartialMerkleTree::build(&leaves).unwrap();
    let mut second_place = diff;
    second_place.total_transactions = tree.count();
    second_place.merkle_hashes = tree.hashes().iter().map(|&hash| hash.into()).collect();
    second_place.merkle_flags = vec![0b101];
    let root = header_root(&second_place);
    assert_eq!(
      second_place.prove_coinbase(&root),
      Err(MnListDiffInvalid::UnprovenCoinbase)
    );
  }
}
