//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BIP37 bloom filter messages.

use crate::codec::{codec_p2p, impl_p2p};
use crate::prelude::*;

use dash_llmq::merkle::{MerkleProofError, PartialMerkleTree};
use dash_num::hash_impl;
use dash_primitives::{BlockHeader, TxHash, MAX_DIP0001_BLOCK_SIZE};
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{enum_map, impl_new, impl_num, impl_vec};
use getset::{CopyGetters, Getters};

enum_map! {
  /// How matches update a [`FilterLoad`] filter. The two low bits select
  /// the mode.
  #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, TypeId)]
  pub enum BloomFlags, u8, Unknown {
    /// Matches leave the filter as it is.
    None = 0 => "none",
    /// A matched output's outpoint is added to the filter.
    All = 1 => "all",
    /// A matched output's outpoint is added to the filter only for a
    /// pay-to-pubkey or bare multisig output.
    PubkeyOnly = 2 => "pubkey_only",
  }
}

impl_num!(BloomFlags, u8);

hash_impl!(BloomFlags);

impl_new! {
/// A `filterload` payload.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct FilterLoad {
  /// The filter's bit field.
  #[cfg_attr(feature = "serde", serde(with = "dash_types::serialize::hex"))]
  #[getset(get = "pub")]
  filter: Vec<u8>,
  /// The number of hash functions.
  #[getset(get_copy = "pub")]
  hash_funcs: u32,
  /// A value added to each hash function's seed.
  #[getset(get_copy = "pub")]
  tweak: u32,
  /// How matches update the filter.
  #[getset(get_copy = "pub")]
  flags: BloomFlags,
}
}

impl_vec!(FilterLoad, { filter: Self::MAX_FILTER_SIZE, hash_funcs, tweak, flags });
impl_p2p!(FilterLoad);
hash_impl!(FilterLoad);

impl FilterLoad {
  /// The most bytes a `filterload` filter carries.
  pub const MAX_FILTER_SIZE: usize = 36_000;
}

impl_new! {
/// A `filteradd` payload.
#[derive(Clone, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct FilterAdd {
  /// The element to add.
  #[cfg_attr(feature = "serde", serde(with = "dash_types::serialize::hex"))]
  #[getset(get = "pub")]
  data: Vec<u8>,
}
}

impl_vec!(FilterAdd, { data: Self::MAX_DATA_SIZE });
impl_p2p!(FilterAdd);
hash_impl!(FilterAdd);

impl FilterAdd {
  /// The most bytes a `filteradd` element carries.
  pub const MAX_DATA_SIZE: usize = 520;
}

codec_p2p! {
/// A `merkleblock` payload, holding a block header and a partial merkle tree.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct MerkleBlock {
  /// The block's header.
  #[getset(get_copy = "pub")]
  header: BlockHeader,
  /// The matched transactions and their proof.
  #[getset(get = "pub")]
  txn: PartialMerkleTree,
}
}

/// Most transactions that a block holds, at 60 bytes each.
pub(super) const MAX_BLOCK_TRANSACTIONS: u32 = (MAX_DIP0001_BLOCK_SIZE / 60) as u32;

/// Failure to prove the matches of a [`MerkleBlock`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum MerkleBlockInvalid {
  /// The tree is malformed.
  #[error(transparent)]
  BadTree(#[from] MerkleProofError),
  /// The root of the tree differs from the root in the header.
  #[error("partial merkle tree does not match the block header")]
  WrongRoot,
}

impl MerkleBlock {
  /// The matched hashes with their places, proven against the merkle root of
  /// the header. The header itself is left unchecked.
  ///
  /// The root leaves the number of transactions open. Hash the transaction
  /// itself, of any length but 64 bytes, to tell a match from an inner node.
  ///
  /// # Errors
  ///
  /// Returns `BadTree` for a malformed tree, and `WrongRoot` when the header
  /// commits to another root.
  pub fn matches(&self) -> Result<Vec<(u32, TxHash)>, MerkleBlockInvalid> {
    let (root, matches) = self.txn.extract_matches(MAX_BLOCK_TRANSACTIONS)?;
    if self.header.merkle_root() != root.into() {
      return Err(MerkleBlockInvalid::WrongRoot);
    }
    Ok(matches.into_iter().map(|(place, hash)| (place, hash.into())).collect())
  }
}

#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::{CommandString, P2pMsg};

  use dash_dev::{assert_serde_rt, check_wire, Corpus};
  use dash_num::Hash256;
  use dash_primitives::MerkleRoot;
  use dash_types::codec::BaseCodec;
  use dash_types::Numeric;
  use hex_conservative::decode_to_vec;
  use rstest::rstest;
  use serde::Deserialize;

  /// A payload of `len` bytes, `prefix` then zeros, and whether decoding
  /// succeeds.
  #[derive(Deserialize)]
  struct ReadVector {
    prefix: String,
    len: usize,
    read: bool,
  }

  fn reads(section: &str) -> Vec<(Vec<u8>, bool)> {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bloom");
    let vectors = corpus.vectors::<ReadVector>(section);
    assert!(!vectors.is_empty(), "{section}: no vectors");
    vectors
      .into_iter()
      .map(|v| {
        let mut payload = decode_to_vec(&v.prefix).unwrap();
        payload.resize(v.len, 0);
        (payload, v.read)
      })
      .collect()
  }

  #[rstest]
  fn corpus_filterload() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bloom");
    let items = corpus.entries::<FilterLoad>("filterload", |raw, details, label| {
      check_wire(raw, details, label);
      let decoded = P2pMsg::decode_payload(&CommandString::FILTERLOAD, raw);
      assert_eq!(decoded, Ok(P2pMsg::FilterLoad(details.clone())), "{label}: dispatch");
    });
    assert_serde_rt("filterload", &items);
  }

  #[rstest]
  fn corpus_filteradd() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bloom");
    let items = corpus.entries::<FilterAdd>("filteradd", |raw, details, label| {
      check_wire(raw, details, label);
      let decoded = P2pMsg::decode_payload(&CommandString::FILTERADD, raw);
      assert_eq!(decoded, Ok(P2pMsg::FilterAdd(details.clone())), "{label}: dispatch");
    });
    assert_serde_rt("filteradd", &items);
  }

  #[rstest]
  fn corpus_merkleblock() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bloom");
    let items = corpus.entries::<MerkleBlock>("merkleblock", |raw, details, label| {
      check_wire(raw, details, label);
      let decoded = P2pMsg::decode_payload(&CommandString::MERKLEBLOCK, raw);
      assert_eq!(decoded, Ok(P2pMsg::MerkleBlock(details.clone())), "{label}: dispatch");
    });
    assert_serde_rt("merkleblock", &items);
  }

  /// The captured blocks prove the transactions that their notes name, and only
  /// under their own header.
  #[rstest]
  fn matches_are_proven() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bloom");
    let mut places = Vec::new();
    corpus.entries::<MerkleBlock>("merkleblock", |_, block, _| {
      let matches = block.matches().unwrap();
      places.push(matches.iter().map(|(place, _)| *place).collect::<Vec<_>>());

      let mut header = block.header();
      header.set_merkle_root(MerkleRoot::ZERO);
      let forged = MerkleBlock::new(header, block.txn().clone());
      assert_eq!(forged.matches(), Err(MerkleBlockInvalid::WrongRoot));
    });
    places.sort();
    assert_eq!(places, [vec![0, 3], vec![3]]);
  }

  /// The captured tree `two` holds all four hashes of its block, which rebuild
  /// both captured trees.
  #[rstest]
  fn captured_trees_are_built() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bloom");
    let blocks = corpus.entries::<MerkleBlock>("merkleblock", |_, _, _| {});
    let leaves = blocks["two"].txn().hashes();
    for (label, places) in [("last", &[3][..]), ("two", &[0, 3])] {
      let leaves: Vec<_> = (0..)
        .zip(leaves)
        .map(|(i, leaf)| (*leaf, places.contains(&i)))
        .collect();
      assert_eq!(
        PartialMerkleTree::build(&leaves).as_ref(),
        Some(blocks[label].txn()),
        "{label}"
      );
    }
  }

  #[rstest]
  #[case::most(33_333, MerkleBlockInvalid::WrongRoot)]
  #[case::too_many(33_334, MerkleProofError::BadCount { count: 33_334 }.into())]
  fn transactions_are_bounded(#[case] count: u32, #[case] error: MerkleBlockInvalid) {
    let tree = PartialMerkleTree::new(count, vec![false], vec![Hash256::from_lendian([1; 32])]);
    let block = MerkleBlock::new(BlockHeader::default(), tree);
    assert_eq!(block.matches(), Err(error));
  }

  #[rstest]
  fn filterload_reads_match_vectors() {
    for (payload, read) in reads("filterload_reads") {
      let decoded = FilterLoad::decode(&mut &payload[..]);
      assert_eq!(decoded.is_ok(), read, "{} bytes", payload.len());
    }
  }

  #[rstest]
  fn filteradd_reads_match_vectors() {
    for (payload, read) in reads("filteradd_reads") {
      let decoded = FilterAdd::decode(&mut &payload[..]);
      assert_eq!(decoded.is_ok(), read, "{} bytes", payload.len());
    }
  }
}
