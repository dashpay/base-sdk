//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Subset of the leaves of a merkle tree with their proof.

use super::parent;
use crate::prelude::*;

use dash_num::{hash_impl, Hash256};
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{impl_new, impl_type};
use getset::{CopyGetters, Getters};

/// Longest encoding of a [`PartialMerkleTree`].
const MAX_TREE_SIZE: usize = 9 * 1024 * 1024;

/// Failure to read the matches out of a partial merkle tree.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum MerkleProofError {
  /// The tree has no leaves, or more than allowed.
  #[error("partial merkle tree covers {count} leaves")]
  BadCount { count: u32 },
  /// The walk ran out of bits or hashes, or left some unread.
  #[error("partial merkle tree does not describe exactly one tree")]
  BadShape,
  /// Two sibling nodes are equal, which lets one root prove two lists.
  #[error("partial merkle tree has equal sibling nodes")]
  EqualSiblings,
}

impl_new! {
/// The leaves of a tree that were matched, with the nodes that prove them
/// against its root.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct PartialMerkleTree {
  /// Number of leaves in the tree.
  #[getset(get_copy = "pub")]
  count: u32,
  /// Whether a matched leaf is at or under each node of the walk, in
  /// depth-first order from the root.
  #[getset(get = "pub")]
  bits: Vec<bool>,
  /// Leaves and inner nodes, in depth-first order from the root.
  #[getset(get = "pub")]
  hashes: Vec<Hash256>,
}
}

impl_type!(PartialMerkleTree, MAX_TREE_SIZE);

impl BaseCodec for PartialMerkleTree {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let count = u32::decode(data)?;
    let hashes = Vec::decode(data)?;
    let flags = Vec::decode(data)?;
    Ok(Self::from_flags(count, &flags, hashes))
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.count.encode(buf);
    self.hashes.encode(buf);
    pack_bits(&self.bits).encode(buf);
  }
}

hash_impl!(PartialMerkleTree);

impl PartialMerkleTree {
  /// Builds the tree over `leaves`, each with whether it is a match.
  ///
  /// Returns `None` without leaves, or when their number overflows the count.
  pub fn build(leaves: &[(Hash256, bool)]) -> Option<Self> {
    let count = u32::try_from(leaves.len()).ok().filter(|count| *count > 0)?;
    let mut layers = vec![leaves.to_vec()];
    while let Some(layer) = layers.last().filter(|layer| layer.len() > 1) {
      let next = layer
        .chunks(2)
        .map(|pair| {
          (
            parent(&pair[0].0, &pair[pair.len() - 1].0),
            pair.iter().any(|node| node.1),
          )
        })
        .collect();
      layers.push(next);
    }
    let mut tree = Self::new(count, Vec::new(), Vec::new());
    tree.add(&layers, 0);
    tree.bits.resize(tree.bits.len().next_multiple_of(8), false);
    Some(tree)
  }

  /// Adds the node at `pos` in the last of `layers`, then the nodes under it
  /// that lead to a match.
  fn add(&mut self, layers: &[Vec<(Hash256, bool)>], pos: usize) {
    let Some((layer, below)) = layers.split_last() else {
      return;
    };
    let Some((hash, has_match)) = layer.get(pos) else {
      return;
    };
    self.bits.push(*has_match);
    if below.is_empty() || !has_match {
      self.hashes.push(*hash);
      return;
    }
    self.add(below, pos * 2);
    self.add(below, pos * 2 + 1);
  }

  /// Reads the tree from its parts on the wire, where a byte of `flags` holds
  /// eight bits.
  pub fn from_flags(count: u32, flags: &[u8], hashes: Vec<Hash256>) -> Self {
    Self {
      count,
      bits: unpack_bits(flags),
      hashes,
    }
  }

  /// Recovers the root and the matched leaves with their places, for a tree of
  /// up to `max_count` leaves.
  ///
  /// A match is proven once the root is trusted and the leaf is known to be the
  /// hash of something other than 64 bytes, the size of two nodes.
  ///
  /// # Errors
  ///
  /// Returns `BadCount` for no leaves or more than `max_count`, `BadShape` when
  /// the bits and hashes do not fit one tree, and `EqualSiblings` for two equal
  /// neighbours.
  pub fn extract_matches(&self, max_count: u32) -> Result<(Hash256, Vec<(u32, Hash256)>), MerkleProofError> {
    let count = self.count;
    if count == 0 || count > max_count {
      return Err(MerkleProofError::BadCount { count });
    }
    let mut walk = MerkleWalk {
      count,
      bits: &self.bits,
      hashes: &self.hashes,
      matches: Vec::new(),
    };
    let root = walk.descend(u32::BITS - (count - 1).leading_zeros(), 0)?;
    // Bits come in bytes, and the walk must reach into the last one.
    let read = self.bits.len() - walk.bits.len();
    if read.div_ceil(8) != self.bits.len().div_ceil(8) || !walk.hashes.is_empty() {
      return Err(MerkleProofError::BadShape);
    }
    Ok((root, walk.matches))
  }
}

/// Depth-first walk of a [`PartialMerkleTree`] over what is still unread.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Unencodable)]
struct MerkleWalk<'a> {
  count: u32,
  bits: &'a [bool],
  hashes: &'a [Hash256],
  matches: Vec<(u32, Hash256)>,
}

impl MerkleWalk<'_> {
  /// Hashes the subtree at `height` above the leaves and `pos` from the left.
  fn descend(&mut self, height: u32, pos: u32) -> Result<Hash256, MerkleProofError> {
    let has_match = take_first(&mut self.bits)?;
    if height == 0 || !has_match {
      let hash = take_first(&mut self.hashes)?;
      if has_match {
        self.matches.push((pos, hash));
      }
      return Ok(hash);
    }
    let left = self.descend(height - 1, pos * 2)?;
    if pos * 2 + 1 >= self.count.div_ceil(1 << (height - 1)) {
      return Ok(parent(&left, &left));
    }
    let right = self.descend(height - 1, pos * 2 + 1)?;
    if left == right {
      return Err(MerkleProofError::EqualSiblings);
    }
    Ok(parent(&left, &right))
  }
}

fn take_first<T: Copy>(items: &mut &[T]) -> Result<T, MerkleProofError> {
  let (first, rest) = items.split_first().ok_or(MerkleProofError::BadShape)?;
  *items = rest;
  Ok(*first)
}

/// Packs bits eight to a byte, least significant first, padding the last
/// byte with unset bits.
fn pack_bits(bits: &[bool]) -> Vec<u8> {
  bits
    .chunks(8)
    .map(|chunk| {
      chunk
        .iter()
        .enumerate()
        .fold(0, |byte, (i, &bit)| byte | (u8::from(bit) << i))
    })
    .collect()
}

/// Unpacks eight bits from each byte, least significant first.
fn unpack_bits(bytes: &[u8]) -> Vec<bool> {
  bytes
    .iter()
    .flat_map(|&byte| (0..8).map(move |i| byte & (1 << i) != 0))
    .collect()
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::merkle::merkle_root;

  use dash_types::codec::{self, SerBound};
  use dash_types::Numeric;
  use rstest::rstest;

  /// Every choice of matches in small trees is read back with the root of the
  /// whole list, also after a trip over the wire.
  #[rstest]
  fn built_trees_give_their_matches() {
    for count in 1..=9u32 {
      for chosen in 0..1u32 << count {
        let leaves: Vec<_> = (0..count)
          .map(|i| (Hash256::from_lendian([i as u8; 32]), chosen >> i & 1 == 1))
          .collect();
        let hashes: Vec<_> = leaves.iter().map(|leaf| leaf.0).collect();
        let matches = (0..count).zip(&leaves).filter(|(_, leaf)| leaf.1);
        let matches: Vec<_> = matches.map(|(place, leaf)| (place, leaf.0)).collect();

        let tree = PartialMerkleTree::build(&leaves).unwrap();
        assert_eq!(tree.extract_matches(count), Ok((merkle_root(&hashes).0, matches)));

        let mut wire = Vec::new();
        tree.encode(&mut wire);
        assert_eq!(PartialMerkleTree::decode(&mut wire.as_slice()), Ok(tree));
      }
    }
    assert_eq!(PartialMerkleTree::build(&[]), None);
  }

  /// The hashes alone take 3.2 MB when all of 100000 leaves match.
  #[rstest]
  fn large_trees_fit_the_limit() {
    let tree = PartialMerkleTree::new(100_000, vec![true; 200_000], vec![Hash256::ZERO; 100_000]);
    assert!(codec::encoded_size(&tree) <= PartialMerkleTree::MAX_SER_SIZE);
  }

  #[rstest]
  #[case::most(3, &[false], 1, Ok(0))]
  #[case::none(0, &[], 0, Err(MerkleProofError::BadCount { count: 0 }))]
  #[case::too_many(4, &[false], 1, Err(MerkleProofError::BadCount { count: 4 }))]
  #[case::no_bits(1, &[], 1, Err(MerkleProofError::BadShape))]
  #[case::no_hashes(1, &[true], 0, Err(MerkleProofError::BadShape))]
  #[case::spare_hash(1, &[true], 2, Err(MerkleProofError::BadShape))]
  #[case::padding(1, &[true; 8], 1, Ok(1))]
  #[case::spare_byte(1, &[true; 9], 1, Err(MerkleProofError::BadShape))]
  #[case::spare_bits(
    3,
    &[true, false, true, true, false, false, false, false, false],
    2,
    Err(MerkleProofError::BadShape)
  )]
  #[case::equal_siblings(2, &[true; 3], 2, Err(MerkleProofError::EqualSiblings))]
  fn malformed_trees_are_refused(
    #[case] count: u32,
    #[case] bits: &[bool],
    #[case] hashes: usize,
    #[case] matched: Result<usize, MerkleProofError>,
  ) {
    let tree = PartialMerkleTree::new(count, bits.to_vec(), vec![Hash256::ZERO; hashes]);
    assert_eq!(tree.extract_matches(3).map(|(_, matches)| matches.len()), matched);
  }

  /// The last leaf of the largest tree that a count can name is found.
  #[rstest]
  fn largest_tree_is_walked() {
    let bits = [&[true][..], &[false, true].repeat(31), &[true]].concat();
    let hashes = (0..32).map(|i| Hash256::from_lendian([i; 32])).collect();
    let tree = PartialMerkleTree::new(u32::MAX, bits, hashes);
    let (_, matches) = tree.extract_matches(u32::MAX).unwrap();
    assert_eq!(matches, [(u32::MAX - 1, Hash256::from_lendian([31; 32]))]);
  }
}
