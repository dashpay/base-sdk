//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Path from a leaf to the root of a merkle tree.

use super::{next_layer, parent};
use crate::prelude::*;

use dash_num::Hash256;
use dash_types::codec::{self, BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::TypeId;
use dash_types::{impl_new, impl_type};
use getset::{CopyGetters, Getters};

/// Most leaves that a path may claim for its tree.
const MAX_LEAVES: u32 = 100_000;

/// Levels between the leaves and the root of the largest tree.
const MAX_DEPTH: usize = 17;

impl_new! {
/// The nodes that join a leaf to its root, with the place of the leaf.
///
/// The count of leaves tells where a node pairs with itself, so that a leaf is
/// proven at its own place and at none of its repetitions.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct MerklePath {
  /// Place of the leaf.
  #[getset(get_copy = "pub")]
  index: u32,
  /// Claimed number of leaves. The root binds it only as far as the path shows,
  /// so that other counts can pass as well.
  #[getset(get_copy = "pub")]
  count: u32,
  /// The node paired with each node on the path, from the leaf up.
  #[getset(get = "pub")]
  siblings: Vec<Hash256>,
}
}

impl BaseCodec for MerklePath {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let index = u32::decode(data)?;
    let count = u32::decode(data)?;
    let siblings = codec::decode_vec(data, MAX_DEPTH)?;
    Ok(Self { index, count, siblings })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.index.encode(buf);
    self.count.encode(buf);
    self.siblings.encode(buf);
  }
}

impl_type!(MerklePath);

impl MerklePath {
  /// Builds the path of the leaf at `index`.
  ///
  /// Returns `None` without such a leaf, for too many leaves, and when equal
  /// neighbours make the tree ambiguous along the path.
  pub fn build(leaves: &[Hash256], index: u32) -> Option<Self> {
    let leaf = *leaves.get(index as usize)?;
    let count = u32::try_from(leaves.len()).ok().filter(|&count| count <= MAX_LEAVES)?;
    let mut siblings = Vec::new();
    let mut layer = leaves.to_vec();
    let mut position = index as usize;
    while layer.len() > 1 {
      siblings.push(*layer.get(position ^ 1).unwrap_or(&layer[position]));
      layer = next_layer(&layer);
      position /= 2;
    }
    let path = Self { index, count, siblings };
    path.verify(leaf, &layer[0]).then_some(path)
  }

  /// Whether `leaf` is at its place in the tree with `root`.
  ///
  /// The leaf must be known to be the hash of something other than 64 bytes,
  /// the size of two nodes.
  pub fn verify(&self, leaf: Hash256, root: &Hash256) -> bool {
    if self.index >= self.count || self.count > MAX_LEAVES || self.siblings.len() > MAX_DEPTH {
      return false;
    }
    let mut node = leaf;
    let mut width = self.count;
    let mut position = self.index;
    for sibling in &self.siblings {
      if width <= 1 {
        return false;
      }
      // Only the last node of an odd layer pairs with itself.
      let is_alone = position ^ 1 >= width;
      if is_alone != (*sibling == node) {
        return false;
      }
      node = if position & 1 == 1 {
        parent(sibling, &node)
      } else {
        parent(&node, sibling)
      };
      position /= 2;
      width = width.div_ceil(2);
    }
    width == 1 && node == *root
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::merkle::merkle_root;

  use dash_types::Numeric;
  use rstest::rstest;

  fn leaves(count: u8) -> Vec<Hash256> {
    (0..count).map(|i| Hash256::from_lendian([i; 32])).collect()
  }

  /// Every leaf of a tree has a path to its root, and to no other place or
  /// root.
  #[rstest]
  fn paths_reach_the_root() {
    for count in 1..=20u8 {
      let leaves = leaves(count);
      let root = merkle_root(&leaves).0;
      for index in 0..u32::from(count) {
        let path = MerklePath::build(&leaves, index).unwrap();
        let leaf = leaves[index as usize];
        assert!(path.verify(leaf, &root));
        assert!(!path.verify(leaf, &leaf) || count == 1);
        assert!(!path.verify(Hash256::from_lendian([0xff; 32]), &root));
        for other in (0..32).filter(|other| *other != index) {
          let path = MerklePath {
            index: other,
            ..path.clone()
          };
          assert!(!path.verify(leaf, &root), "{index} of {count} at {other}");
        }

        let mut wire = Vec::new();
        path.encode(&mut wire);
        assert_eq!(MerklePath::decode(&mut wire.as_slice()), Ok(path));
      }
      assert_eq!(MerklePath::build(&leaves, count.into()), None);
    }
  }

  /// Repeating the last of three leaves keeps the root. A count of four fails
  /// for the path of the last leaf and passes for the path of the first.
  #[rstest]
  fn repeated_leaves_are_refused() {
    let honest = leaves(3);
    let mut repeated = honest.clone();
    repeated.push(honest[2]);
    assert_eq!(merkle_root(&honest).0, merkle_root(&repeated).0);
    assert_eq!(MerklePath::build(&repeated, 2), None);
    assert_eq!(MerklePath::build(&repeated, 3), None);
    let path = MerklePath {
      count: 4,
      ..MerklePath::build(&honest, 2).unwrap()
    };
    let root = merkle_root(&honest).0;
    assert!(!path.verify(honest[2], &root));
    let path = MerklePath {
      count: 4,
      ..MerklePath::build(&honest, 0).unwrap()
    };
    assert!(path.verify(honest[0], &root));
  }

  /// A path must end at the root, one level for each halving of the count.
  #[rstest]
  #[case::short(|path: &mut MerklePath| path.siblings.truncate(1))]
  #[case::long(|path: &mut MerklePath| path.siblings.push(Hash256::ZERO))]
  #[case::empty_tree(|path: &mut MerklePath| path.count = 0)]
  #[case::huge_tree(|path: &mut MerklePath| path.count = MAX_LEAVES + 1)]
  fn bad_shapes_are_refused(#[case] edit: fn(&mut MerklePath)) {
    let leaves = leaves(4);
    let mut path = MerklePath::build(&leaves, 1).unwrap();
    edit(&mut path);
    assert!(!path.verify(leaves[1], &merkle_root(&leaves).0));
  }

  /// No path stops at an inner node, or goes on past the root.
  #[rstest]
  fn paths_end_at_the_root() {
    let leaves = leaves(4);
    let mut path = MerklePath::build(&leaves, 0).unwrap();
    let root = merkle_root(&leaves).0;
    path.siblings.push(root);
    assert!(!path.verify(leaves[0], &parent(&root, &root)));
    path.siblings.truncate(1);
    assert!(!path.verify(leaves[0], &parent(&leaves[0], &leaves[1])));
  }

  #[rstest]
  #[case::largest(100_000, true)]
  #[case::too_large(100_001, false)]
  fn leaves_are_bounded(#[case] count: u32, #[case] is_proven: bool) {
    let siblings: Vec<_> = (1..=17).map(|i| Hash256::from_lendian([i; 32])).collect();
    let root = siblings
      .iter()
      .fold(Hash256::ZERO, |node, sibling| parent(&node, sibling));
    let path = MerklePath::new(0, count, siblings);
    assert_eq!(path.verify(Hash256::ZERO, &root), is_proven);
  }

  /// A depth past one byte does not wrap around to a shallow path.
  #[rstest]
  #[case::deepest(17, true)]
  #[case::too_deep(18, false)]
  #[case::past_a_byte(257, false)]
  fn depth_is_bounded(#[case] depth: usize, #[case] is_read: bool) {
    let path = MerklePath::new(0, 1, vec![Hash256::ZERO; depth]);
    let mut wire = Vec::new();
    path.encode(&mut wire);
    assert_eq!(MerklePath::decode(&mut wire.as_slice()).ok(), is_read.then_some(path));
  }
}
