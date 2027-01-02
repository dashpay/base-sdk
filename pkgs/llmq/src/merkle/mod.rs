//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Merkle trees.

mod partial;
mod path;

use crate::prelude::*;

use bitcoin_hashes::sha256d;
use dash_num::Hash256;
use dash_types::Numeric;

pub use partial::{MerkleProofError, PartialMerkleTree};
pub use path::MerklePath;

/// Computes the merkle root over `leaves`, null for none.
///
/// The flag tells that a pair of equal nodes was hashed, in any layer.
/// Repeating the last leaves of a list makes such pairs and keeps its root
/// (CVE-2012-2459).
pub fn merkle_root(leaves: &[Hash256]) -> (Hash256, bool) {
  let mut layer = leaves.to_vec();
  let mut mutated = false;
  while layer.len() > 1 {
    mutated |= layer.as_chunks::<2>().0.iter().any(|[left, right]| left == right);
    layer = next_layer(&layer);
  }
  (layer.first().copied().unwrap_or_default(), mutated)
}

/// Pairs the nodes of a layer. The last node of an odd layer pairs with
/// itself.
fn next_layer(layer: &[Hash256]) -> Vec<Hash256> {
  layer
    .chunks(2)
    .map(|pair| parent(&pair[0], pair.last().unwrap_or(&pair[0])))
    .collect()
}

fn parent(left: &Hash256, right: &Hash256) -> Hash256 {
  let mut pair = [0; 64];
  pair[..32].copy_from_slice(left.as_bytes());
  pair[32..].copy_from_slice(right.as_bytes());
  Hash256::from_lendian(sha256d::Hash::hash(&pair).to_byte_array())
}

#[cfg(test)]
mod tests {
  use super::*;

  use dash_types::Numeric;
  use rstest::rstest;

  /// Repeating the last nodes gives the root of the shorter list and raises the
  /// flag, in whichever layer the nodes are.
  #[rstest]
  #[case::leaf(3, 1)]
  #[case::pair_of_leaves(6, 2)]
  fn repeated_nodes_raise_the_flag(#[case] count: u8, #[case] repeated: usize) {
    let mut leaves: Vec<_> = (0..count).map(|i| Hash256::from_lendian([i; 32])).collect();
    let (root, mutated) = merkle_root(&leaves);
    assert!(!mutated);
    leaves.extend_from_within(leaves.len() - repeated..);
    assert_eq!(merkle_root(&leaves), (root, true));
  }

  #[rstest]
  fn few_leaves_need_no_hashing() {
    assert_eq!(merkle_root(&[]), (Hash256::ZERO, false));
    let leaf = Hash256::from_lendian([1; 32]);
    assert_eq!(merkle_root(&[leaf]), (leaf, false));
  }
}
