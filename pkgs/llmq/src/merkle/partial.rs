//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Subset of the leaves of a merkle tree with their proof.

use crate::prelude::*;

use dash_num::{hash_impl, Hash256};
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::TypeId;
use dash_types::{impl_new, impl_type};
use getset::{CopyGetters, Getters};

/// Longest encoding of a [`PartialMerkleTree`].
const MAX_TREE_SIZE: usize = 3 * 1024 * 1024;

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
    let hashes = Vec::<Hash256>::decode(data)?;
    let bytes = Vec::<u8>::decode(data)?;
    Ok(Self {
      count,
      bits: unpack_bits(&bytes),
      hashes,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.count.encode(buf);
    self.hashes.encode(buf);
    pack_bits(&self.bits).encode(buf);
  }
}

hash_impl!(PartialMerkleTree);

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
