//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! The simplified masternode list.

use super::SimplifiedMnListEntry;
use crate::prelude::*;
use crate::{MerkleRoot, TxHash};

use dash_llmq::merkle::merkle_root;
use dash_num::Hash256;
use dash_types::type_id::Unencodable;
use dash_types::Hashable;
use getset::Getters;

/// The masternodes at a block, by registration transaction.
///
/// The coinbase transaction of the block commits to them by merkle root.
#[derive(Clone, Debug, Default, Eq, Getters, Hash, PartialEq, Unencodable)]
pub struct SimplifiedMnList {
  /// Entries by registration transaction, in the byte order that its hash has
  /// on the wire. The merkle root takes them in this order.
  #[getset(get = "pub")]
  entries: BTreeMap<TxHash, SimplifiedMnListEntry>,
}

impl SimplifiedMnList {
  /// Removes the masternodes in `deleted`, then adds or replaces those in
  /// `updated`.
  pub fn update(&mut self, deleted: &[TxHash], updated: impl IntoIterator<Item = SimplifiedMnListEntry>) {
    for pro_tx_hash in deleted {
      self.entries.remove(pro_tx_hash);
    }
    self
      .entries
      .extend(updated.into_iter().map(|entry| (entry.pro_reg_tx_hash(), entry)));
  }

  /// Merkle root over the hashes of the entries, null for an empty list.
  pub fn merkle_root(&self) -> MerkleRoot {
    let leaves: Vec<Hash256> = self.entries.values().map(Hashable::hash).collect();
    // Each leaf hashes its own registration, so no two are equal.
    let (root, _) = merkle_root(&leaves);
    root.into()
  }
}

impl FromIterator<SimplifiedMnListEntry> for SimplifiedMnList {
  fn from_iter<I: IntoIterator<Item = SimplifiedMnListEntry>>(entries: I) -> Self {
    let mut list = Self::default();
    list.update(&[], entries);
    list
  }
}

#[cfg(all(test, feature = "serde"))]
mod tests {
  use super::super::entry::tests::legacy_entry;
  use super::*;

  use dash_dev::Corpus;
  use rstest::rstest;

  /// The order of insertion does not change the root.
  #[rstest]
  fn merkle_root_matches_vector() {
    let list: SimplifiedMnList = (1..=15).rev().map(legacy_entry).collect();
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "mnlist");
    assert_eq!(list.merkle_root(), corpus.value("legacyRoot"));
  }

  /// A masternode that is both removed and updated stays, with its new entry.
  #[rstest]
  fn update_removes_first() {
    let [one, two, three] = [1, 2, 3].map(legacy_entry);
    let mut list: SimplifiedMnList = [one.clone(), two.clone()].into_iter().collect();
    let hashes = [&one, &two].map(|entry| entry.pro_reg_tx_hash());
    list.update(&hashes, [two.clone(), three.clone()]);
    assert_eq!(list.entries().get(&hashes[0]), None);
    assert!(list.entries().values().eq([&two, &three]));
  }
}
