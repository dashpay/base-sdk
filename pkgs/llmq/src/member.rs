//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Candidates for quorums and their ranking.

use crate::commitment::QrHash;
use crate::curve::QrEncoding;
use crate::prelude::*;
use crate::qr_type::QrType;
use crate::sign::sha256d;

use bitcoin_hashes::sha256;
use dash_num::{Arith256, Hash256};
use dash_params::LlmqParams;
use dash_pkc::bls::{BlsBytes, BlsCurve};
use dash_types::codec::BaseCodec;
use dash_types::type_id::Unencodable;
use dash_types::Numeric;
use getset::{CopyGetters, Getters};

use core::cmp::Reverse;

/// A candidate for quorums, reduced to what they read from it.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, Unencodable)]
pub struct QrMember<C: BlsCurve> {
  /// Id that tells candidates apart, at which key shares are evaluated.
  #[getset(get_copy = "pub")]
  id: Hash256,
  /// Hash that the candidate is ranked by, or `None` while it has no rank. It
  /// covers the id and a block hash that came after the registration.
  #[getset(get_copy = "pub")]
  rank_hash: Option<Hash256>,
  /// Public key that the candidate signs messages with.
  #[getset(get_copy = "pub")]
  key: C::PkBytes,
  /// Encoding of `key`.
  #[getset(get_copy = "pub")]
  encoding: QrEncoding,
  /// Whether the candidate may serve.
  #[getset(get_copy = "pub")]
  is_valid: bool,
  /// Hashes of the values that [`Self::claim`] took.
  #[getset(get = "pub")]
  claims: Vec<Hash256>,
}

impl<C: BlsCurve> QrMember<C> {
  /// Describes a candidate without claims.
  pub const fn new(
    id: Hash256,
    rank_hash: Option<Hash256>,
    key: C::PkBytes,
    encoding: QrEncoding,
    is_valid: bool,
  ) -> Self {
    Self {
      id,
      rank_hash,
      key,
      encoding,
      is_valid,
      claims: Vec::new(),
    }
  }

  /// Claims `value`, which one quorum may hold only once.
  ///
  /// Rotation passes over a candidate with a claim that a member holds. Claim
  /// each property that the list of candidates keeps unique, keys and
  /// collateral among them, as earlier members may hold outdated ones.
  #[must_use]
  pub fn claim(mut self, value: &impl BaseCodec) -> Self {
    let mut buf = Vec::new();
    value.encode(&mut buf);
    self.claims.push(sha256d(&buf));
    self
  }
}

/// Seed that ranks candidates for one quorum or rotation cycle.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Unencodable)]
pub struct QrModifier(Hash256);

impl QrModifier {
  /// The seed from `sig`, a signature that no one could predict before the
  /// work block at `height`. That block must hold `sig`.
  pub fn from_sig(llmq_type: QrType, height: u32, sig: &impl BlsBytes) -> Self {
    let mut buf = Vec::new();
    llmq_type.encode(&mut buf);
    height.encode(&mut buf);
    sig.encode(&mut buf);
    Self(sha256d(&buf))
  }

  /// The seed from the hash of the work block, for draws without a signature.
  /// Before v20, quorums that do not rotate take that of the base block.
  pub fn from_block(llmq_type: QrType, block_hash: &QrHash) -> Self {
    let mut buf = Vec::new();
    llmq_type.encode(&mut buf);
    block_hash.encode(&mut buf);
    Self(sha256d(&buf))
  }

  fn score(&self, rank_hash: &Hash256) -> Arith256 {
    let entry = [*rank_hash.as_bytes(), *self.0.as_bytes()];
    Arith256::from_lendian(sha256::Hash::hash(entry.as_flattened()).to_byte_array())
  }

  /// Orders the valid entries of `members` with a rank from the highest score
  /// down.
  pub(crate) fn rank<'a, C: BlsCurve>(
    &self,
    members: impl IntoIterator<Item = &'a QrMember<C>>,
  ) -> Vec<&'a QrMember<C>> {
    let mut scored: Vec<(Arith256, &QrMember<C>)> = members
      .into_iter()
      .filter(|member| member.is_valid)
      .filter_map(|member| Some((self.score(&member.rank_hash?), member)))
      .collect();
    scored.sort_by_key(|(score, _)| Reverse(*score));
    scored.into_iter().map(|(_, member)| member).collect()
  }
}

/// Members of a quorum that does not rotate, drawn from `candidates`.
///
/// Leave out candidates that the quorum type does not admit.
pub fn select_members<'a, C: BlsCurve>(
  params: &LlmqParams,
  candidates: impl IntoIterator<Item = &'a QrMember<C>>,
  modifier: &QrModifier,
) -> Vec<QrMember<C>> {
  let ranked = modifier.rank(candidates);
  ranked.into_iter().take(usize::from(params.size)).cloned().collect()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::tests::PLAIN;

  use dash_pkc::bls::{Bls12, BlsSigBytes};
  use rstest::rstest;

  /// Values are the reversed SHA-256 hashes of the concatenated fields.
  #[rstest]
  fn seeds_and_scores() {
    let llmq_type = QrType::new(4);
    let from_sig = QrModifier::from_sig(llmq_type, 2_594_872, &BlsSigBytes::from_bytes([5; 96]));
    let from_block = QrModifier::from_block(llmq_type, &QrHash::from_lendian([6; 32]));
    let score = from_block.score(&Hash256::from_lendian([7; 32]));
    let expected = [
      "5afac7d0ae46acfe0e4e4afb6c8c5b44e2d8b75d761a6bc890d17006d4f6bf84",
      "9cc96f0f16982c9a39eae11d7f04402478acf9607f8d38f3dfd3ae3b49a838fe",
      "58d7d2f05246faf9fe7698a0209536ce68a3bb7a4d4d027932aebbe33f8205b3",
    ];
    let hashes = [from_sig.0, from_block.0, Hash256::from_lendian(score.to_lendian())];
    assert_eq!(hashes.map(|hash| hash.to_string()), expected);
  }

  /// Selection keeps the highest scores. Of the eight candidates here, 0 may
  /// not serve and 1 has no rank.
  #[rstest]
  fn selection_keeps_the_best_candidates() {
    let hash = |id: u8| Hash256::from_lendian([id; 32]);
    let list: Vec<QrMember<Bls12>> = (0..8)
      .map(|id| {
        let rank_hash = (id != 1).then(|| hash(id + 8));
        QrMember::new(hash(id), rank_hash, Default::default(), QrEncoding::Current, id != 0)
      })
      .collect();

    let modifier = QrModifier::from_block(QrType::new(1), &QrHash::default());
    let score = |member: &QrMember<Bls12>| member.rank_hash().map(|hash| modifier.score(&hash));
    let selected = select_members(&PLAIN, &list, &modifier);
    assert_eq!(selected.len(), usize::from(PLAIN.size));
    assert!(selected.is_sorted_by_key(|member| Reverse(score(member))));
    let worst = selected.iter().map(score).min();
    for member in &list[2..] {
      assert_eq!(selected.contains(member), Some(score(member)) >= worst);
    }
    assert!(!selected.contains(&list[0]) && !selected.contains(&list[1]));
  }
}
