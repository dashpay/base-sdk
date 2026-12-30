//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signing requests, the quorums that serve them and their signatures.

use crate::commitment::{QrCommitment, QrHash};
use crate::prelude::*;
use crate::qr_type::QrType;

use bitcoin_hashes::sha256d;
use dash_num::Hash256;
use dash_params::LlmqParams;
use dash_pkc::bls::BlsCurve;
use dash_types::codec::BaseCodec;
use dash_types::Numeric;

/// Double SHA-256 of `data`.
pub(crate) fn sha256d(data: &[u8]) -> Hash256 {
  Hash256::from_lendian(sha256d::Hash::hash(data).to_byte_array())
}

/// The id of a quorum signing request, the hash of `prefix` and `n`.
pub fn request_id(prefix: &str, n: &impl BaseCodec) -> Hash256 {
  let mut buf = Vec::new();
  String::from(prefix).encode(&mut buf);
  n.encode(&mut buf);
  sha256d(&buf)
}

/// Picks the quorum that signs request `id` from `pool`.
///
/// The pool holds the commitments of the newest `signing_active_quorum_count`
/// quorums, newest first. All are of the type with the parameters `params`, and
/// rotation must already be active if the type uses it.
///
/// Returns `None` for an empty pool, or a rotating pool that lacks the picked
/// index or has fewer quorums than that index.
pub fn signing_quorum<'a, C: BlsCurve>(
  params: &LlmqParams,
  pool: &'a [QrCommitment<C>],
  id: &Hash256,
) -> Option<&'a QrCommitment<C>> {
  if params.use_rotation {
    let bits = u32::from(params.signing_active_quorum_count).checked_ilog2()?;
    let tail = id.as_bytes().last_chunk::<8>()?;
    let index = (u64::from_le_bytes(*tail) >> (63 - bits)) & ((1 << bits) - 1);
    if index > pool.len() as u64 {
      return None;
    }
    return pool
      .iter()
      .find(|quorum| u64::try_from(quorum.quorum_index().unwrap_or(0)) == Ok(index));
  }
  pool.iter().min_by_key(|quorum| {
    let mut buf = Vec::new();
    quorum.llmq_type().encode(&mut buf);
    quorum.quorum_hash().encode(&mut buf);
    id.encode(&mut buf);
    sha256d(&buf)
  })
}

/// The digest a quorum of `llmq_type` signs for request `id` over the
/// message hash `msg_hash`.
pub fn llmq_sig_hash(llmq_type: QrType, quorum_hash: &QrHash, id: &Hash256, msg_hash: &Hash256) -> Hash256 {
  let mut buf = Vec::new();
  llmq_type.encode(&mut buf);
  quorum_hash.encode(&mut buf);
  id.encode(&mut buf);
  msg_hash.encode(&mut buf);
  sha256d(&buf)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::commitment::QrVvecHash;
  use crate::tests::{PLAIN, ROTATED};

  use dash_pkc::bls::Bls12;
  use rstest::rstest;

  const TYPE: QrType = QrType::new(1);

  fn quorum(index: Option<i16>, hash: u8) -> QrCommitment<Bls12> {
    quorum_of(if index.is_some() { 4 } else { 3 }, index, hash)
  }

  fn quorum_of(version: u16, index: Option<i16>, hash: u8) -> QrCommitment<Bls12> {
    QrCommitment::new(
      version,
      TYPE,
      QrHash::from_lendian([hash; 32]),
      index,
      [true; 4].into_iter().collect(),
      [true; 4].into_iter().collect(),
      Default::default(),
      QrVvecHash::ZERO,
      Default::default(),
      Default::default(),
    )
  }

  /// A pool of 32 rotated quorums is indexed by five bits of the request id,
  /// those below its top bit. An index above the pool size is refused even
  /// when the pool holds it.
  #[rstest]
  #[case::full(0..32, 17 << 2, Some(17))]
  #[case::top_bit_is_ignored(0..32, 0x80 | 17 << 2, Some(17))]
  #[case::low_bits_are_ignored(0..32, 17 << 2 | 3, Some(17))]
  #[case::index_is_missing(0..17, 17 << 2, None)]
  #[case::index_equals_the_pool_size(1..18, 17 << 2, Some(17))]
  #[case::index_is_above_the_pool_size(2..18, 17 << 2, None)]
  #[case::empty(0..0, 0, None)]
  fn rotated_pick(#[case] held: core::ops::Range<i16>, #[case] last_byte: u8, #[case] picked: Option<i16>) {
    let params = LlmqParams {
      signing_active_quorum_count: 32,
      ..ROTATED
    };
    let pool: Vec<_> = held.map(|i| quorum(Some(i), 1)).collect();
    let mut id = [0; 32];
    id[31] = last_byte;
    let found = signing_quorum(&params, &pool, &Hash256::from_lendian(id));
    assert_eq!(found.and_then(QrCommitment::quorum_index), picked);
  }

  /// A commitment without an index stands for the quorum at zero, as it does on
  /// the wire.
  #[rstest]
  #[case::zero(0, true)]
  #[case::one(1 << 2, false)]
  fn missing_index_is_zero(#[case] last_byte: u8, #[case] is_picked: bool) {
    let params = LlmqParams {
      signing_active_quorum_count: 32,
      ..ROTATED
    };
    let unset = quorum_of(4, None, 1);
    let mut wire = Vec::new();
    unset.encode(&mut wire);
    let read = QrCommitment::decode(&mut &wire[..]);
    assert_eq!(read.as_ref().map(QrCommitment::quorum_index), Ok(Some(0)));
    let mut id = [0; 32];
    id[31] = last_byte;
    for pool in [vec![unset], read.into_iter().collect()] {
      let found = signing_quorum(&params, &pool, &Hash256::from_lendian(id));
      assert_eq!(found, is_picked.then_some(&pool[0]));
    }
  }

  /// The lowest hash of type, quorum and request signs, whatever the order of
  /// the pool.
  #[rstest]
  fn unrotated_pick() {
    let pool: Vec<_> = (0..24).map(|hash| quorum(None, hash)).collect();
    let reversed: Vec<_> = pool.iter().rev().cloned().collect();
    for request in 0..16u8 {
      let lowest = (0..24u8).min_by_key(|hash| {
        let mut entry = [request; 65];
        entry[0] = TYPE.to_base();
        entry[1..33].fill(*hash);
        sha256d::Hash::hash(&entry).to_byte_array()
      });
      let id = Hash256::from_lendian([request; 32]);
      for pool in [&pool, &reversed] {
        let found = signing_quorum(&PLAIN, pool, &id);
        assert_eq!(found.map(|quorum| quorum.quorum_hash().to_lendian()[0]), lowest);
      }
    }
  }
}
