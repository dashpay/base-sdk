//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Digests that quorums sign.

use crate::commitment::QuorumHash;
use crate::prelude::*;
use crate::qr_type::QrType;

use bitcoin_hashes::sha256d;
use dash_num::Hash256;
use dash_types::codec::BaseCodec;
use dash_types::Numeric;

/// Double SHA-256 of `data`.
fn sha256d(data: &[u8]) -> [u8; 32] {
  sha256d::Hash::hash(data).to_byte_array()
}

/// The id of a quorum signing request, the hash of `prefix` and `n`.
pub fn request_id(prefix: &str, n: &impl BaseCodec) -> Hash256 {
  let mut buf = Vec::new();
  String::from(prefix).encode(&mut buf);
  n.encode(&mut buf);
  Hash256::from_lendian(sha256d(&buf))
}

/// The digest a quorum of `llmq_type` signs for request `id` over the
/// message hash `msg_hash`.
pub fn llmq_sig_hash(llmq_type: QrType, quorum_hash: &QuorumHash, id: &Hash256, msg_hash: &Hash256) -> Hash256 {
  let mut buf = Vec::new();
  llmq_type.encode(&mut buf);
  quorum_hash.encode(&mut buf);
  id.encode(&mut buf);
  msg_hash.encode(&mut buf);
  Hash256::from_lendian(sha256d(&buf))
}
