//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Commitment that a session ends with.

use crate::bitset::DynBitset;
use crate::qr_type::QrType;

use dash_num::{hash_impl, make_hash};
use dash_pkc::bls::{BlsPkBytes, BlsSigBytes};
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::TypeId;
use dash_types::{impl_new, impl_type};
use getset::{CopyGetters, Getters};

use core::fmt;

/// Largest size at which a commitment is read.
const MAX_COMMITMENT_SIZE: usize = 10_240;

make_hash! {
  /// LLMQ quorum identifier.
  QuorumHash, 32
}

hash_impl!(QuorumHash);

make_hash! {
  /// Quorum verification vector hash.
  QuorumVvecHash, 32
}

hash_impl!(QuorumVvecHash);

impl_new! {
/// DKG session output for one LLMQ.
///
/// - v1: legacy
/// - v2: legacy + indexed (quorum_index)
/// - v3: basic
/// - v4: basic + indexed (quorum_index)
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Commitment {
  /// 1=legacy, 2=+indexed, 3=basic, 4=basic+idx.
  #[getset(get_copy = "pub")]
  version: u16,
  /// LLMQ type.
  #[getset(get_copy = "pub")]
  llmq_type: QrType,
  /// Quorum block hash.
  #[getset(get_copy = "pub")]
  quorum_hash: QuorumHash,
  /// Present for indexed versions (2, 4).
  #[getset(get_copy = "pub")]
  quorum_index: Option<i16>,
  /// Signers bitset.
  #[getset(get = "pub")]
  signers: DynBitset,
  /// Valid members bitset.
  #[getset(get = "pub")]
  valid_members: DynBitset,
  /// Quorum BLS public key (48 bytes).
  #[getset(get_copy = "pub")]
  quorum_public_key: BlsPkBytes,
  /// Quorum verification vector hash (32 bytes).
  #[getset(get_copy = "pub")]
  quorum_vvec_hash: QuorumVvecHash,
  /// Threshold signature over commitment.
  #[getset(get_copy = "pub")]
  quorum_sig: BlsSigBytes,
  /// Aggregated per-member signature.
  #[getset(get_copy = "pub")]
  members_sig: BlsSigBytes,
}
}

impl_type!(Commitment, MAX_COMMITMENT_SIZE);

impl BaseCodec for Commitment {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let version = u16::decode(data)?;
    let llmq_type = QrType::decode(data)?;
    let quorum_hash = QuorumHash::decode(data)?;
    let quorum_index = if version == 2 || version == 4 {
      Some(i16::decode(data)?)
    } else {
      None
    };

    Ok(Self {
      version,
      llmq_type,
      quorum_hash,
      quorum_index,
      signers: DynBitset::decode(data)?,
      valid_members: DynBitset::decode(data)?,
      quorum_public_key: BlsPkBytes::decode(data)?,
      quorum_vvec_hash: QuorumVvecHash::decode(data)?,
      quorum_sig: BlsSigBytes::decode(data)?,
      members_sig: BlsSigBytes::decode(data)?,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.version.encode(buf);
    self.llmq_type.encode(buf);
    self.quorum_hash.encode(buf);
    if let Some(idx) = self.quorum_index {
      idx.encode(buf);
    }
    self.signers.encode(buf);
    self.valid_members.encode(buf);
    self.quorum_public_key.encode(buf);
    self.quorum_vvec_hash.encode(buf);
    self.quorum_sig.encode(buf);
    self.members_sig.encode(buf);
  }
}

hash_impl!(Commitment);

impl Commitment {
  /// Returns true if this is an indexed commitment (version 2 or 4).
  #[inline]
  pub fn is_indexed(&self) -> bool {
    self.version == 2 || self.version == 4
  }
}

impl fmt::Display for Commitment {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Commitment {{ v{}, llmq: {} }}", self.version, self.llmq_type,)
  }
}
