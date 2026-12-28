//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Commitment that a session ends with.

use crate::bitset::DynBitset;
use crate::qr_type::QrType;

use dash_num::{hash_impl, make_hash};
use dash_pkc::bls::BlsCurve;
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::TypeId;
use dash_types::{impl_new, impl_type};
use getset::{CopyGetters, Getters};

use core::fmt;

/// Largest size at which a commitment is read.
const MAX_COMMITMENT_SIZE: usize = 10_240;

make_hash! {
  /// LLMQ quorum identifier.
  QrHash, 32
}

hash_impl!(QrHash);

make_hash! {
  /// Quorum verification vector hash.
  QrVvecHash, 32
}

hash_impl!(QrVvecHash);

impl_new! {
/// DKG session output for one LLMQ, over the curve `C`.
///
/// - v1: legacy
/// - v2: legacy + indexed (quorum_index)
/// - v3: basic
/// - v4: basic + indexed (quorum_index)
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase", bound(serialize = "", deserialize = "")))]
pub struct QrCommitment<C: BlsCurve> {
  /// 1=legacy, 2=+indexed, 3=basic, 4=basic+idx.
  #[getset(get_copy = "pub")]
  version: u16,
  /// LLMQ type.
  #[getset(get_copy = "pub")]
  llmq_type: QrType,
  /// Quorum block hash.
  #[getset(get_copy = "pub")]
  quorum_hash: QrHash,
  /// Present for indexed versions (2, 4).
  #[getset(get_copy = "pub")]
  quorum_index: Option<i16>,
  /// Signers bitset.
  #[getset(get = "pub")]
  signers: DynBitset,
  /// Valid members bitset.
  #[getset(get = "pub")]
  valid_members: DynBitset,
  /// Quorum BLS public key.
  #[getset(get_copy = "pub")]
  quorum_public_key: C::PkBytes,
  /// Quorum verification vector hash (32 bytes).
  #[getset(get_copy = "pub")]
  quorum_vvec_hash: QrVvecHash,
  /// Threshold signature over commitment.
  #[getset(get_copy = "pub")]
  quorum_sig: C::SigBytes,
  /// Aggregated per-member signature.
  #[getset(get_copy = "pub")]
  members_sig: C::SigBytes,
}
}

impl_type!(for[C: BlsCurve] QrCommitment<C>, MAX_COMMITMENT_SIZE);

impl<C: BlsCurve> BaseCodec for QrCommitment<C> {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let version = u16::decode(data)?;
    let llmq_type = QrType::decode(data)?;
    let quorum_hash = QrHash::decode(data)?;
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
      quorum_public_key: C::PkBytes::decode(data)?,
      quorum_vvec_hash: QrVvecHash::decode(data)?,
      quorum_sig: C::SigBytes::decode(data)?,
      members_sig: C::SigBytes::decode(data)?,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.version.encode(buf);
    self.llmq_type.encode(buf);
    self.quorum_hash.encode(buf);
    if self.is_indexed() {
      self.quorum_index.unwrap_or(0).encode(buf);
    }
    self.signers.encode(buf);
    self.valid_members.encode(buf);
    self.quorum_public_key.encode(buf);
    self.quorum_vvec_hash.encode(buf);
    self.quorum_sig.encode(buf);
    self.members_sig.encode(buf);
  }
}

hash_impl!(for[C: BlsCurve] QrCommitment<C>);

impl<C: BlsCurve> QrCommitment<C> {
  /// Returns true if this is an indexed commitment (version 2 or 4).
  #[inline]
  pub fn is_indexed(&self) -> bool {
    self.version == 2 || self.version == 4
  }
}

impl<C: BlsCurve> fmt::Display for QrCommitment<C> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "QrCommitment {{ v{}, llmq: {} }}", self.version, self.llmq_type,)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::prelude::*;

  use dash_pkc::bls::{Bls12, Bls24};
  use dash_types::Numeric;
  use rstest::rstest;

  fn commitment<C: BlsCurve>(version: u16, quorum_index: Option<i16>) -> QrCommitment<C> {
    QrCommitment {
      version,
      llmq_type: QrType::new(100),
      quorum_hash: QrHash::ZERO,
      quorum_index,
      signers: DynBitset::new(3, vec![0]).unwrap(),
      valid_members: DynBitset::new(3, vec![0]).unwrap(),
      quorum_public_key: Default::default(),
      quorum_vvec_hash: QrVvecHash::ZERO,
      quorum_sig: Default::default(),
      members_sig: Default::default(),
    }
  }

  /// The version alone decides whether an index is on the wire, and a missing
  /// index is written as zero.
  #[rstest]
  #[case::stray_index(3, Some(7), None)]
  #[case::missing_index(4, None, Some(0))]
  fn version_decides_index_layout(#[case] version: u16, #[case] given: Option<i16>, #[case] wire: Option<i16>) {
    fn assert_layout<C: BlsCurve>(version: u16, given: Option<i16>, wire: Option<i16>) {
      let mut buf = Vec::new();
      commitment::<C>(version, given).encode(&mut buf);
      assert_eq!(QrCommitment::<C>::decode(&mut &buf[..]), Ok(commitment(version, wire)));
    }

    assert_layout::<Bls12>(version, given, wire);
    assert_layout::<Bls24>(version, given, wire);
  }
}
