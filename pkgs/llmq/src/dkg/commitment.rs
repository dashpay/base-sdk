//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Commitment of one member, made before the quorum's own.

use crate::bitset::DynBitset;
use crate::commitment::{commitment_digest, QrHash, QrVvecHash};
use crate::qr_type::QrType;

use dash_num::{codec_type, Hash256};
use dash_pkc::bls::BlsCurve;
use dash_types::type_id::TypeId;
use getset::{CopyGetters, Getters};

codec_type! {
/// Members and quorum key that one member settled on, sent as `qpcommit`.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase", bound(serialize = "", deserialize = "")))]
pub struct DkgCommitment<C: BlsCurve> {
  /// Quorum type.
  #[getset(get_copy = "pub")]
  llmq_type: QrType,
  /// Hash of the quorum's base block.
  #[getset(get_copy = "pub")]
  quorum_hash: QrHash,
  /// Id of the sender.
  #[cfg_attr(feature = "serde", serde(rename = "proTxHash"))]
  #[getset(get_copy = "pub")]
  member_id: Hash256,
  /// Members whose contributions make up the quorum key.
  #[getset(get = "pub")]
  valid_members: DynBitset,
  /// Public key of the quorum.
  #[getset(get_copy = "pub")]
  quorum_public_key: C::PkBytes,
  /// Hash of the quorum's verification vector.
  #[getset(get_copy = "pub")]
  quorum_vvec_hash: QrVvecHash,
  /// Signature over [`Self::digest`] with the sender's key share.
  #[getset(get_copy = "pub")]
  quorum_sig: C::SigBytes,
  /// Signature of the sender over [`Self::digest`].
  #[getset(get_copy = "pub")]
  sig: C::SigBytes,
}
}

impl<C: BlsCurve> DkgCommitment<C> {
  /// The digest that both signatures cover, equal to that of the quorum's
  /// commitment.
  pub fn digest(&self) -> Hash256 {
    commitment_digest(
      self.llmq_type,
      &self.quorum_hash,
      &self.valid_members,
      &self.quorum_public_key,
      &self.quorum_vvec_hash,
    )
  }
}
