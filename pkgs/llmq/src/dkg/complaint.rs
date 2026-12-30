//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Complaint of a member about others.

use crate::bitset::DynBitset;
use crate::commitment::QrHash;
use crate::qr_type::QrType;

use dash_num::{codec_type, Hash256};
use dash_pkc::bls::BlsCurve;
use dash_types::type_id::TypeId;
use getset::{CopyGetters, Getters};

codec_type! {
/// Votes against members and complaints about their shares, sent as
/// `qcomplaint`.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase", bound(serialize = "", deserialize = "")))]
pub struct DkgComplaint<C: BlsCurve> {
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
  /// Members that the sender votes to drop.
  #[getset(get = "pub")]
  bad_members: DynBitset,
  /// Members whose share for the sender is bad.
  #[getset(get = "pub")]
  complain_for: DynBitset,
  /// Signature of the sender over the digest of the message.
  #[getset(get_copy = "pub")]
  sig: C::SigBytes,
}
}
