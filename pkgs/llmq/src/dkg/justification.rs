//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Answer of a member to the complaints about it.

use crate::commitment::QrHash;
use crate::prelude::*;
use crate::qr_type::QrType;

use dash_num::{codec_type, Hash256};
use dash_pkc::bls::BlsCurve;
use dash_types::type_id::TypeId;
use getset::{CopyGetters, Getters};

codec_type! {
/// A share that its dealer makes public.
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase", bound(serialize = "", deserialize = "")))]
pub struct DkgReveal<C: BlsCurve> {
  /// Index of the member the share was dealt to.
  #[getset(get_copy = "pub")]
  member: u32,
  /// Big-endian scalar of the share.
  #[cfg_attr(feature = "serde", serde(with = "dash_types::serialize::hex"))]
  #[getset(get_copy = "pub")]
  scalar: C::Scalar,
}
}

codec_type! {
/// Shares revealed to answer complaints, sent as `qjustify`.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase", bound(serialize = "", deserialize = "")))]
pub struct DkgJustification<C: BlsCurve> {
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
  /// Share of each member that complained.
  #[getset(get = "pub")]
  reveals: Vec<DkgReveal<C>>,
  /// Signature of the sender over the digest of the message.
  #[getset(get_copy = "pub")]
  sig: C::SigBytes,
}
}
