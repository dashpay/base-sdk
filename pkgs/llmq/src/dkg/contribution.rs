//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Contribution a member deals to its quorum.

use crate::commitment::QrHash;
use crate::prelude::*;
use crate::qr_type::QrType;

use dash_num::{codec_type, Hash256};
use dash_pkc::bls::BlsCurve;
use dash_types::type_id::TypeId;
use getset::{CopyGetters, Getters};

codec_type! {
/// Public side of a member's polynomial with one encrypted share for each
/// member, sent as `qcontrib`.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase", bound(serialize = "", deserialize = "")))]
pub struct DkgContribution<C: BlsCurve> {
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
  /// Verification vector, the public keys of the polynomial's coefficients.
  #[getset(get = "pub")]
  vvec: Vec<C::PkBytes>,
  /// Shares encrypted to the key of each member.
  #[getset(get = "pub")]
  shares: C::EsMultiEnvelopeBytes,
  /// Signature of the sender over the digest of the message.
  #[getset(get_copy = "pub")]
  sig: C::SigBytes,
}
}
