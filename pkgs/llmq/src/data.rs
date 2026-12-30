//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Key material that members hand out on request.

#[cfg(feature = "bls")]
mod open;

use crate::commitment::QrHash;
use crate::prelude::*;
use crate::qr_type::QrType;

use dash_num::{codec_type, hash_impl, Hash256};
use dash_pkc::bls::{BlsCurve, BlsError};
use dash_types::codec::{decode_vec, BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{enum_map, impl_num, impl_type};
use getset::{CopyGetters, Getters};

/// Most entries that a list of a response may have, one for each member of the
/// largest quorum.
const MAX_ENTRIES: usize = 400;

enum_map! {
  /// Outcome of a request for quorum data.
  #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, TypeId)]
  pub enum QrDataStatus, u8, Unknown {
    /// The response carries the data.
    Found = 0 => "found",
    /// The chain has no quorums of the type.
    TypeInvalid = 1 => "type_invalid",
    /// The base block is not on the active chain.
    BlockNotFound = 2 => "block_not_found",
    /// No commitment was mined for the quorum.
    QuorumNotFound = 3 => "quorum_not_found",
    /// The requester is not a member of the quorum.
    NotMember = 4 => "not_member",
    /// The sender lacks the verification vector.
    VvecMissing = 5 => "vvec_missing",
    /// The sender lacks the contributions.
    ContributionsMissing = 6 => "contributions_missing",
    /// The response names no outcome. This value takes no byte on the wire.
    Undefined = 0xff => "undefined",
  }
}

impl_num!(QrDataStatus, u8);

hash_impl!(QrDataStatus);

/// Reason to refuse the data of a response.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum QrDataInvalid {
  /// The quorum has the legacy encoding, which no node sends keys in.
  #[error("data of a quorum in the legacy encoding")]
  Unsupported,
  /// The commitment belongs to another quorum than the response.
  #[error("data of another quorum")]
  OtherQuorum,
  /// The list has another length than the quorum needs.
  #[error("list of {len} entries does not fit the quorum")]
  BadCount { len: usize },
  /// The verification vector is not the one that the commitment names.
  #[error("verification vector does not match the commitment")]
  BadVvec,
  /// A key does not decode.
  #[error("key does not decode: {0}")]
  Bls(#[from] BlsError),
}

codec_type! {
/// Request for the key material of a quorum, sent as `qgetdata`.
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct QrDataRequest {
  /// Quorum type.
  #[getset(get_copy = "pub")]
  llmq_type: QrType,
  /// Hash of the quorum's base block.
  #[getset(get_copy = "pub")]
  quorum_hash: QrHash,
  /// Bits of the data to send.
  #[getset(get_copy = "pub")]
  mask: u16,
  /// Id of the member whose shares are asked for.
  #[cfg_attr(feature = "serde", serde(rename = "proTxHash"))]
  #[getset(get_copy = "pub")]
  member_id: Hash256,
}
}

impl QrDataRequest {
  /// Mask bit that asks for the verification vector.
  pub const VVEC: u16 = 1;

  /// Mask bit that asks for the encrypted shares of the member.
  pub const CONTRIBUTIONS: u16 = 2;

  /// Whether the request asks for the data of `bit`.
  pub const fn asks_for(&self, bit: u16) -> bool {
    self.mask & bit != 0
  }
}

/// Answer to a [`QrDataRequest`], sent as `qdata`.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(
  feature = "serde",
  serde(rename_all = "camelCase", bound(serialize = "", deserialize = ""))
)]
pub struct QrDataResponse<C: BlsCurve> {
  /// The request that is answered.
  #[getset(get_copy = "pub")]
  request: QrDataRequest,
  /// Outcome of the request.
  #[getset(get_copy = "pub")]
  status: QrDataStatus,
  /// Verification vector of the quorum, empty unless it was found.
  #[getset(get = "pub")]
  vvec: Vec<C::PkBytes>,
  /// Share that each valid member dealt, empty unless they were found.
  #[getset(get = "pub")]
  contributions: Vec<C::EsEnvelopeBytes>,
}

impl<C: BlsCurve> BaseCodec for QrDataResponse<C> {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let request = QrDataRequest::decode(data)?;
    let mut response = Self::refuse(request, QrDataStatus::Undefined);
    if data.is_empty() {
      return Ok(response);
    }
    response.status = QrDataStatus::decode(data)?;
    if response.carries(QrDataRequest::VVEC) {
      response.vvec = decode_vec(data, MAX_ENTRIES)?;
    }
    if response.carries(QrDataRequest::CONTRIBUTIONS) {
      response.contributions = decode_vec(data, MAX_ENTRIES)?;
    }
    Ok(response)
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.request.encode(buf);
    if self.status != QrDataStatus::Undefined {
      self.status.encode(buf);
    }
    if self.carries(QrDataRequest::VVEC) {
      self.vvec.encode(buf);
    }
    if self.carries(QrDataRequest::CONTRIBUTIONS) {
      self.contributions.encode(buf);
    }
  }
}

impl_type!(for[C: BlsCurve] QrDataResponse<C>);

hash_impl!(for[C: BlsCurve] QrDataResponse<C>);

impl<C: BlsCurve> QrDataResponse<C> {
  /// Answers `request` with the data that its mask names, and drops the rest.
  pub fn found(request: QrDataRequest, vvec: Vec<C::PkBytes>, contributions: Vec<C::EsEnvelopeBytes>) -> Self {
    Self {
      request,
      status: QrDataStatus::Found,
      vvec: if request.asks_for(QrDataRequest::VVEC) {
        vvec
      } else {
        Vec::new()
      },
      contributions: if request.asks_for(QrDataRequest::CONTRIBUTIONS) {
        contributions
      } else {
        Vec::new()
      },
    }
  }

  /// Answers `request` with the reason that it finds no data.
  pub const fn refuse(request: QrDataRequest, status: QrDataStatus) -> Self {
    Self {
      request,
      status,
      vvec: Vec::new(),
      contributions: Vec::new(),
    }
  }

  /// Whether the response has a list for the data of `bit`.
  fn carries(&self, bit: u16) -> bool {
    self.status == QrDataStatus::Found && self.request.asks_for(bit)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  use dash_params::LlmqParams;
  use dash_pkc::bls::{Bls12, BlsPkBytes};
  use dash_pkc::dh::Bls12EsEnvelopeBytes;
  use dash_types::Numeric;
  use rstest::rstest;

  /// A request for the data that `mask` names.
  fn request(mask: u16) -> QrDataRequest {
    let quorum_hash = QrHash::from_lendian([7; 32]);
    QrDataRequest::new(QrType::new(100), quorum_hash, mask, Hash256::from_lendian([2; 32]))
  }

  /// The wire form of `request(mask)`.
  fn request_wire(mask: u8) -> Vec<u8> {
    [&[100][..], &[7; 32], &[mask, 0], &[2; 32]].concat()
  }

  fn vvec() -> Vec<BlsPkBytes> {
    [3, 4].map(|byte| BlsPkBytes::from_bytes([byte; 48])).to_vec()
  }

  fn vvec_wire() -> Vec<u8> {
    [&[2][..], &[3; 48], &[4; 48]].concat()
  }

  /// One share of 32 bytes.
  fn contributions() -> Vec<Bls12EsEnvelopeBytes> {
    let key = BlsPkBytes::from_bytes([5; 48]);
    vec![Bls12EsEnvelopeBytes::new(key, [6; 32], vec![8; 32])]
  }

  fn contributions_wire() -> Vec<u8> {
    [&[1][..], &[5; 48], &[6; 32], &[32], &[8; 32]].concat()
  }

  /// The mask names the lists that follow a found status. Another status ends
  /// the response, and the undefined one has no byte.
  #[rstest]
  #[case::all(QrDataStatus::Found, 3, [vec![0], vvec_wire(), contributions_wire()].concat())]
  #[case::vvec(QrDataStatus::Found, 1, [vec![0], vvec_wire()].concat())]
  #[case::contributions(QrDataStatus::Found, 2, [vec![0], contributions_wire()].concat())]
  #[case::nothing(QrDataStatus::Found, 0, vec![0])]
  #[case::missing(QrDataStatus::VvecMissing, 3, vec![5])]
  #[case::undefined(QrDataStatus::Undefined, 3, vec![])]
  fn response_layout(#[case] status: QrDataStatus, #[case] mask: u8, #[case] body: Vec<u8>) {
    let request = request(mask.into());
    let response: QrDataResponse<Bls12> = match status {
      QrDataStatus::Found => QrDataResponse::found(request, vvec(), contributions()),
      _ => QrDataResponse::refuse(request, status),
    };
    let wire = [request_wire(mask), body].concat();
    let mut buf = Vec::new();
    response.encode(&mut buf);
    assert_eq!(buf, wire);
    let mut rest = wire.as_slice();
    assert_eq!(QrDataResponse::decode(&mut rest), Ok(response));
    assert!(rest.is_empty());
  }

  /// A list holds an entry for each member of the largest quorum, and no more.
  #[rstest]
  #[case::largest(LlmqParams::LLMQ_400_60.size, true)]
  #[case::past_the_largest(LlmqParams::LLMQ_400_60.size + 1, false)]
  fn lists_are_bounded(#[case] entries: u16, #[case] is_read: bool) {
    let list = vec![BlsPkBytes::default(); entries.into()];
    let mut wire = Vec::new();
    QrDataResponse::<Bls12>::found(request(1), list, Vec::new()).encode(&mut wire);
    assert_eq!(QrDataResponse::<Bls12>::decode(&mut wire.as_slice()).is_ok(), is_read);
  }

  #[rstest]
  fn cut_lists_are_refused() {
    let wire = [request_wire(1), vec![0], vvec_wire()].concat();
    assert!(QrDataResponse::<Bls12>::decode(&mut &wire[..wire.len() - 48]).is_err());
  }
}
