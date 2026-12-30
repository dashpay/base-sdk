//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Commitment that a session ends with.

#[cfg(feature = "bls")]
mod verify;

use crate::bitset::DynBitset;
use crate::curve::QrEncoding;
use crate::prelude::*;
use crate::qr_type::QrType;
use crate::sign::sha256d;

use dash_num::{hash_impl, make_hash, Hash256};
use dash_params::LlmqParams;
use dash_pkc::bls::{BlsCurve, BlsError};
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::{TypeId, Unencodable};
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

impl_new! {
/// Block that a quorum is named after, and what the quorum is by it.
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, Unencodable)]
pub struct QrBase {
  /// Type of the quorum.
  #[getset(get_copy = "pub")]
  llmq_type: QrType,
  /// Height of the block.
  #[getset(get_copy = "pub")]
  height: u32,
  /// Hash of the block.
  #[getset(get_copy = "pub")]
  quorum_hash: QrHash,
  /// Encoding in force after the block.
  #[getset(get_copy = "pub")]
  encoding: QrEncoding,
}
}

/// Rule that a commitment breaks.
#[derive(Clone, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum QrCommitmentInvalid {
  /// The commitment is for another quorum type than expected.
  #[error("commitment of quorum type {llmq_type}")]
  OtherType { llmq_type: QrType },
  /// The version disagrees with the quorum type or the base block.
  #[error("commitment version {version}")]
  BadVersion { version: u16 },
  /// The commitment names another block, or the first block of the chain.
  #[error("commitment names another base block")]
  BadQuorumHash,
  /// The index is not that of the base block.
  #[error("commitment index is not that of its base block")]
  BadQuorumIndex,
  /// A bitset does not have one bit for each place in the quorum.
  #[error("bitset has {size} bits, which is not the quorum size")]
  BadSize { size: u64 },
  /// Fewer valid members or signers than the type needs.
  #[error("only {count} members are valid or signed")]
  TooFewMembers { count: u64 },
  /// The verification vector hash is null.
  #[error("null verification vector hash")]
  NullVvecHash,
  /// A bit is set for a place that member selection left empty.
  #[error("bit set for an absent member")]
  AbsentMember,
  /// The quorum public key does not decode.
  #[error("quorum public key: {0}")]
  BadPublicKey(BlsError),
  /// The key of a signer does not decode.
  #[error("member key: {0}")]
  BadMemberKey(BlsError),
  /// The aggregated member signature does not verify.
  #[error("members signature: {0}")]
  BadMembersSig(BlsError),
  /// The threshold signature does not verify.
  #[error("quorum signature: {0}")]
  BadQuorumSig(BlsError),
}

/// The digest that commits members to a quorum key, whose bytes are
/// `quorum_public_key`.
pub(crate) fn commitment_digest(
  llmq_type: QrType,
  quorum_hash: &QrHash,
  valid_members: &DynBitset,
  quorum_public_key: &impl BaseCodec,
  quorum_vvec_hash: &QrVvecHash,
) -> Hash256 {
  let mut buf = Vec::new();
  llmq_type.encode(&mut buf);
  quorum_hash.encode(&mut buf);
  valid_members.encode(&mut buf);
  quorum_public_key.encode(&mut buf);
  quorum_vvec_hash.encode(&mut buf);
  sha256d(&buf)
}

impl<C: BlsCurve> QrCommitment<C> {
  /// The digest that the members and the quorum key both sign.
  pub fn digest(&self) -> Hash256 {
    commitment_digest(
      self.llmq_type,
      &self.quorum_hash,
      &self.valid_members,
      &self.quorum_public_key,
      &self.quorum_vvec_hash,
    )
  }

  /// Checks the commitment against `base`, the block it should name, and the
  /// parameters of its type. Null commitments fail, and [`Self::check_null`]
  /// checks those. Rotation must already be active if the type uses it.
  ///
  /// # Errors
  ///
  /// Returns `OtherType`, `BadVersion`, `BadQuorumHash`, `BadQuorumIndex`,
  /// `BadSize`, `TooFewMembers` or `NullVvecHash`, in this order. A null key or
  /// signature returns `BadPublicKey`, `BadMembersSig` or `BadQuorumSig`.
  pub fn check_base(&self, params: &LlmqParams, base: &QrBase) -> Result<(), QrCommitmentInvalid> {
    if self.llmq_type != base.llmq_type {
      return Err(QrCommitmentInvalid::OtherType {
        llmq_type: self.llmq_type,
      });
    }
    let version = match (base.encoding, params.use_rotation) {
      (QrEncoding::Legacy, false) => 1,
      (QrEncoding::Legacy, true) => 2,
      (QrEncoding::Current, false) => 3,
      (QrEncoding::Current, true) => 4,
    };
    if self.version != version {
      return Err(QrCommitmentInvalid::BadVersion { version: self.version });
    }
    if base.height == 0 || self.quorum_hash != base.quorum_hash {
      return Err(QrCommitmentInvalid::BadQuorumHash);
    }
    let index = base
      .height
      .checked_rem(u32::from(params.dkg_interval))
      .ok_or(QrCommitmentInvalid::BadQuorumIndex)?;
    let is_past_end = params.use_rotation && index >= u32::from(params.signing_active_quorum_count);
    // An index that the version leaves off the wire does not count.
    let given = self.quorum_index.filter(|_| self.is_indexed()).unwrap_or(0);
    if is_past_end || i64::from(index) != i64::from(given) {
      return Err(QrCommitmentInvalid::BadQuorumIndex);
    }
    self.check_sizes(params)?;
    for bits in [&self.signers, &self.valid_members] {
      if bits.count_ones() < u64::from(params.min_size) {
        return Err(QrCommitmentInvalid::TooFewMembers {
          count: bits.count_ones(),
        });
      }
    }
    if params.size > 1 && self.quorum_vvec_hash.is_null() {
      return Err(QrCommitmentInvalid::NullVvecHash);
    }
    if self.quorum_public_key == C::PkBytes::default() {
      return Err(QrCommitmentInvalid::BadPublicKey(BlsError::InvalidPublicKey));
    }
    if self.members_sig == C::SigBytes::default() {
      return Err(QrCommitmentInvalid::BadMembersSig(BlsError::InvalidSignature));
    }
    if self.quorum_sig == C::SigBytes::default() {
      return Err(QrCommitmentInvalid::BadQuorumSig(BlsError::InvalidSignature));
    }
    Ok(())
  }

  /// Encoding of the keys and signatures, which the version selects.
  pub fn encoding(&self) -> QrEncoding {
    match self.version {
      1 | 2 => QrEncoding::Legacy,
      _ => QrEncoding::Current,
    }
  }

  /// Checks the bitset sizes of a commitment without a quorum.
  ///
  /// # Errors
  ///
  /// Returns `BadSize`.
  pub fn check_null(&self, params: &LlmqParams) -> Result<(), QrCommitmentInvalid> {
    self.check_sizes(params)
  }

  /// Requires one bit in each bitset for each place in the quorum.
  fn check_sizes(&self, params: &LlmqParams) -> Result<(), QrCommitmentInvalid> {
    let sizes = [self.signers.num_bits(), self.valid_members.num_bits()];
    match sizes.into_iter().find(|size| *size != u64::from(params.size)) {
      Some(size) => Err(QrCommitmentInvalid::BadSize { size }),
      None => Ok(()),
    }
  }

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
  use crate::tests::ROTATED;

  use dash_pkc::bls::{Bls12, Bls24};
  use dash_pkc::bls12::{Bls12PkBytes, Bls12SigBytes};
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

  pub(super) const TYPE: QrType = QrType::new(103);

  /// A commitment of a rotating type that passes the checks at height 25.
  pub(super) fn rotated() -> QrCommitment<Bls12> {
    QrCommitment {
      version: 4,
      llmq_type: TYPE,
      quorum_hash: QrHash::from_lendian([1; 32]),
      quorum_index: Some(1),
      signers: [true; 4].into_iter().collect(),
      valid_members: [true; 4].into_iter().collect(),
      quorum_public_key: Bls12PkBytes::from_bytes([3; 48]),
      quorum_vvec_hash: QrVvecHash::from_lendian([2; 32]),
      quorum_sig: Bls12SigBytes::from_bytes([4; 96]),
      members_sig: Bls12SigBytes::from_bytes([5; 96]),
    }
  }

  /// Edit that breaks one rule.
  type Edit = fn(&mut QrCommitment<Bls12>, &mut QrBase);

  #[rstest]
  fn check_base_rules() {
    use QrCommitmentInvalid as E;

    let other = QrType::new(1);
    let edits: [(Edit, Option<E>); 16] = [
      (|_, _| {}, None),
      (
        |c, _| c.llmq_type = QrType::new(1),
        Some(E::OtherType { llmq_type: other }),
      ),
      (|c, _| c.version = 3, Some(E::BadVersion { version: 3 })),
      (
        |_, b| b.encoding = QrEncoding::Legacy,
        Some(E::BadVersion { version: 4 }),
      ),
      (|_, b| b.quorum_hash = QrHash::ZERO, Some(E::BadQuorumHash)),
      (|_, b| b.height = 0, Some(E::BadQuorumHash)),
      (|_, b| b.height = 26, Some(E::BadQuorumIndex)),
      (|c, _| c.quorum_index = Some(-1), Some(E::BadQuorumIndex)),
      (
        |c, b| (b.height, c.quorum_index) = (26, Some(2)),
        Some(E::BadQuorumIndex),
      ),
      (
        |c, _| c.signers = [true; 5].into_iter().collect(),
        Some(E::BadSize { size: 5 }),
      ),
      (
        |c, _| c.signers = [true, true, true, false].into_iter().collect(),
        Some(E::TooFewMembers { count: 3 }),
      ),
      (
        |c, _| c.valid_members = [false; 4].into_iter().collect(),
        Some(E::TooFewMembers { count: 0 }),
      ),
      (|c, _| c.quorum_vvec_hash = QrVvecHash::ZERO, Some(E::NullVvecHash)),
      (
        |c, _| c.quorum_public_key = Default::default(),
        Some(E::BadPublicKey(BlsError::InvalidPublicKey)),
      ),
      (
        |c, _| c.members_sig = Default::default(),
        Some(E::BadMembersSig(BlsError::InvalidSignature)),
      ),
      (
        |c, _| c.quorum_sig = Default::default(),
        Some(E::BadQuorumSig(BlsError::InvalidSignature)),
      ),
    ];
    for (edit, fault) in edits {
      let mut commitment = rotated();
      let mut base = QrBase::new(TYPE, 25, commitment.quorum_hash, QrEncoding::Current);
      edit(&mut commitment, &mut base);
      assert_eq!(commitment.check_base(&ROTATED, &base).err(), fault);
    }
  }

  /// Version 3 has no index on the wire, so only a base block at the start of
  /// an interval fits.
  #[rstest]
  #[case::start(24, None)]
  #[case::later(25, Some(QrCommitmentInvalid::BadQuorumIndex))]
  fn stray_index_is_ignored(#[case] height: u32, #[case] fault: Option<QrCommitmentInvalid>) {
    let mut commitment = rotated();
    commitment.version = 3;
    let base = QrBase::new(TYPE, height, commitment.quorum_hash, QrEncoding::Current);
    let params = LlmqParams {
      use_rotation: false,
      ..ROTATED
    };
    assert_eq!(commitment.check_base(&params, &base).err(), fault);
  }

  /// No quorum comes from an interval of zero blocks.
  #[rstest]
  fn zero_interval_has_no_index() {
    let commitment = rotated();
    let base = QrBase::new(TYPE, 25, commitment.quorum_hash, QrEncoding::Current);
    let params = LlmqParams {
      dkg_interval: 0,
      ..ROTATED
    };
    assert_eq!(
      commitment.check_base(&params, &base),
      Err(QrCommitmentInvalid::BadQuorumIndex)
    );
  }
}
