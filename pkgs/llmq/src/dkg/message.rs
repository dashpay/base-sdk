//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Any message of a session.

use super::{DkgCommitment, DkgComplaint, DkgContribution, DkgJustification, DkgPhase};
use crate::commitment::QrHash;
use crate::curve::QrCurve;
use crate::prelude::*;
use crate::qr_type::QrType;
use crate::sign::sha256d;

use dash_num::Hash256;
use dash_types::codec::{encoded_size, BaseCodec};
use dash_types::type_cvrt;
use dash_types::type_id::Unencodable;

/// A message that a member signs with its key.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Unencodable)]
pub enum DkgMessage<C: QrCurve> {
  /// Message of [`DkgPhase::Contribute`].
  Contribution(DkgContribution<C>),
  /// Message of [`DkgPhase::Complain`].
  Complaint(DkgComplaint<C>),
  /// Message of [`DkgPhase::Justify`].
  Justification(DkgJustification<C>),
  /// Message of [`DkgPhase::Commit`].
  Commitment(DkgCommitment<C>),
}

/// Reads one field that every message has.
macro_rules! common {
  ($self:ident.$field:ident) => {
    match $self {
      Self::Contribution(message) => message.$field(),
      Self::Complaint(message) => message.$field(),
      Self::Justification(message) => message.$field(),
      Self::Commitment(message) => message.$field(),
    }
  };
}

impl<C: QrCurve> DkgMessage<C> {
  /// The phase that the message belongs to.
  pub fn phase(&self) -> DkgPhase {
    match self {
      Self::Contribution(_) => DkgPhase::Contribute,
      Self::Complaint(_) => DkgPhase::Complain,
      Self::Justification(_) => DkgPhase::Justify,
      Self::Commitment(_) => DkgPhase::Commit,
    }
  }

  /// Quorum type.
  pub fn llmq_type(&self) -> QrType {
    common!(self.llmq_type)
  }

  /// Hash of the quorum's base block.
  pub fn quorum_hash(&self) -> QrHash {
    common!(self.quorum_hash)
  }

  /// Id of the sender.
  pub fn member_id(&self) -> Hash256 {
    common!(self.member_id)
  }

  /// Signature of the sender.
  pub fn sig(&self) -> C::SigBytes {
    common!(self.sig)
  }

  /// The digest that the sender signs, over the message with its
  /// signature zeroed or over what a commitment commits to.
  pub fn digest(&self) -> Hash256 {
    let mut buf = Vec::new();
    match self {
      Self::Contribution(message) => message.encode(&mut buf),
      Self::Complaint(message) => message.encode(&mut buf),
      Self::Justification(message) => message.encode(&mut buf),
      Self::Commitment(message) => return message.digest(),
    }
    // The signature is the last field of each message.
    let null = C::SigBytes::default();
    buf.truncate(buf.len().saturating_sub(encoded_size(&null)));
    null.encode(&mut buf);
    sha256d(&buf)
  }
}

type_cvrt!(for[C: QrCurve] move From<DkgContribution<C>> for DkgMessage<C>, |message| Self::Contribution(message));

type_cvrt!(for[C: QrCurve] move From<DkgComplaint<C>> for DkgMessage<C>, |message| Self::Complaint(message));

type_cvrt!(for[C: QrCurve] move From<DkgJustification<C>> for DkgMessage<C>, |message| Self::Justification(message));

type_cvrt!(for[C: QrCurve] move From<DkgCommitment<C>> for DkgMessage<C>, |message| Self::Commitment(message));

#[cfg(test)]
mod tests {
  use super::*;
  use crate::bitset::DynBitset;

  use dash_pkc::bls::{Bls12, BlsSigBytes};
  use dash_types::Numeric;
  use rstest::rstest;

  /// The digest covers the wire form of the message with a null signature.
  #[rstest]
  fn digests_leave_out_the_signature() {
    let bits: DynBitset = [true, false, true].into_iter().collect();
    let (id, sig) = (Hash256::from_lendian([2; 32]), BlsSigBytes::from_bytes([3; 96]));
    let hash = QrHash::from_lendian([1; 32]);
    let message = DkgComplaint::<Bls12>::new(QrType::new(101), hash, id, bits.clone(), bits, sig);
    let wire = [&[101][..], &[1; 32], &[2; 32], &[3, 5, 3, 5], &[0; 96]].concat();
    assert_eq!(DkgMessage::from(message).digest(), sha256d(&wire));
  }
}
