//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Signatures that quorums recover and relay.

#[cfg(feature = "bls")]
use crate::commitment::QrCommitment;
use crate::commitment::QrHash;
#[cfg(feature = "bls")]
use crate::curve::QrCurve;
use crate::qr_type::QrType;

use dash_num::{codec_type, Hash256};
use dash_pkc::bls::BlsCurve;
#[cfg(feature = "bls")]
use dash_pkc::bls::BlsError;
use dash_types::type_id::TypeId;
use getset::CopyGetters;

codec_type! {
/// Signature that a quorum recovered for a request, sent as `qsigrec`.
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase", bound(serialize = "", deserialize = "")))]
pub struct QrRecoveredSig<C: BlsCurve> {
  /// Quorum type.
  #[getset(get_copy = "pub")]
  llmq_type: QrType,
  /// Hash of the quorum's base block.
  #[getset(get_copy = "pub")]
  quorum_hash: QrHash,
  /// Id of the signing request.
  #[getset(get_copy = "pub")]
  id: Hash256,
  /// Hash of the message.
  #[getset(get_copy = "pub")]
  msg_hash: Hash256,
  /// Signature of the quorum.
  #[getset(get_copy = "pub")]
  sig: C::SigBytes,
}
}

impl<C: BlsCurve> QrRecoveredSig<C> {
  /// Whether `self` and `other` sign two messages for one request.
  ///
  /// This is a fault only for quorum types that sign one message a request.
  pub fn conflicts_with(&self, other: &Self) -> bool {
    (self.llmq_type, self.id) == (other.llmq_type, other.id) && self.msg_hash != other.msg_hash
  }
}

#[cfg(feature = "bls")]
impl<C: QrCurve> QrRecoveredSig<C> {
  /// Verifies the signature against the quorum with `commitment`.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` for the commitment of another quorum, and the
  /// errors of [`QrCommitment::verify_recovered`].
  pub fn verify(&self, commitment: &QrCommitment<C>) -> Result<(), BlsError> {
    if (self.llmq_type, self.quorum_hash) != (commitment.llmq_type(), commitment.quorum_hash()) {
      return Err(BlsError::VerifyFailed);
    }
    commitment.verify_recovered(&self.id, &self.msg_hash, &self.sig)
  }
}

#[cfg(all(test, feature = "bls"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::commitment::QrVvecHash;
  use crate::prelude::*;
  use crate::sign::llmq_sig_hash;

  use dash_pkc::bls::{Bls12, BlsScIetf, BlsSigBytes};
  use dash_pkc::bls12::Bls12SecretKey;
  use dash_types::codec::BaseCodec;
  use dash_types::Numeric;
  use rstest::rstest;

  const TYPE: QrType = QrType::new(1);

  fn hash(byte: u8) -> Hash256 {
    Hash256::from_lendian([byte; 32])
  }

  /// A recovered signature belongs to one quorum, request and message.
  #[rstest]
  fn recovered_signature() {
    let key = Bls12SecretKey::<BlsScIetf>::from_ikm(&[7; 32]).unwrap();
    let quorum_hash = QrHash::from_lendian([1; 32]);
    let quorum = QrCommitment::<Bls12>::new(
      3,
      TYPE,
      quorum_hash,
      None,
      [true; 4].into_iter().collect(),
      [true; 4].into_iter().collect(),
      (&key.public_key()).into(),
      QrVvecHash::ZERO,
      Default::default(),
      Default::default(),
    );
    let digest = llmq_sig_hash(TYPE, &quorum_hash, &hash(2), &hash(3));
    let sig = (&key.sign_digest(digest.as_bytes())).into();
    let recovered = QrRecoveredSig::new(TYPE, quorum_hash, hash(2), hash(3), sig);
    assert_eq!(recovered.verify(&quorum), Ok(()));

    let edits: [fn(&mut QrRecoveredSig<Bls12>); 4] = [
      |sig| sig.llmq_type = QrType::new(5),
      |sig| sig.quorum_hash = QrHash::from_lendian([9; 32]),
      |sig| sig.id = hash(9),
      |sig| sig.msg_hash = hash(9),
    ];
    for edit in edits {
      let mut recovered = recovered;
      edit(&mut recovered);
      assert_eq!(recovered.verify(&quorum), Err(BlsError::VerifyFailed));
    }
  }

  #[rstest]
  fn recovered_signature_layout() {
    let sig = BlsSigBytes::from_bytes([5; 96]);
    let recovered = QrRecoveredSig::<Bls12>::new(TYPE, QrHash::from_lendian([2; 32]), hash(3), hash(4), sig);
    let mut buf = Vec::new();
    recovered.encode(&mut buf);
    assert_eq!(buf, [&[1][..], &[2; 32], &[3; 32], &[4; 32], &[5; 96]].concat());
    assert_eq!(QrRecoveredSig::decode(&mut buf.as_slice()), Ok(recovered));
  }

  /// Two messages for one request conflict.
  #[rstest]
  #[case::other_message(TYPE, 1, 2, true)]
  #[case::one_message(TYPE, 1, 1, false)]
  #[case::other_request(TYPE, 2, 2, false)]
  #[case::other_type(QrType::new(5), 1, 2, false)]
  fn conflicts(#[case] llmq_type: QrType, #[case] id: u8, #[case] msg: u8, #[case] is_conflict: bool) {
    let recovered = |llmq_type, id, msg| {
      QrRecoveredSig::<Bls12>::new(llmq_type, QrHash::ZERO, hash(id), hash(msg), Default::default())
    };
    let other = recovered(llmq_type, id, msg);
    assert_eq!(recovered(TYPE, 1, 1).conflicts_with(&other), is_conflict);
  }
}
