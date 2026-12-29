//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Key material of a response, checked against its quorum.

use super::{QrDataInvalid, QrDataResponse};
use crate::commitment::QrCommitment;
use crate::curve::{QrCurve, QrEncoding};
use crate::vvec::QrVvec;

use dash_params::LlmqParams;
use dash_pkc::bls::BlsKey;

impl<C: QrCurve> QrDataResponse<C> {
  /// Checks the verification vector against the `commitment` of a quorum
  /// with the parameters `params`.
  ///
  /// # Errors
  ///
  /// Returns `OtherQuorum` for the data of another quorum and `Unsupported` for
  /// a quorum of the legacy encoding.
  ///
  /// A vector of another length than the threshold returns `BadCount`, keys
  /// that do not decode `Bls`, and a vector that the quorum did not commit to
  /// `BadVvec`.
  pub fn open_vvec(&self, params: &LlmqParams, commitment: &QrCommitment<C>) -> Result<QrVvec<C>, QrDataInvalid> {
    self.require_quorum(commitment)?;
    if commitment.encoding() != QrEncoding::Current {
      return Err(QrDataInvalid::Unsupported);
    }
    let len = self.vvec.len();
    if len != usize::from(params.threshold) {
      return Err(QrDataInvalid::BadCount { len });
    }
    let keys = self.vvec.iter().map(C::Key::decode_pk);
    let vvec = QrVvec::new(keys.collect::<Result<_, _>>()?)?;
    if vvec.vvec_hash() != commitment.quorum_vvec_hash() {
      return Err(QrDataInvalid::BadVvec);
    }
    Ok(vvec)
  }

  fn require_quorum(&self, commitment: &QrCommitment<C>) -> Result<(), QrDataInvalid> {
    if (self.request.llmq_type, self.request.quorum_hash) != (commitment.llmq_type(), commitment.quorum_hash()) {
      return Err(QrDataInvalid::OtherQuorum);
    }
    Ok(())
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::commitment::QrHash;
  use crate::data::QrDataRequest;
  use crate::prelude::*;
  use crate::qr_type::QrType;
  use crate::tests::PLAIN;

  use dash_num::Hash256;
  use dash_pkc::bls::{Bls12, BlsError, BlsPkBytes, BlsScIetf};
  use dash_pkc::bls12::Bls12SecretKey;
  use dash_pkc::dh::Bls12EsEnvelopeBytes;
  use dash_types::Numeric;
  use rstest::rstest;

  const TYPE: QrType = QrType::new(100);

  struct Quorum {
    commitment: QrCommitment<Bls12>,
    response: QrDataResponse<Bls12>,
  }

  /// A quorum of three whose last member failed the session, with the full
  /// answer to a member. No key opens its shares.
  fn quorum(version: u16) -> Quorum {
    let keys = [1, 2].map(|byte| {
      Bls12SecretKey::<BlsScIetf>::from_bytes(&[byte; 32])
        .unwrap()
        .public_key()
    });
    let vvec: Vec<_> = keys.iter().map(BlsPkBytes::from).collect();
    let contributions = [32, 48].map(|len| Bls12EsEnvelopeBytes::new(vvec[0], [1; 32], vec![0; len]));
    let valid = [true, true, false];
    let commitment = QrCommitment::new(
      version,
      TYPE,
      QrHash::from_lendian([7; 32]),
      None,
      valid.into_iter().collect(),
      valid.into_iter().collect(),
      vvec[0],
      QrVvec::<Bls12>::new(keys.to_vec()).unwrap().vvec_hash(),
      Default::default(),
      Default::default(),
    );
    let mask = QrDataRequest::VVEC | QrDataRequest::CONTRIBUTIONS;
    let request = QrDataRequest::new(TYPE, commitment.quorum_hash(), mask, Hash256::from_lendian([2; 32]));
    Quorum {
      commitment,
      response: QrDataResponse::found(request, vvec, contributions.to_vec()),
    }
  }

  /// Nodes hash the vector in the current encoding, so that it never matches
  /// what a legacy quorum committed to.
  #[rstest]
  fn legacy_quorums_are_refused() {
    let Quorum { commitment, response } = quorum(1);
    assert_eq!(response.open_vvec(&PLAIN, &commitment), Err(QrDataInvalid::Unsupported));
  }

  /// Edit that breaks one rule.
  type Edit = fn(&mut QrDataResponse<Bls12>);

  #[rstest]
  fn vectors_match_their_commitment() {
    use QrDataInvalid as E;

    let Quorum { commitment, response } = quorum(3);
    let vvec = response.open_vvec(&PLAIN, &commitment).unwrap();
    assert_eq!(
      vvec.keys().iter().map(BlsPkBytes::from).collect::<Vec<_>>(),
      *response.vvec()
    );

    let edits: [(Edit, E); 5] = [
      (
        |r| r.request.quorum_hash = QrHash::from_lendian([8; 32]),
        E::OtherQuorum,
      ),
      (|r| r.request.llmq_type = QrType::new(101), E::OtherQuorum),
      (|r| r.vvec.truncate(1), E::BadCount { len: 1 }),
      (|r| r.vvec.swap(0, 1), E::BadVvec),
      (
        |r| r.vvec[1] = BlsPkBytes::default(),
        E::Bls(BlsError::InvalidPublicKey),
      ),
    ];
    for (edit, fault) in edits {
      let mut response = response.clone();
      edit(&mut response);
      assert_eq!(response.open_vvec(&PLAIN, &commitment).err(), Some(fault));
    }
  }
}
