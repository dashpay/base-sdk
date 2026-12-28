//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! LLMQ final commitment payload (type 6).

use crate::codec::impl_payload;
use crate::hash_impl;

use dash_llmq::{QrCommitment, QrCommitmentInvalid};
use dash_params::LlmqType;
use dash_pkc::bls::Bls12;
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{impl_new, Checkable};
use getset::{CopyGetters, Getters};

use core::fmt;

impl_new! {
/// Tx-level wrapper for QrCommitment (type 6).
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct QcTx {
  /// Payload version.
  #[getset(get_copy = "pub")]
  version: u16,
  /// Block height.
  #[getset(get_copy = "pub")]
  height: bitcoin_units::BlockHeight,
  /// The commitment itself.
  #[getset(get = "pub")]
  commitment: QrCommitment<Bls12>,
}
}

impl_payload!(QcTx);

impl QcTx {
  /// The payload version in use.
  pub const CURRENT_VERSION: u16 = 1;
}

impl BaseCodec for QcTx {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    Ok(Self {
      version: u16::decode(data)?,
      height: bitcoin_units::BlockHeight::from_u32(u32::decode(data)?),
      commitment: QrCommitment::decode(data)?,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.version.encode(buf);
    self.height.to_u32().encode(buf);
    self.commitment.encode(buf);
  }
}

/// Final commitment validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Unencodable)]
pub enum QcTxInvalid {
  /// `bad-qc-quorum-index`
  #[error("bad-qc-quorum-index")]
  BadQuorumIndex,
  /// The payload version is not in use.
  #[error("bad-qc-version: {version}")]
  BadPayloadVersion { version: u16 },
  /// A key or signature does not encode back to its bytes in any encoding.
  #[error("bad-qc-payload")]
  BadEncoding,
  /// No network has the quorum type.
  #[error("bad-qc-commitment-type")]
  UnknownType,
  /// The null commitment breaks a rule of its type.
  #[error("bad-qc-invalid-null: {0}")]
  BadNull(QrCommitmentInvalid),
}

impl Checkable for QcTx {
  type Error = QcTxInvalid;

  fn check(&self) -> Option<Self::Error> {
    if self.commitment.is_indexed() != self.commitment.quorum_index().is_some() {
      return Some(QcTxInvalid::BadQuorumIndex);
    }
    if self.version != Self::CURRENT_VERSION {
      return Some(QcTxInvalid::BadPayloadVersion { version: self.version });
    }
    if !self.commitment.is_readable() {
      return Some(QcTxInvalid::BadEncoding);
    }
    let Some(params) = LlmqType::from(self.commitment.llmq_type()).params() else {
      return Some(QcTxInvalid::UnknownType);
    };
    if self.commitment.is_null() {
      return self.commitment.check_null(&params).err().map(QcTxInvalid::BadNull);
    }
    None
  }
}

hash_impl!(QcTx);

impl fmt::Display for QcTx {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "QcTx {{ v{}, height: {} }}", self.version, self.height,)
  }
}

#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::prelude::*;

  use dash_dev::{assert_serde_rt, check_sptx, Corpus};
  use dash_llmq::{DynBitset, QrHash, QrVvecHash};
  use dash_pkc::bls::{BlsPkBytes, BlsScChia, BlsScIetf, BlsSigBytes};
  use dash_pkc::bls12::{Bls12SecretKey, Bls12Signature};
  use dash_types::Numeric;
  use rstest::rstest;

  #[rstest]
  fn corpus_qctx() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "qctx");
    let items = corpus.entries::<QcTx>("qctx", check_sptx);
    assert_serde_rt("qctx", &items);
  }

  /// The quorum of each mined commitment signed its digest.
  #[rstest]
  fn corpus_commitments_are_signed() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "qctx");
    let mut signed = 0;
    for payload in corpus.entries::<QcTx>("qctx", check_sptx).values() {
      let commitment = payload.commitment();
      if !commitment.is_null() {
        let key = commitment.quorum_public_key().to::<BlsScIetf>().unwrap();
        let sig = commitment.quorum_sig().to::<BlsScIetf>().unwrap();
        assert_eq!(key.verify_digest(commitment.digest().as_bytes(), &sig), Ok(()));
        signed += 1;
      }
    }
    assert!(signed > 0);
  }

  /// A null commitment of a type with three members.
  fn null(llmq_type: LlmqType, bits: u64, key: BlsPkBytes, sig: BlsSigBytes) -> QrCommitment<Bls12> {
    QrCommitment::new(
      3,
      llmq_type.into(),
      QrHash::ZERO,
      None,
      DynBitset::new(bits, vec![0]).unwrap(),
      DynBitset::new(3, vec![0]).unwrap(),
      key,
      QrVvecHash::ZERO,
      sig,
      BlsSigBytes::default(),
    )
  }

  fn payload(version: u16, commitment: QrCommitment<Bls12>) -> QcTx {
    QcTx::new(version, bitcoin_units::BlockHeight::from_u32(1), commitment)
  }

  #[rstest]
  #[case::zero(0, Some(QcTxInvalid::BadPayloadVersion { version: 0 }))]
  #[case::current(1, None)]
  #[case::next(2, Some(QcTxInvalid::BadPayloadVersion { version: 2 }))]
  fn only_current_payload_version_passes(#[case] version: u16, #[case] expected: Option<QcTxInvalid>) {
    let commitment = null(LlmqType::LlmqTest, 3, Default::default(), Default::default());
    assert_eq!(payload(version, commitment).check(), expected);
  }

  /// A payload needs a known type and points that encode back to their bytes in
  /// either encoding. A null commitment also needs its bitset sizes.
  #[rstest]
  fn payload_rules() {
    let sig = |sig: Bls12Signature<BlsScChia>| BlsSigBytes::from(&sig);
    let legacy = sig(Bls12SecretKey::from_bytes(&[1; 32]).unwrap().sign_digest(&[9; 32]));
    assert!(!legacy.is_canonical::<BlsScIetf>());

    let bad_key = BlsPkBytes::from_bytes([0xff; 48]);
    let bad_sig = BlsSigBytes::from_bytes([0xff; 96]);
    let (key, zero) = (BlsPkBytes::default(), BlsSigBytes::default());
    let bad_size = QcTxInvalid::BadNull(QrCommitmentInvalid::BadSize { size: 5 });
    for (commitment, fault) in [
      (null(LlmqType::LlmqTest, 3, key, legacy), None),
      (
        null(LlmqType::LlmqTest, 3, bad_key, zero),
        Some(QcTxInvalid::BadEncoding),
      ),
      (
        null(LlmqType::LlmqTest, 3, key, bad_sig),
        Some(QcTxInvalid::BadEncoding),
      ),
      (null(LlmqType::LlmqNone, 3, key, zero), Some(QcTxInvalid::UnknownType)),
      (null(LlmqType::LlmqTest, 5, key, zero), Some(bad_size)),
    ] {
      assert_eq!(payload(1, commitment).check(), fault);
    }
  }
}
