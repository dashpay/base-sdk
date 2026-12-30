//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Any message of a session.

use super::{DkgCommitment, DkgComplaint, DkgContribution, DkgError, DkgJustification, DkgPhase};
use crate::commitment::QrHash;
use crate::curve::QrCurve;
use crate::prelude::*;
use crate::qr_type::QrType;
use crate::sign::sha256d;

use dash_num::Hash256;
use dash_params::LlmqParams;
use dash_pkc::bls::{BlsEnvelopes, BlsKey};
use dash_types::codec::{encoded_size, BaseCodec};
use dash_types::type_cvrt;
use dash_types::type_id::Unencodable;

/// Bytes that a payload may have past its largest well-formed length.
const SLACK: usize = 1024;

/// Length that no payload may exceed, whatever the size of its quorum.
const MAX_PAYLOAD_LEN: usize = 1 << 20;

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
  /// Reads the message of `phase` from `payload`, for a quorum with `params`.
  ///
  /// The length is checked before anything is decoded, and the counts of its
  /// lists after. A key that reads only under the legacy encoding turns null,
  /// and the sender signs it so.
  ///
  /// # Errors
  ///
  /// Returns `WrongPhase` for a phase without messages, `Malformed` for a
  /// payload that is not one whole message, and the errors of
  /// [`Self::check_size`].
  pub fn from_payload(phase: DkgPhase, params: &LlmqParams, mut payload: &[u8]) -> Result<Self, DkgError> {
    if payload.len() > max_payload_len::<C>(phase, params)? {
      return Err(DkgError::Malformed);
    }
    let data = &mut payload;
    let mut message = match phase {
      DkgPhase::Contribute => DkgContribution::decode(data).map(Self::from),
      DkgPhase::Complain => DkgComplaint::decode(data).map(Self::from),
      DkgPhase::Justify => DkgJustification::decode(data).map(Self::from),
      _ => DkgCommitment::decode(data).map(Self::from),
    }
    .map_err(|_| DkgError::Malformed)?;
    message.settle_keys()?;
    if !data.is_empty() {
      return Err(DkgError::Malformed);
    }
    message.check_size(params)?;
    Ok(message)
  }

  /// Checks that a message that was already read fits a quorum with `params`.
  ///
  /// Lists and bitsets must fit the size of the quorum, which leaves the count
  /// of members to the session.
  ///
  /// # Errors
  ///
  /// Returns `Malformed` for a message that is too long, and `BadSize` when a
  /// list or bitset does not fit.
  pub fn check_size(&self, params: &LlmqParams) -> Result<(), DkgError> {
    let len = match self {
      Self::Contribution(message) => encoded_size(message),
      Self::Complaint(message) => encoded_size(message),
      Self::Justification(message) => encoded_size(message),
      Self::Commitment(message) => encoded_size(message),
    };
    if len > max_payload_len::<C>(self.phase(), params)? {
      return Err(DkgError::Malformed);
    }
    let (found, limits) = match self {
      Self::Contribution(message) => {
        let len = message.vvec().len() as u64;
        if len != u64::from(params.threshold) {
          return Err(DkgError::BadSize { size: len });
        }
        let count = message.shares().recipients() as u64;
        (count, u64::from(params.min_size)..=u64::from(params.size))
      }
      Self::Complaint(message) => {
        let len = message.bad_members().num_bits();
        if message.complain_for().num_bits() != len {
          return Err(DkgError::BadSize { size: len });
        }
        (len, 0..=u64::from(params.size))
      }
      Self::Justification(message) => (message.reveals().len() as u64, 0..=u64::from(params.size)),
      Self::Commitment(message) => (message.valid_members().num_bits(), 0..=u64::from(params.size)),
    };
    if !limits.contains(&found) {
      return Err(DkgError::BadSize { size: found });
    }
    Ok(())
  }

  /// Reads the key of a contribution's shares or a commitment's quorum, which
  /// the digest covers and no later rule refuses alone.
  fn settle_keys(&mut self) -> Result<(), DkgError> {
    match self {
      Self::Contribution(message) => {
        let key = settle_key::<C>(message.shares().sender_key())?;
        let shares = message.shares().clone().with_sender_key(key);
        *message = DkgContribution::new(
          message.llmq_type(),
          message.quorum_hash(),
          message.member_id(),
          message.vvec().clone(),
          shares,
          message.sig(),
        );
      }
      Self::Commitment(message) => {
        *message = DkgCommitment::new(
          message.llmq_type(),
          message.quorum_hash(),
          message.member_id(),
          message.valid_members().clone(),
          settle_key::<C>(&message.quorum_public_key())?,
          message.quorum_vvec_hash(),
          message.quorum_sig(),
          message.sig(),
        );
      }
      Self::Complaint(_) | Self::Justification(_) => {}
    }
    Ok(())
  }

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

/// `key` when it holds a point or nothing, and null when it does so only under
/// the legacy encoding.
fn settle_key<C: QrCurve>(key: &C::PkBytes) -> Result<C::PkBytes, DkgError> {
  if C::Key::is_pk_canonical(key) {
    Ok(*key)
  } else if C::is_legacy_pk(key) {
    Ok(C::PkBytes::default())
  } else {
    Err(DkgError::Malformed)
  }
}

/// Longest payload of a message in `phase`, for a quorum with `params`.
fn max_payload_len<C: QrCurve>(phase: DkgPhase, params: &LlmqParams) -> Result<usize, DkgError> {
  let size = usize::from(params.size);
  let bits_len = 5 + size.div_ceil(8);
  let pk_len = encoded_size(&C::PkBytes::default());
  let sig_len = encoded_size(&C::SigBytes::default());
  // Each list has room for a length of five bytes, and each encrypted share
  // for 128 bytes and its length.
  let body_len = match phase {
    DkgPhase::Contribute => 5 + usize::from(params.threshold) * pk_len + pk_len + 32 + 5 + size * (5 + 128) + sig_len,
    DkgPhase::Complain => 2 * bits_len + sig_len,
    DkgPhase::Justify => 5 + size * (4 + encoded_size(&C::Key::ORDER)) + sig_len,
    DkgPhase::Commit => bits_len + pk_len + 32 + 2 * sig_len,
    DkgPhase::Idle | DkgPhase::Initialize | DkgPhase::Finalize => return Err(DkgError::WrongPhase { phase }),
  };
  Ok((1 + 32 + 32 + body_len + SLACK).min(MAX_PAYLOAD_LEN))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::bitset::DynBitset;
  use crate::commitment::QrVvecHash;
  use crate::dkg::DkgReveal;
  use crate::tests::SESSION;

  use dash_pkc::bls::{Bls12, BlsPkBytes, BlsScIetf, BlsSigBytes};
  use dash_pkc::bls12::Bls12SecretKey;
  use dash_pkc::dh::Bls12EsMultiEnvelopeBytes;
  use dash_types::Numeric;
  use rstest::rstest;

  const TYPE: QrType = QrType::new(101);

  const HASH: QrHash = QrHash::ZERO;

  const SENDER: Hash256 = Hash256::ZERO;

  fn bits(count: usize) -> DynBitset {
    (0..count).map(|_| true).collect()
  }

  fn contribution(keys: usize, shares: usize, share_len: usize) -> DkgMessage<Bls12> {
    let shares = Bls12EsMultiEnvelopeBytes::new(BlsPkBytes::default(), [1; 32], vec![vec![0; share_len]; shares]);
    let vvec = vec![BlsPkBytes::default(); keys];
    DkgContribution::new(TYPE, HASH, SENDER, vvec, shares, BlsSigBytes::default()).into()
  }

  fn complaint(bad: usize, complain: usize) -> DkgMessage<Bls12> {
    DkgComplaint::new(TYPE, HASH, SENDER, bits(bad), bits(complain), BlsSigBytes::default()).into()
  }

  fn justification(count: u32) -> DkgMessage<Bls12> {
    let reveals = (0..count).map(|member| DkgReveal::new(member, [1; 32])).collect();
    DkgJustification::new(TYPE, HASH, SENDER, reveals, BlsSigBytes::default()).into()
  }

  fn commitment(size: usize) -> DkgMessage<Bls12> {
    let (key, sig) = (BlsPkBytes::default(), BlsSigBytes::default());
    DkgCommitment::new(TYPE, HASH, SENDER, bits(size), key, QrVvecHash::ZERO, sig, sig).into()
  }

  fn payload(message: &DkgMessage<Bls12>) -> Vec<u8> {
    let mut buf = Vec::new();
    match message {
      DkgMessage::Contribution(message) => message.encode(&mut buf),
      DkgMessage::Complaint(message) => message.encode(&mut buf),
      DkgMessage::Justification(message) => message.encode(&mut buf),
      DkgMessage::Commitment(message) => message.encode(&mut buf),
    }
    buf
  }

  /// The digest covers the wire form of the message with a null signature.
  #[rstest]
  fn digests_leave_out_the_signature() {
    let (id, sig) = (Hash256::from_lendian([2; 32]), BlsSigBytes::from_bytes([3; 96]));
    let hash = QrHash::from_lendian([1; 32]);
    let message = DkgComplaint::<Bls12>::new(TYPE, hash, id, bits(3), bits(3), sig);
    let wire = [&[101][..], &[1; 32], &[2; 32], &[3, 7, 3, 7], &[0; 96]].concat();
    assert_eq!(DkgMessage::from(message).digest(), sha256d(&wire));
  }

  /// Lists fit the quorum from the fewest members that form it to its size.
  #[rstest]
  #[case::fewest_shares(contribution(6, 7, 32), None)]
  #[case::most_shares(contribution(6, 12, 32), None)]
  #[case::few_shares(contribution(6, 6, 32), Some(6))]
  #[case::many_shares(contribution(6, 13, 32), Some(13))]
  #[case::few_keys(contribution(5, 12, 32), Some(5))]
  #[case::many_keys(contribution(7, 12, 32), Some(7))]
  #[case::complaint(complaint(12, 12), None)]
  #[case::uneven_complaint(complaint(12, 11), Some(12))]
  #[case::wide_complaint(complaint(13, 13), Some(13))]
  #[case::justification(justification(12), None)]
  #[case::long_justification(justification(13), Some(13))]
  #[case::commitment(commitment(12), None)]
  #[case::wide_commitment(commitment(13), Some(13))]
  fn lists_fit_the_quorum(#[case] message: DkgMessage<Bls12>, #[case] bad_size: Option<u64>) {
    let wire = payload(&message);
    let expected = bad_size.map_or(Ok(message.clone()), |size| Err(DkgError::BadSize { size }));
    assert_eq!(
      DkgMessage::<Bls12>::from_payload(message.phase(), &SESSION, &wire),
      expected
    );
    assert_eq!(message.check_size(&SESSION), expected.map(|_| ()));

    // Bytes that are missing or left over spoil any message.
    let mut long = wire.clone();
    long.push(0);
    for wire in [&wire[..wire.len() - 1], &long] {
      assert_eq!(
        DkgMessage::<Bls12>::from_payload(message.phase(), &SESSION, wire),
        Err(DkgError::Malformed)
      );
    }
  }

  fn with_key(phase: DkgPhase, key: BlsPkBytes) -> DkgMessage<Bls12> {
    if phase == DkgPhase::Contribute {
      let shares = Bls12EsMultiEnvelopeBytes::new(key, [1; 32], vec![vec![0; 32]; 12]);
      return DkgContribution::new(TYPE, HASH, SENDER, vec![key; 6], shares, BlsSigBytes::default()).into();
    }
    let sig = BlsSigBytes::default();
    DkgCommitment::new(TYPE, HASH, SENDER, bits(12), key, QrVvecHash::ZERO, sig, sig).into()
  }

  /// Keys of the legacy encoding turn null, and bytes that hold no
  /// point spoil the message.
  #[rstest]
  fn payload_keys_are_read(#[values(DkgPhase::Contribute, DkgPhase::Commit)] phase: DkgPhase) {
    let read = |key| DkgMessage::<Bls12>::from_payload(phase, &SESSION, &payload(&with_key(phase, key)));
    let secret = Bls12SecretKey::<BlsScIetf>::from_bytes(&[1; 32]).unwrap();
    let point = BlsPkBytes::from(&secret.public_key());
    assert_eq!(read(point), Ok(with_key(phase, point)));
    assert_eq!(read(BlsPkBytes::from_bytes([0xFF; 48])), Err(DkgError::Malformed));

    let mut old = *point.as_bytes();
    old[0] &= 0x1F;
    let found = read(BlsPkBytes::from_bytes(old)).unwrap();
    let key = match &found {
      DkgMessage::Contribution(message) => *message.shares().ephemeral_pk(),
      DkgMessage::Commitment(message) => message.quorum_public_key(),
      _ => point,
    };
    assert!(key.is_null());
    assert_ne!(found.digest(), with_key(phase, BlsPkBytes::from_bytes(old)).digest());
  }

  /// The limit leaves room for 65 bytes of header, the longest body and 1024
  /// spare bytes.
  #[rstest]
  #[case::at_the_limit(0, None)]
  #[case::past_the_limit(1, Some(DkgError::Malformed))]
  fn long_payloads_are_refused(#[case] excess: usize, #[case] fault: Option<DkgError>) {
    let limit = 65 + (5 + 6 * 48) + (48 + 32 + 5 + 12 * 133) + 96 + 1024;
    // The last share takes what is left, after a length of three bytes.
    let mut shares = vec![vec![0; 32]; 11];
    let rest = payload(&contribution(6, 12, 32)).len() - (1 + 32) + 3;
    shares.push(vec![0; limit + excess - rest]);
    let shares = Bls12EsMultiEnvelopeBytes::new(BlsPkBytes::default(), [1; 32], shares);
    let vvec = vec![BlsPkBytes::default(); 6];
    let message: DkgMessage<Bls12> =
      DkgContribution::new(TYPE, HASH, SENDER, vvec, shares, BlsSigBytes::default()).into();
    let wire = payload(&message);
    assert_eq!(wire.len(), limit + excess);
    let read = DkgMessage::<Bls12>::from_payload(DkgPhase::Contribute, &SESSION, &wire);
    assert_eq!(read.err(), fault);
    assert_eq!(message.check_size(&SESSION).err(), fault);
  }

  #[rstest]
  #[case::idle(DkgPhase::Idle)]
  #[case::initialize(DkgPhase::Initialize)]
  #[case::finalize(DkgPhase::Finalize)]
  fn silent_phases(#[case] phase: DkgPhase) {
    let read = DkgMessage::<Bls12>::from_payload(phase, &SESSION, &[]);
    assert_eq!(read, Err(DkgError::WrongPhase { phase }));
  }
}
