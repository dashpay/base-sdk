//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Verification of commitments and their quorums.

use super::{QrBase, QrCommitment, QrCommitmentInvalid};
use crate::bitset::DynBitset;
use crate::curve::{QrCurve, QrEncoding};
use crate::member::QrMember;
use crate::prelude::*;
use crate::sign::llmq_sig_hash;

use dash_num::Hash256;
use dash_params::LlmqParams;
use dash_pkc::bls::{BlsError, BlsKey};

impl<C: QrCurve> QrCommitment<C> {
  /// Whether this records a session that produced no quorum.
  ///
  /// A key or signature that reads only under the encoding that the version
  /// does not select counts as absent.
  pub fn is_null(&self) -> bool {
    let (key, sigs) = (&self.quorum_public_key, [&self.quorum_sig, &self.members_sig]);
    self.signers.count_ones() == 0
      && self.valid_members.count_ones() == 0
      && self.quorum_vvec_hash.is_null()
      && match self.encoding() {
        QrEncoding::Legacy => {
          is_absent(key, C::is_legacy_pk, C::Key::is_pk_canonical)
            && sigs
              .iter()
              .all(|sig| is_absent(*sig, C::is_legacy_sig, C::Key::is_sig_canonical))
        }
        QrEncoding::Current => {
          is_absent(key, C::Key::is_pk_canonical, C::is_legacy_pk)
            && sigs
              .iter()
              .all(|sig| is_absent(*sig, C::Key::is_sig_canonical, C::is_legacy_sig))
        }
      }
  }

  /// Whether the key and signatures each are canonical or null under either
  /// encoding. [`Self::check_points`] asks for that of the version.
  pub fn is_readable(&self) -> bool {
    let is_key = C::Key::is_pk_canonical(&self.quorum_public_key) || C::is_legacy_pk(&self.quorum_public_key);
    let is_sig = |sig: &C::SigBytes| C::Key::is_sig_canonical(sig) || C::is_legacy_sig(sig);
    is_key && is_sig(&self.quorum_sig) && is_sig(&self.members_sig)
  }

  /// Checks that the key and signatures are canonical in the encoding that the
  /// version selects. [`Self::check_base`] refuses null ones.
  ///
  /// # Errors
  ///
  /// Returns `BadPublicKey`, `BadMembersSig` or `BadQuorumSig` for the first
  /// that is not.
  pub fn check_points(&self) -> Result<(), QrCommitmentInvalid> {
    let is_key = match self.encoding() {
      QrEncoding::Legacy => C::is_legacy_pk(&self.quorum_public_key),
      QrEncoding::Current => C::Key::is_pk_canonical(&self.quorum_public_key),
    };
    let is_sig = |sig: &C::SigBytes| match self.encoding() {
      QrEncoding::Legacy => C::is_legacy_sig(sig),
      QrEncoding::Current => C::Key::is_sig_canonical(sig),
    };
    if !is_key {
      return Err(QrCommitmentInvalid::BadPublicKey(BlsError::InvalidPublicKey));
    }
    if !is_sig(&self.members_sig) {
      return Err(QrCommitmentInvalid::BadMembersSig(BlsError::InvalidSignature));
    }
    if !is_sig(&self.quorum_sig) {
      return Err(QrCommitmentInvalid::BadQuorumSig(BlsError::InvalidSignature));
    }
    Ok(())
  }

  /// Verifies the commitment against its base block and `members`, the output
  /// of member selection for that block.
  ///
  /// # Errors
  ///
  /// Returns the errors of [`Self::check_base`] and [`Self::check_points`],
  /// `AbsentMember` for a bit past `members`, and `BadMemberKey`,
  /// `BadMembersSig` or `BadQuorumSig` for what does not verify.
  pub fn verify(&self, params: &LlmqParams, base: &QrBase, members: &[QrMember<C>]) -> Result<(), QrCommitmentInvalid> {
    self.check_base(params, base)?;
    let past_end = |bits: &DynBitset| bits.iter_set_bits().any(|i| i >= members.len() as u64);
    if past_end(&self.signers) || past_end(&self.valid_members) {
      return Err(QrCommitmentInvalid::AbsentMember);
    }
    let keys = members
      .iter()
      .zip(0..)
      .filter(|(_, i)| self.signers.get(*i) == Some(true))
      .map(|(member, _)| C::decode_key(member.encoding(), &member.key()))
      .collect::<Result<Vec<_>, _>>()
      .map_err(QrCommitmentInvalid::BadMemberKey)?;
    match self.encoding() {
      QrEncoding::Legacy => C::verify_legacy(self, params, &keys),
      QrEncoding::Current => self.verify_sigs(params, &keys),
    }
  }

  /// Verifies `sig`, the signature this quorum recovered for request `id`
  /// over the message hash `msg_hash`.
  ///
  /// Quorums of either encoding sign with [`QrCurve::Key`].
  ///
  /// # Errors
  ///
  /// Returns `InvalidPublicKey` or `InvalidSignature` for bytes that do not
  /// decode, and `VerifyFailed` for a signature that does not match.
  pub fn verify_recovered(&self, id: &Hash256, msg_hash: &Hash256, sig: &C::SigBytes) -> Result<(), BlsError> {
    let digest = llmq_sig_hash(self.llmq_type, &self.quorum_hash, id, msg_hash);
    let key = C::decode_key(self.encoding(), &self.quorum_public_key)?;
    key.verify(digest.as_bytes(), &C::Key::decode_sig(sig)?)
  }

  fn verify_sigs(&self, params: &LlmqParams, keys: &[C::Key]) -> Result<(), QrCommitmentInvalid> {
    self.check_points()?;
    let digest = self.digest();
    let quorum_key = C::Key::decode_pk(&self.quorum_public_key).map_err(QrCommitmentInvalid::BadPublicKey)?;
    let members_sig = C::Key::decode_sig(&self.members_sig).map_err(QrCommitmentInvalid::BadMembersSig)?;
    let quorum_sig = C::Key::decode_sig(&self.quorum_sig).map_err(QrCommitmentInvalid::BadQuorumSig)?;

    match (params.size, keys) {
      (1, [key]) => key.verify(digest.as_bytes(), &members_sig),
      _ => C::Key::verify_aggregate(&members_sig, digest.as_bytes(), &keys.iter().collect::<Vec<_>>()),
    }
    .map_err(QrCommitmentInvalid::BadMembersSig)?;
    quorum_key
      .verify(digest.as_bytes(), &quorum_sig)
      .map_err(QrCommitmentInvalid::BadQuorumSig)
  }
}

/// Whether `bytes` are null, or hold a value only under the encoding that their
/// version does not select.
fn is_absent<T: Default + PartialEq>(bytes: &T, is_own: fn(&T) -> bool, is_foreign: fn(&T) -> bool) -> bool {
  *bytes == T::default() || !is_own(bytes) && is_foreign(bytes)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::super::tests::{rotated, TYPE};
  use super::*;
  use crate::commitment::QrVvecHash;
  use crate::tests::ROTATED;

  use dash_pkc::bls::{Bls12, BlsScChia, BlsScIetf, BlsScheme};
  use dash_pkc::bls12::{Bls12PkBytes, Bls12SecretKey, Bls12SigBytes, Bls12Signature};
  #[cfg(feature = "bls24")]
  use dash_pkc::{
    bls::Bls24,
    bls24::{Bls24PkBytes, Bls24SecretKey, Bls24SigBytes},
  };
  use dash_types::Numeric;
  use rstest::rstest;

  /// A member bit past the members that selection found is refused before any
  /// signature is read.
  #[rstest]
  fn absent_members_are_refused() {
    let commitment = rotated();
    let base = QrBase::new(TYPE, 25, commitment.quorum_hash, QrEncoding::Current);
    assert_eq!(
      commitment.verify(&ROTATED, &base, &[]),
      Err(QrCommitmentInvalid::AbsentMember)
    );
  }

  /// Four members and the quorum sign a commitment, and it verifies until one
  /// of the members is swapped for another.
  fn assert_formed<C: QrCurve>(keys: [C::Key; 5], sign: impl Fn(usize, &[u8; 32]) -> <C::Key as BlsKey>::Signature) {
    let mut formed = QrCommitment::<C>::new(
      4,
      TYPE,
      rotated().quorum_hash,
      Some(1),
      [true; 4].into_iter().collect(),
      [true; 4].into_iter().collect(),
      keys[4].encode_pk(),
      QrVvecHash::from_lendian([2; 32]),
      Default::default(),
      Default::default(),
    );
    let digest = *formed.digest().as_bytes();
    let sigs = [0, 1, 2, 3].map(|signer| sign(signer, &digest));
    let members_sig = C::Key::aggregate_sigs(&sigs.each_ref(), &keys[..4].iter().collect::<Vec<_>>()).unwrap();
    formed.members_sig = C::Key::encode_sig(&members_sig);
    formed.quorum_sig = C::Key::encode_sig(&sign(4, &digest));

    let base = QrBase::new(TYPE, 25, formed.quorum_hash, QrEncoding::Current);
    let member = |key: &C::Key| QrMember::new(Hash256::ZERO, None, key.encode_pk(), QrEncoding::Current, true);
    let mut members: Vec<QrMember<C>> = keys[..4].iter().map(member).collect();
    assert_eq!(formed.verify(&ROTATED, &base, &members), Ok(()));
    members[0] = member(&keys[4]);
    assert_eq!(
      formed.verify(&ROTATED, &base, &members),
      Err(QrCommitmentInvalid::BadMembersSig(BlsError::VerifyFailed))
    );
  }

  #[rstest]
  fn bls12_commitments_verify() {
    let sks = [1, 2, 3, 4, 5].map(|byte| Bls12SecretKey::<BlsScIetf>::from_bytes(&[byte; 32]).unwrap());
    let keys = sks.each_ref().map(Bls12SecretKey::public_key);
    assert_formed::<Bls12>(keys, |signer, digest| sks[signer].sign_digest(digest));
  }

  /// Members with keys of both encodings sign a commitment from before
  /// [`QrEncoding::Current`].
  #[rstest]
  fn legacy_commitments_verify() {
    let sks = [1, 2, 3, 4, 5].map(|byte| Bls12SecretKey::<BlsScChia>::from_bytes(&[byte; 32]).unwrap());
    let keys = sks.each_ref().map(Bls12SecretKey::public_key);
    let mut formed = QrCommitment::<Bls12> {
      version: 2,
      quorum_public_key: keys[4].into(),
      ..rotated()
    };
    let digest = *formed.digest().as_bytes();
    let sigs = sks.each_ref().map(|sk| sk.sign_digest(&digest));
    let members_sig = Bls12Signature::secure_aggregate(
      &sigs[..4].iter().collect::<Vec<_>>(),
      &keys[..4].iter().collect::<Vec<_>>(),
    );
    formed.members_sig = members_sig.unwrap().into();
    formed.quorum_sig = sigs[4].into();

    let base = QrBase::new(TYPE, 25, formed.quorum_hash, QrEncoding::Legacy);
    let member = |key: Bls12PkBytes, encoding| QrMember::new(Hash256::ZERO, None, key, encoding, true);
    let mut members = keys.map(|key| member(key.into(), QrEncoding::Legacy)).to_vec();
    let upgraded = keys[1].to_scheme::<BlsScIetf>().unwrap();
    members[1] = member(upgraded.into(), QrEncoding::Current);
    assert_eq!(formed.verify(&ROTATED, &base, &members[..4]), Ok(()));
    assert_eq!(
      formed.verify(&ROTATED, &base, &members[1..]),
      Err(QrCommitmentInvalid::BadMembersSig(BlsError::VerifyFailed))
    );
  }

  /// No quorum on BLS24-509 has the legacy encoding.
  #[cfg(feature = "bls24")]
  #[rstest]
  fn bls24_has_no_legacy_commitments() {
    let key = Bls24PkBytes::from(&Bls24SecretKey::from_ikm(&[1; 48]).unwrap().public_key());
    let commitment = QrCommitment::<Bls24>::new(
      2,
      TYPE,
      rotated().quorum_hash,
      Some(1),
      [true; 4].into_iter().collect(),
      [true; 4].into_iter().collect(),
      key,
      QrVvecHash::from_lendian([2; 32]),
      Bls24SigBytes::from_bytes([1; 64]),
      Bls24SigBytes::from_bytes([1; 64]),
    );
    let base = QrBase::new(TYPE, 25, commitment.quorum_hash, QrEncoding::Legacy);
    let members = vec![QrMember::new(Hash256::ZERO, None, key, QrEncoding::Current, true); 4];
    assert_eq!(
      commitment.verify(&ROTATED, &base, &members),
      Err(QrCommitmentInvalid::BadVersion { version: 2 })
    );
  }

  #[cfg(feature = "bls24")]
  #[rstest]
  fn bls24_commitments_verify() {
    let sks = [1, 2, 3, 4, 5].map(|byte| Bls24SecretKey::from_ikm(&[byte; 48]).unwrap());
    let keys = sks.each_ref().map(Bls24SecretKey::public_key);
    assert_formed::<Bls24>(keys, |signer, digest| sks[signer].sign_digest(digest));
  }

  /// Only a commitment without members, hash and points is null.
  #[rstest]
  fn null_commitments() {
    let mut null = rotated();
    null.signers = [false; 4].into_iter().collect();
    null.valid_members = null.signers.clone();
    null.quorum_vvec_hash = QrVvecHash::ZERO;
    null.quorum_public_key = Default::default();
    null.quorum_sig = Default::default();
    null.members_sig = Default::default();
    assert!(null.is_null());
    assert_eq!(null.check_null(&ROTATED), Ok(()));

    // Bytes that no encoding reads still count as a key or signature.
    let edits: [fn(&mut QrCommitment<Bls12>); 6] = [
      |c| c.signers = [true, false, false, false].into_iter().collect(),
      |c| c.valid_members = [true, false, false, false].into_iter().collect(),
      |c| c.quorum_vvec_hash = QrVvecHash::from_lendian([2; 32]),
      |c| c.quorum_public_key = Bls12PkBytes::from_bytes([0xff; 48]),
      |c| c.quorum_sig = Bls12SigBytes::from_bytes([0xff; 96]),
      |c| c.members_sig = Bls12SigBytes::from_bytes([0xff; 96]),
    ];
    for edit in edits {
      let mut commitment = null.clone();
      edit(&mut commitment);
      assert!(!commitment.is_null());
    }

    null.valid_members = [false; 5].into_iter().collect();
    assert_eq!(null.check_null(&ROTATED), Err(QrCommitmentInvalid::BadSize { size: 5 }));
  }

  /// A key and a signature that read only under `encoding`.
  fn points(encoding: QrEncoding) -> (Bls12PkBytes, Bls12SigBytes) {
    fn of<S: BlsScheme>(key: u8, signer: u8) -> (Bls12PkBytes, Bls12SigBytes) {
      let secret = |byte| Bls12SecretKey::<S>::from_bytes(&[byte; 32]).unwrap();
      let sig = secret(signer).sign_digest(&[9; 32]);
      (secret(key).public_key().into(), sig.into())
    }

    match encoding {
      QrEncoding::Legacy => of::<BlsScChia>(2, 1),
      QrEncoding::Current => of::<BlsScIetf>(1, 2),
    }
  }

  fn foreign_points(encoding: QrEncoding) -> (Bls12PkBytes, Bls12SigBytes) {
    match encoding {
      QrEncoding::Legacy => points(QrEncoding::Current),
      QrEncoding::Current => points(QrEncoding::Legacy),
    }
  }

  /// Edit that puts a key or a signature in one field.
  type PointEdit = fn(&mut QrCommitment<Bls12>, Bls12PkBytes, Bls12SigBytes);

  /// A formed commitment needs each point in the encoding of its version.
  #[rstest]
  #[case::legacy(2, QrEncoding::Legacy)]
  #[case::current(4, QrEncoding::Current)]
  fn foreign_points_do_not_verify(#[case] version: u16, #[case] encoding: QrEncoding) {
    use QrCommitmentInvalid as E;

    let (key, sig) = points(encoding);
    let (foreign_key, foreign_sig) = foreign_points(encoding);
    let formed = QrCommitment {
      version,
      quorum_public_key: key,
      quorum_sig: sig,
      members_sig: sig,
      ..rotated()
    };
    let base = QrBase::new(TYPE, 25, formed.quorum_hash, encoding);
    let members = vec![QrMember::new(Hash256::ZERO, None, key, encoding, true); 4];
    let edits: [(PointEdit, E); 3] = [
      (
        |c, key, _| c.quorum_public_key = key,
        E::BadPublicKey(BlsError::InvalidPublicKey),
      ),
      (
        |c, _, sig| c.members_sig = sig,
        E::BadMembersSig(BlsError::InvalidSignature),
      ),
      (
        |c, _, sig| c.quorum_sig = sig,
        E::BadQuorumSig(BlsError::InvalidSignature),
      ),
    ];
    assert_eq!(formed.check_points(), Ok(()));
    for (edit, fault) in edits {
      let mut commitment = formed.clone();
      edit(&mut commitment, foreign_key, foreign_sig);
      assert_eq!(commitment.check_points().as_ref(), Err(&fault));
      assert_eq!(commitment.verify(&ROTATED, &base, &members), Err(fault));
    }
  }

  /// Points of the encoding that the version does not select are absent. Only
  /// versions 1 and 2 select the legacy one.
  #[rstest]
  #[case::version_0(0, QrEncoding::Current)]
  #[case::version_1(1, QrEncoding::Legacy)]
  #[case::version_2(2, QrEncoding::Legacy)]
  #[case::version_3(3, QrEncoding::Current)]
  #[case::version_4(4, QrEncoding::Current)]
  #[case::version_5(5, QrEncoding::Current)]
  fn foreign_points_are_absent(#[case] version: u16, #[case] encoding: QrEncoding) {
    let (own_key, own_sig) = points(encoding);
    let (key, sig) = foreign_points(encoding);
    let null = QrCommitment {
      version,
      quorum_index: (version == 2 || version == 4).then_some(1),
      signers: [false; 4].into_iter().collect(),
      valid_members: [false; 4].into_iter().collect(),
      quorum_public_key: key,
      quorum_vvec_hash: QrVvecHash::ZERO,
      quorum_sig: sig,
      members_sig: sig,
      ..rotated()
    };
    assert_eq!(null.encoding(), encoding);
    assert!(null.is_null());
    let edits: [PointEdit; 3] = [
      |c, key, _| c.quorum_public_key = key,
      |c, _, sig| c.quorum_sig = sig,
      |c, _, sig| c.members_sig = sig,
    ];
    for edit in edits {
      let mut held = null.clone();
      edit(&mut held, own_key, own_sig);
      assert!(!held.is_null());
    }
  }

  /// A quorum formed under either encoding signs with the current one, over the
  /// request and the message.
  #[rstest]
  #[case::legacy(2, Bls12PkBytes::from(&Bls12SecretKey::<BlsScChia>::from_bytes(&[3; 32]).unwrap().public_key()))]
  #[case::current(4, Bls12PkBytes::from(&Bls12SecretKey::<BlsScIetf>::from_bytes(&[3; 32]).unwrap().public_key()))]
  fn recovered_signatures_verify(#[case] version: u16, #[case] quorum_public_key: Bls12PkBytes) {
    let quorum = QrCommitment {
      version,
      quorum_public_key,
      ..rotated()
    };
    let (id, msg_hash) = (Hash256::from_lendian([7; 32]), Hash256::from_lendian([8; 32]));
    let digest = llmq_sig_hash(TYPE, &quorum.quorum_hash, &id, &msg_hash);
    let secret = Bls12SecretKey::<BlsScIetf>::from_bytes(&[3; 32]).unwrap();
    let sig = Bls12SigBytes::from(&secret.sign_digest(digest.as_bytes()));
    assert_eq!(quorum.verify_recovered(&id, &msg_hash, &sig), Ok(()));
    assert_eq!(
      quorum.verify_recovered(&msg_hash, &id, &sig),
      Err(BlsError::VerifyFailed)
    );
  }
}
