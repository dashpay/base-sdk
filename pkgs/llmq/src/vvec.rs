//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Verification vector of a quorum.

use crate::commitment::QrVvecHash;
use crate::curve::QrCurve;
use crate::member::QrMember;
use crate::prelude::*;
use crate::sign::sha256d;

use dash_pkc::bls::{BlsError, BlsKey, BlsShareId};
use dash_types::codec::BaseCodec;
use dash_types::type_id::Unencodable;
use dash_types::Numeric;

/// Public keys of the coefficients of a quorum's polynomial, which give the
/// quorum key and the key share of each member.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Unencodable)]
pub struct QrVvec<C: QrCurve>(Vec<C::Key>);

impl<C: QrCurve> QrVvec<C> {
  /// Constructs from the keys, that of the constant term first.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientCoefficients` for fewer than two keys.
  pub fn new(keys: Vec<C::Key>) -> Result<Self, BlsError> {
    if keys.len() < 2 {
      return Err(BlsError::InsufficientCoefficients);
    }
    Ok(Self(keys))
  }

  /// Sums the verification vectors of a quorum's valid members.
  ///
  /// # Errors
  ///
  /// Returns `CountMismatch` for vectors of different lengths and
  /// `InvalidPublicKey` for a key that repeats. The errors of [`BlsKey::sum`]
  /// follow, then `InsufficientCoefficients` as [`Self::new`] returns it.
  pub fn sum(vvecs: &[&[C::Key]]) -> Result<Self, BlsError> {
    let len = vvecs.first().map_or(0, |vvec| vvec.len());
    if vvecs.iter().any(|vvec| vvec.len() != len) {
      return Err(BlsError::CountMismatch);
    }
    let mut seen = BTreeSet::new();
    let mut keys = vvecs.iter().copied().flatten();
    if !keys.all(|key| seen.insert(C::Key::encode_pk(key))) {
      return Err(BlsError::InvalidPublicKey);
    }
    let keys = (0..len)
      .map(|k| C::Key::sum(&vvecs.iter().filter_map(|vvec| vvec.get(k)).collect::<Vec<_>>()))
      .collect::<Result<Vec<_>, _>>()?;
    Self::new(keys)
  }

  /// The keys, that of the constant term first.
  pub fn keys(&self) -> &[C::Key] {
    &self.0
  }

  /// The hash that a commitment holds.
  pub fn vvec_hash(&self) -> QrVvecHash {
    let mut buf = Vec::new();
    self
      .0
      .iter()
      .map(C::Key::encode_pk)
      .collect::<Vec<_>>()
      .encode(&mut buf);
    QrVvecHash::from_lendian(sha256d(&buf).to_lendian())
  }

  /// The public key share of `member`.
  ///
  /// # Errors
  ///
  /// Returns `ZeroScalar` for a member id that is zero in the scalar field, and
  /// `InvalidPublicKey` for a share that is zero.
  pub fn key_share(&self, member: &QrMember<C>) -> Result<C::Key, BlsError> {
    C::Key::share_of(&self.0.iter().collect::<Vec<_>>(), &share_id(member))
  }
}

/// The id at which polynomials are evaluated for `member`.
pub(crate) fn share_id<C: QrCurve>(member: &QrMember<C>) -> BlsShareId {
  BlsShareId::from_lendian(member.id().to_lendian())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::curve::QrEncoding;

  use dash_num::Hash256;
  use dash_pkc::bls::{Bls12, BlsScIetf};
  use dash_pkc::bls12::{Bls12PublicKey, Bls12SecretKey};
  use rstest::rstest;

  type SecretKey = Bls12SecretKey<BlsScIetf>;
  type PublicKey = Bls12PublicKey<BlsScIetf>;

  /// The polynomial of a dealer, whose coefficients are named by `bytes`.
  fn polynomial(bytes: &[u8]) -> Vec<SecretKey> {
    let secret = |byte: &u8| SecretKey::from_ikm(&[*byte; 32]).unwrap();
    bytes.iter().map(secret).collect()
  }

  fn public(polynomial: &[SecretKey]) -> Vec<PublicKey> {
    polynomial.iter().map(SecretKey::public_key).collect()
  }

  /// The share that a member sums from two dealers belongs to the key that the
  /// summed vector gives it.
  #[rstest]
  fn members_hold_the_shares_of_the_sum() {
    let dealers = [polynomial(&[1, 2, 3]), polynomial(&[4, 5, 6])];
    let vvecs = dealers.each_ref().map(|dealer| public(dealer));
    let vvec = QrVvec::<Bls12>::sum(&vvecs.each_ref().map(Vec::as_slice)).unwrap();
    for first in 1..=3 {
      let mut id = [0; 32];
      id[0] = first;
      let member = QrMember::new(
        Hash256::from_lendian(id),
        None,
        Default::default(),
        QrEncoding::Current,
        true,
      );
      let shares = dealers.each_ref().map(|dealer| {
        let coefficients = dealer.iter().collect::<Vec<_>>();
        SecretKey::derive_share(&coefficients, &BlsShareId::from_lendian(id)).unwrap()
      });
      let share = SecretKey::aggregate(&shares.each_ref()).unwrap();
      assert_eq!(vvec.key_share(&member), Ok(share.public_key()));
    }
  }

  #[rstest]
  #[case::second_is_longer(&[1, 2], &[3, 4, 5], BlsError::CountMismatch)]
  #[case::second_is_shorter(&[1, 2, 3], &[4, 5], BlsError::CountMismatch)]
  #[case::one_key_each(&[1], &[2], BlsError::InsufficientCoefficients)]
  #[case::copied_vector(&[1, 2], &[1, 2], BlsError::InvalidPublicKey)]
  #[case::copied_key(&[1, 2], &[3, 1], BlsError::InvalidPublicKey)]
  #[case::repeated_key(&[1, 1], &[2, 3], BlsError::InvalidPublicKey)]
  fn bad_vectors_have_no_sum(#[case] first: &[u8], #[case] second: &[u8], #[case] fault: BlsError) {
    let vvecs = [first, second].map(|bytes| public(&polynomial(bytes)));
    assert_eq!(QrVvec::<Bls12>::sum(&vvecs.each_ref().map(Vec::as_slice)), Err(fault));
  }
}
