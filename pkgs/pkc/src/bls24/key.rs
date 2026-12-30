//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 behind the traits over any `BlsCurve`.

use super::{Bls24PublicKey, Bls24SecretKey, Bls24SigShare, Bls24Signature, BLS24_SK_LEN};
use crate::bls::blind::ops::BlsBlindOps;
use crate::bls::{impl_key, BlsError};

use bells::p509::{B24509Scalar, Params, B24509G1, B24509G2};
use bells::{Bls24Params, CurveOps};
use ff::PrimeField;
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

impl_key!(
  Bls24PublicKey,
  Bls24SecretKey,
  Bls24Signature,
  Bls24SigShare,
  Bls24,
  B24509Scalar::MODULUS,
  |sigs, pks| {
    if sigs.len() != pks.len() {
      return Err(BlsError::CountMismatch);
    }
    Bls24Signature::aggregate(sigs)
  },
  fast_verify_aggregates_digest,
  is_canonical
);

// BLS24-509 signs in G1 and keeps keys in G2. Swapping the names of the two
// source groups of its pairing gives the setting that blinding is shown in.
impl BlsBlindOps for Bls24PublicKey {
  type Point = B24509G1;
  type Factor = B24509Scalar;

  fn hash_to_point(&self, dst: &[u8], msg: &[u8]) -> B24509G1 {
    Params::hash_to_g1(&[&self.to_bytes()[..], msg].concat(), dst)
  }

  fn to_point(sig: &Bls24Signature) -> Result<B24509G1, BlsError> {
    Ok(*sig.0.as_point())
  }

  fn from_point(point: B24509G1) -> Result<Bls24Signature, BlsError> {
    Bls24Signature::try_from(point)
  }

  fn secret_factor(sk: &Bls24SecretKey) -> Result<Zeroizing<B24509Scalar>, BlsError> {
    sk.live_scalar().map(|scalar| Zeroizing::new(*scalar))
  }

  fn factor_to_bytes(factor: &B24509Scalar) -> Zeroizing<[u8; BLS24_SK_LEN]> {
    let repr = Zeroizing::new(factor.to_repr());
    let mut out = Zeroizing::new([0; BLS24_SK_LEN]);
    out.copy_from_slice(repr.as_ref());
    out
  }

  fn generate_sk<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Bls24SecretKey, R::Error> {
    Bls24SecretKey::generate(rng)
  }

  fn verify_blind(&self, dst: &[u8], msg: &[u8], sig: &Bls24Signature) -> Result<(), BlsError> {
    self.0.validate().map_err(|_| BlsError::InvalidPublicKey)?;
    let pairs = [
      (self.hash_to_point(dst, msg), *self.0.as_point()),
      (*sig.0.as_point(), -B24509G2::base_point()),
    ];
    if Params::pairing_product_is_one(&[], &pairs) {
      Ok(())
    } else {
      Err(BlsError::VerifyFailed)
    }
  }

  fn wipe_stack() {
    Params::wipe_stack();
  }
}
