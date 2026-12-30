//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS12-381 behind the traits over any `BlsCurve`.

use super::blst_ffi::{hash_to_g2, wipe_stack};
use super::curve_consts::MODULUS;
use super::{Bls12PublicKey, Bls12SecretKey, Bls12SigShare, Bls12Signature, Fr, G2};
use crate::bls::blind::ops::BlsBlindOps;
use crate::bls::scheme_ops::verify_ok;
use crate::bls::{impl_key, BlsError, BlsScIetf, BlsScheme};

use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

impl_key!(
  Bls12PublicKey<BlsScIetf>,
  Bls12SecretKey<BlsScIetf>,
  Bls12Signature<BlsScIetf>,
  Bls12SigShare,
  Bls12,
  MODULUS,
  |sigs, pks| Bls12Signature::secure_aggregate(sigs, pks),
  secure_verify_aggregates_digest,
  is_canonical::<BlsScIetf>
);

impl BlsBlindOps for Bls12PublicKey<BlsScIetf> {
  type Point = G2;
  type Factor = Fr;

  fn hash_to_point(&self, dst: &[u8], msg: &[u8]) -> G2 {
    hash_to_g2(&[&self.to_bytes()[..], msg].concat(), dst)
  }

  fn to_point(sig: &Bls12Signature<BlsScIetf>) -> Result<G2, BlsError> {
    let point = BlsScIetf::sig_to_g2(&sig.0)?;
    sig.0.validate(true).map_err(|_| BlsError::InvalidSignature)?;
    Ok(point)
  }

  fn from_point(point: G2) -> Result<Bls12Signature<BlsScIetf>, BlsError> {
    BlsScIetf::g2_to_sig(point).map(Bls12Signature::from_inner)
  }

  fn secret_factor(sk: &Bls12SecretKey<BlsScIetf>) -> Result<Zeroizing<Fr>, BlsError> {
    let bytes = BlsScIetf::sk_to_bytes(&sk.0);
    let factor = Fr::from_bendian_reduce(&bytes).map_err(|_| BlsError::InvalidSecretKey)?;
    Ok(Zeroizing::new(factor))
  }

  fn factor_to_bytes(factor: &Fr) -> Zeroizing<[u8; 32]> {
    factor.to_bendian()
  }

  fn generate_sk<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Bls12SecretKey<BlsScIetf>, R::Error> {
    Bls12SecretKey::generate(rng)
  }

  fn verify_blind(&self, dst: &[u8], msg: &[u8], sig: &Bls12Signature<BlsScIetf>) -> Result<(), BlsError> {
    verify_ok(sig.0.verify(true, msg, dst, &self.to_bytes(), &self.0, true))
  }

  fn wipe_stack() {
    wipe_stack();
  }
}
