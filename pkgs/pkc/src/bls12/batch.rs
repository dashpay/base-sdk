//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Batch verification of BLS12-381 signatures and secret key shares.

use super::blst_ffi::pairings_equal_with_g1_generator_prod;
use super::group::{G1Affine, G1, G2};
use super::public_ops::Bls12PublicKey;
use super::scalar::Fr;
use super::secret_ops::Bls12SecretKey;
use super::sig_basic::Bls12Signature;
use crate::bls::scheme_ops::BlsScheme;
use crate::bls::{admit_share, impl_batch, verify_admitted, BlsError, BlsScIetf, BlsShareId, SharePoints};
use crate::prelude::*;

use bells::util::batch::{self, PairingScheme};
use group::GroupEncoding;
use rand_core::CryptoRng;

impl PairingScheme for BlsScIetf {
  type Key = G1;
  type Sig = G2;

  fn key_bytes(key: &G1) -> Vec<u8> {
    key.to_bytes().as_ref().to_vec()
  }

  fn hash(message: &[u8]) -> G2 {
    Self::hash_to_g2(message)
  }

  fn holds(sig: &G2, pairs: &[(G2, G1)]) -> bool {
    let hashes: Vec<G2> = pairs.iter().map(|(hash, _)| *hash).collect();
    let keys: Vec<G1Affine> = pairs.iter().map(|(_, key)| key.to_affine()).collect();
    pairings_equal_with_g1_generator_prod(&sig.to_affine(), &hashes, &keys.iter().collect::<Vec<_>>())
  }
}

impl Bls12Signature<BlsScIetf> {
  /// Verify of each item of a key, a 32-byte hashed message and its
  /// signature, with one pairing check for all. An item takes a weight of
  /// 128 bits of `rng`, and a batch that fails is halved to find its failures.
  ///
  /// Only this scheme has it, as the weights rely on points of the prime-order
  /// subgroup, which Chia decoding leaves unchecked. The output of `rng` must
  /// be unpredictable to whoever made the items.
  ///
  /// Returns the result of [`Bls12PublicKey::verify_digest`] for each item.
  pub fn verify_batch_digests<R: CryptoRng + ?Sized>(
    items: &[(&Bls12PublicKey<BlsScIetf>, &[u8; 32], &Self)],
    rng: &mut R,
  ) -> Vec<Result<(), BlsError>> {
    let points: Vec<Option<(G1, &[u8], G2)>> = items
      .iter()
      .map(|(pk, digest, sig)| {
        pk.0.validate().ok()?;
        sig.0.validate(false).ok()?;
        let (key, sig) = (BlsScIetf::pk_to_g1(&pk.0).ok()?, BlsScIetf::sig_to_g2(&sig.0).ok()?);
        Some((key, digest.as_slice(), sig))
      })
      .collect();
    let valid: Vec<(G1, &[u8], G2)> = points.iter().flatten().copied().collect();
    let mut verified = batch::verify_sigs::<BlsScIetf, R>(&valid, rng).into_iter();
    let results = points.iter().map(|point| point.and_then(|_| verified.next()));
    results
      .map(|holds| {
        if holds == Some(true) {
          Ok(())
        } else {
          Err(BlsError::VerifyFailed)
        }
      })
      .collect()
  }
}

impl Bls12PublicKey<BlsScIetf> {
  /// Verifies secret key shares made for `id`, each against the master public
  /// keys of its dealer, with weights of 128 bits of `rng` that check all of
  /// them together. A batch that fails is halved to find its failures.
  ///
  /// Only this scheme has it, as the weights rely on points of the prime-order
  /// subgroup, which Chia decoding leaves unchecked. The output of `rng` must
  /// be unpredictable to whoever made the items.
  ///
  /// Each result is `InsufficientCoefficients` for fewer than two master keys,
  /// `InvalidSecretKey` for a share of zero, or `VerifyFailed` for a share off
  /// the polynomial of its dealer.
  ///
  /// # Errors
  ///
  /// Returns `ZeroScalar` on a zero-reducing id.
  pub fn verify_batch_shares<R: CryptoRng + ?Sized>(
    id: &BlsShareId,
    items: &[(&[Self], &Bls12SecretKey<BlsScIetf>)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), BlsError>>, BlsError> {
    let x = Fr::from_bendian_reduce(id.as_bytes())?;
    let lift = |pk: &Self| BlsScIetf::pk_to_g1(&pk.0);
    let points = items.iter().map(|(master_pks, share)| {
      let share = lift(&share.public_key())?;
      admit_share(master_pks.len(), &share)?;
      Ok((master_pks.iter().map(lift).collect::<Result<_, _>>()?, share))
    });
    let points: Vec<Result<SharePoints<G1>, BlsError>> = points.collect();
    Ok(verify_admitted(&x, points, rng))
  }
}

impl_batch!(
  Bls12PublicKey<BlsScIetf>,
  Bls12SecretKey<BlsScIetf>,
  Bls12Signature<BlsScIetf>
);
