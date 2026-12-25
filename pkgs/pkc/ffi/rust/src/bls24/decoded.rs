//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Decoded public keys that a caller holds across calls.

use crate::bls::id::ShareId;
use crate::bls24::public::PublicKey;
use crate::bls24::signature::Signature;
use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls24::Bls24PublicKey;
use rand_core::CryptoRng;

/// A public key that passed every check, opaque to the caller as
/// `dashpkc_bls24_pk_decoded`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DecodedKey(Bls24PublicKey);

impl DecodedKey {
  /// Decodes the key bytes.
  ///
  /// # Errors
  ///
  /// Fails as [`PublicKey::parse`] does.
  pub(crate) fn new(pk: &PublicKey) -> Result<Self, Status> {
    Ok(Self(pk.parse()?))
  }

  /// Sums `keys`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::aggregate`] does.
  pub(crate) fn aggregate(keys: &[&Self]) -> Result<PublicKey, Status> {
    let keys: Vec<_> = keys.iter().map(|key| &key.0).collect();
    Ok(PublicKey::new(&Bls24PublicKey::aggregate(&keys)?))
  }

  /// Evaluates the polynomial with coefficients `keys`, constant term first,
  /// at `id`.
  ///
  /// # Errors
  ///
  /// Fails as [`Bls24PublicKey::derive_share`] does.
  pub(crate) fn derive_share(keys: &[&Self], id: &ShareId) -> Result<PublicKey, Status> {
    let keys: Vec<_> = keys.iter().map(|key| &key.0).collect();
    Ok(PublicKey::new(&Bls24PublicKey::derive_share(&keys, &id.to_pkc())?))
  }

  /// Verifies each item of a key, a digest and a signature, with one pairing
  /// check for all.
  ///
  /// Returns the status of each item, zero for one that verifies and the
  /// failure of a parser for a signature that does not parse.
  pub(crate) fn verify_batch_digests(
    keys: &[&Self],
    digests: &[[u8; 32]],
    sigs: &[Signature],
    rng: &mut impl CryptoRng,
  ) -> Vec<i32> {
    let keys: Vec<Result<Bls24PublicKey, Status>> = keys.iter().map(|key| Ok(key.0)).collect();
    Signature::verify_batch_parsed(&keys, digests, sigs, rng)
  }
}
