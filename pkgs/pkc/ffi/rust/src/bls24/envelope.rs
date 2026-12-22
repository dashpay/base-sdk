//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Envelopes encrypted to BLS24-509 public keys.

use crate::bls24::public::PublicKey;
use crate::status::Status;

use dash_pkc::bls24::Bls24PublicKey;
use dash_pkc::dh::{Bls24EsEnvelope, Bls24EsMultiEnvelope, BLS24_MAX_MULTI_RECIPIENTS};

/// Bounds the ciphertexts of a multi-recipient envelope by their count, before
/// a list of that length is split or copied.
///
/// # Errors
///
/// Returns `IndexTooLarge` past [`BLS24_MAX_MULTI_RECIPIENTS`].
pub(crate) fn check_recipients(count: usize) -> Result<(), Status> {
  if count > BLS24_MAX_MULTI_RECIPIENTS {
    return Err(Status::IndexTooLarge);
  }
  Ok(())
}

/// Parses the ephemeral key `eph` and bounds `ciphertext` for an envelope,
/// before the ciphertext is copied.
///
/// # Errors
///
/// Returns the status of [`PublicKey::parse`] or of
/// [`Bls24EsEnvelope::check_len`].
pub(crate) fn check_envelope(eph: &PublicKey, ciphertext: &[u8]) -> Result<Bls24PublicKey, Status> {
  let eph = eph.parse()?;
  Bls24EsEnvelope::check_len(ciphertext.len())?;
  Ok(eph)
}

/// Builds the envelope of the ephemeral key `eph` and `ciphertext`.
///
/// # Errors
///
/// Returns the status of [`check_envelope`].
pub(crate) fn envelope(eph: &PublicKey, ciphertext: &[u8]) -> Result<Bls24EsEnvelope, Status> {
  let eph = check_envelope(eph, ciphertext)?;
  Ok(Bls24EsEnvelope::new(eph, ciphertext.to_vec())?)
}

/// Parses the ephemeral key `eph` and bounds one ciphertext per recipient for
/// an envelope, before the ciphertexts are copied.
///
/// # Errors
///
/// Returns the status of [`PublicKey::parse`] or of
/// [`Bls24EsMultiEnvelope::check_lens`].
pub(crate) fn check_multi_envelope(eph: &PublicKey, ciphertexts: &[&[u8]]) -> Result<Bls24PublicKey, Status> {
  let eph = eph.parse()?;
  Bls24EsMultiEnvelope::check_lens(ciphertexts.iter().map(|ciphertext| ciphertext.len()))?;
  Ok(eph)
}

/// Builds the envelope of the ephemeral key `eph` and one ciphertext per
/// recipient.
///
/// # Errors
///
/// Returns the status of [`check_multi_envelope`].
pub(crate) fn multi_envelope(eph: &PublicKey, ciphertexts: &[&[u8]]) -> Result<Bls24EsMultiEnvelope, Status> {
  let eph = check_multi_envelope(eph, ciphertexts)?;
  let ciphertexts = ciphertexts.iter().map(|ciphertext| ciphertext.to_vec()).collect();
  Ok(Bls24EsMultiEnvelope::new(eph, ciphertexts)?)
}
