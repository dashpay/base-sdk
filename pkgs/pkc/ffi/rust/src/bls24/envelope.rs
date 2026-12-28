//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Envelopes encrypted to BLS24-509 public keys.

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

/// Builds the envelope of the ephemeral key `eph` and `ciphertext`, bounded
/// before it is copied.
///
/// # Errors
///
/// Returns the status of [`Bls24EsEnvelope::check_len`].
pub(crate) fn envelope(eph: &Bls24PublicKey, ciphertext: &[u8]) -> Result<Bls24EsEnvelope, Status> {
  Bls24EsEnvelope::check_len(ciphertext.len())?;
  Ok(Bls24EsEnvelope::new(*eph, ciphertext.to_vec())?)
}

/// Builds the envelope of the ephemeral key `eph` and one ciphertext per
/// recipient, bounded before they are copied.
///
/// # Errors
///
/// Returns the status of [`Bls24EsMultiEnvelope::check_lens`].
pub(crate) fn multi_envelope(eph: &Bls24PublicKey, ciphertexts: &[&[u8]]) -> Result<Bls24EsMultiEnvelope, Status> {
  Bls24EsMultiEnvelope::check_lens(ciphertexts.iter().map(|ciphertext| ciphertext.len()))?;
  let ciphertexts = ciphertexts.iter().map(|ciphertext| ciphertext.to_vec()).collect();
  Ok(Bls24EsMultiEnvelope::new(*eph, ciphertexts)?)
}
