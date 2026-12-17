//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Envelopes encrypted to BLS24-509 public keys.

use crate::bls24::public::PublicKey;
use crate::status::Status;

use dash_pkc::dh::{Bls24EsEnvelope, Bls24EsMultiEnvelope, BLS24_MAX_ENVELOPE_LEN, BLS24_MAX_MULTI_RECIPIENTS};

/// Builds the envelope of the ephemeral key `eph` and `ciphertext`.
///
/// # Errors
///
/// Fails as [`Bls24EsEnvelope::new`] does, or as the parser does.
pub(crate) fn envelope(eph: &PublicKey, ciphertext: &[u8]) -> Result<Bls24EsEnvelope, Status> {
  let eph = eph.parse()?;
  if ciphertext.len() > BLS24_MAX_ENVELOPE_LEN {
    return Err(Status::EnvelopeTooLarge);
  }
  Ok(Bls24EsEnvelope::new(eph, ciphertext.to_vec())?)
}

/// Builds the envelope of the ephemeral key `eph` and one ciphertext per
/// recipient.
///
/// # Errors
///
/// Fails as [`Bls24EsMultiEnvelope::new`] does, or as the parser does.
pub(crate) fn multi_envelope(eph: &PublicKey, ciphertexts: &[&[u8]]) -> Result<Bls24EsMultiEnvelope, Status> {
  let eph = eph.parse()?;
  if ciphertexts.len() > BLS24_MAX_MULTI_RECIPIENTS {
    return Err(Status::IndexTooLarge);
  }
  let mut len = 0usize;
  for ciphertext in ciphertexts {
    len = len.saturating_add(ciphertext.len());
  }
  if len > BLS24_MAX_ENVELOPE_LEN {
    return Err(Status::EnvelopeTooLarge);
  }
  let ciphertexts = ciphertexts.iter().map(|ciphertext| ciphertext.to_vec()).collect();
  Ok(Bls24EsMultiEnvelope::new(eph, ciphertexts)?)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::{envelope, multi_envelope};
  use crate::bls24::public::PublicKey;
  use crate::prelude::*;
  use crate::status::Status;

  use dash_pkc::bls24::Bls24SecretKey;
  use dash_pkc::dh::{BLS24_MAX_ENVELOPE_LEN, BLS24_MAX_MULTI_RECIPIENTS};
  use rstest::rstest;

  fn eph() -> PublicKey {
    PublicKey::new(&Bls24SecretKey::from_ikm(&[7; 32]).unwrap().public_key())
  }

  #[rstest]
  fn envelope_refuses_a_ciphertext_past_the_bound() {
    let ciphertext = vec![0; BLS24_MAX_ENVELOPE_LEN + 1];
    assert_eq!(envelope(&eph(), &ciphertext).err(), Some(Status::EnvelopeTooLarge));
  }

  #[rstest]
  #[case::more_than_the_recipient_bound(BLS24_MAX_MULTI_RECIPIENTS + 1, 0, Status::IndexTooLarge)]
  #[case::totalling_past_the_envelope_bound(2, BLS24_MAX_ENVELOPE_LEN / 2 + 1, Status::EnvelopeTooLarge)]
  fn multi_envelope_refuses(#[case] count: usize, #[case] len: usize, #[case] status: Status) {
    let ciphertext = vec![0; len];
    let ciphertexts = vec![ciphertext.as_slice(); count];
    assert_eq!(multi_envelope(&eph(), &ciphertexts).err(), Some(status));
  }
}
