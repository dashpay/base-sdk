//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS24-509 behind the traits over any `BlsCurve`.

use super::{Bls24PublicKey, Bls24SecretKey, Bls24SigShare, Bls24Signature};
use crate::bls::{impl_key, BlsError};

use bells::p509::B24509Scalar;
use ff::PrimeField;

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
