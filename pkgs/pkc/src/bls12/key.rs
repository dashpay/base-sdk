//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! BLS12-381 behind the traits over any `BlsCurve`.

use super::curve_consts::MODULUS;
use super::{Bls12PublicKey, Bls12SecretKey, Bls12SigShare, Bls12Signature};
use crate::bls::{impl_key, BlsScIetf};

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
