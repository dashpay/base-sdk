//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Verification of many secret key shares at once.

use crate::bls::batch::{by_dealer, statuses};
use crate::bls::id::ShareId;
use crate::bls::scheme::PkcBasic;
use crate::prelude::*;
use crate::status::Status;

use dash_pkc::bls12::{Bls12PublicKey, Bls12SecretKey};
use rand_core::TryCryptoRng;

/// Verifies the secret key shares that many dealers made for `id`. `master_pks`
/// lists the master public keys dealer by dealer, and `lens` holds the number
/// of keys of each dealer.
///
/// Returns the status of each share, zero for a valid share.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `lens` counts more keys than `master_pks`
/// holds, `ZeroScalar` when `id` reduces to zero, or `EntropyUnavailable` when
/// `rng` fails.
pub(crate) fn verify_batch_shares(
  id: &ShareId,
  master_pks: &[Bls12PublicKey<PkcBasic>],
  lens: &[usize],
  shares: &[Bls12SecretKey<PkcBasic>],
  rng: &mut impl TryCryptoRng,
) -> Result<Vec<i32>, Status> {
  let results = Bls12PublicKey::verify_batch_shares(&id.to_pkc(), &by_dealer(master_pks, lens, shares)?, rng)?;
  Ok(statuses(results))
}
