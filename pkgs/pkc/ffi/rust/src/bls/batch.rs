//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Lists and statuses of a batch of a given curve.

use crate::prelude::*;
use crate::status::{code, Status};

use dash_pkc::bls::BlsError;

/// Converts the result of each item to its status, zero on success.
pub(crate) fn statuses(results: Vec<Result<(), BlsError>>) -> Vec<i32> {
  results
    .into_iter()
    .map(|result| code(result.map_err(Status::from)))
    .collect()
}
