//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to the shared BLS definitions.

pub(crate) mod batch;
pub(crate) mod id;
#[cfg(feature = "bls12")]
pub(crate) mod scheme;

use crate::prelude::*;
use crate::status::Status;

/// Parses every secret of a list.
///
/// # Errors
///
/// Returns the first error `parse` returns.
pub(crate) fn parse_secrets<T, U>(items: &[T], parse: impl Fn(&T) -> Result<U, Status>) -> Result<Vec<U>, Status> {
  // A list that grows leaves unerased copies of its secrets in freed memory,
  // so the whole list is allocated up front.
  let mut parsed = Vec::with_capacity(items.len());
  for item in items {
    parsed.push(parse(item)?);
  }
  Ok(parsed)
}
