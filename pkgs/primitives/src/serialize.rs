//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Reusable serde helpers for `#[serde(with = "...")]`.

/// Serializes [`Amount`](bitcoin_units::Amount) as a number of coins in JSON.
///
/// The digits are read and written exactly, which needs the serializer and
/// deserializer of `serde_json`. A `serde_json::Value` writes small amounts
/// with an exponent, which does not deserialize.
pub mod amount {
  use crate::gov::amount::{format_coins, parse_coins};
  use crate::prelude::*;

  use bitcoin_units::Amount;
  use serde::{de, ser, Deserialize, Serialize};
  use serde_json::value::RawValue;

  /// Serializes as coins.
  ///
  /// # Errors
  ///
  /// Returns the errors of the serializer.
  pub fn serialize<S: serde::Serializer>(val: &Amount, serializer: S) -> Result<S::Ok, S::Error> {
    let coins = RawValue::from_string(format_coins(*val)).map_err(ser::Error::custom)?;
    coins.serialize(serializer)
  }

  /// Deserializes from coins.
  ///
  /// # Errors
  ///
  /// Fails for anything but a plain decimal that counts whole duffs within the
  /// money range.
  pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Amount, D::Error> {
    let coins = Box::<RawValue>::deserialize(deserializer)?;
    parse_coins(coins.get()).ok_or_else(|| de::Error::custom("invalid number of coins"))
  }
}
