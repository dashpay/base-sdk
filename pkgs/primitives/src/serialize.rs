//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Reusable serde helpers for `#[serde(with = "...")]`.

/// Serializes [`Amount`](bitcoin_units::Amount) as a number of coins.
///
/// The network pays a proposal only for a plain decimal that counts whole
/// duffs. Any other number is refused in both directions.
///
/// Numbers come as floats, which hold 17 digits at most. One with more digits
/// is read as the amount closest to it. The network keeps such a proposal as
/// valid, but does not pay it.
pub mod amount {
  use crate::prelude::*;

  use bitcoin_units::Amount;

  /// The least amount that floats are written for without an exponent.
  const MIN_FRACTION: u64 = 1000;

  /// Serializes as coins, an integer when the amount is whole.
  ///
  /// # Errors
  ///
  /// Fails below 1000 duffs, where JSON writers turn to scientific notation.
  pub fn serialize<S: serde::Serializer>(val: &Amount, serializer: S) -> Result<S::Ok, S::Error> {
    let (sat, coin) = (val.to_sat(), Amount::ONE_BTC.to_sat());
    if sat % coin == 0 {
      serializer.serialize_u64(sat / coin)
    } else if sat < MIN_FRACTION {
      Err(serde::ser::Error::custom("amount is too small for a plain decimal"))
    } else {
      serializer.serialize_f64(sat as f64 / coin as f64)
    }
  }

  /// Deserializes from coins.
  ///
  /// # Errors
  ///
  /// Fails for anything but a number of whole duffs within the money range.
  pub fn deserialize<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Amount, D::Error> {
    struct Visitor;

    impl serde::de::Visitor<'_> for Visitor {
      type Value = Amount;

      fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a number of coins")
      }

      fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Amount, E> {
        let sat = v.checked_mul(Amount::ONE_BTC.to_sat());
        let sat = sat.ok_or_else(|| E::custom("amount overflow"))?;
        Amount::from_sat(sat).map_err(E::custom)
      }

      fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Amount, E> {
        self.visit_u64(v.try_into().map_err(|_| E::custom("negative amount"))?)
      }

      fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Amount, E> {
        if !v.is_finite() || v < 0.0 {
          return Err(E::custom("invalid amount"));
        }
        let sat = round(v * Amount::ONE_BTC.to_sat() as f64);
        if sat > u64::MAX as f64 {
          return Err(E::custom("amount overflow"));
        }
        if sat / Amount::ONE_BTC.to_sat() as f64 != v {
          return Err(E::custom("amount has a part of a duff"));
        }
        Amount::from_sat(sat as u64).map_err(E::custom)
      }
    }

    deserializer.deserialize_any(Visitor)
  }
}
