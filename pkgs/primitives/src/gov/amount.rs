//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Amounts of coins in governance payloads.

use crate::prelude::*;

use bitcoin_units::Amount;

/// Maximum length of an amount.
const MAX_AMOUNT_LEN: usize = 20;

/// Reads a number of coins. Returns `None` for anything but a plain decimal
/// that counts whole duffs within the money range.
pub(crate) fn parse_coins(text: &str) -> Option<Amount> {
  let is_number = |digits: &str| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
  let (whole, fraction) = match text.split_once('.') {
    Some((whole, fraction)) if is_number(fraction) => (whole, fraction.trim_end_matches('0')),
    Some(_) => return None,
    None => (text, ""),
  };
  let has_leading_zero = whole.len() > 1 && whole.starts_with('0');
  if text.len() > MAX_AMOUNT_LEN || !is_number(whole) || has_leading_zero || fraction.len() > 8 {
    return None;
  }
  let sat = format!("{whole}{fraction:0<8}").parse().ok()?;
  Amount::from_sat(sat).ok()
}

/// Writes a number of coins that [`parse_coins`] reads.
#[cfg(feature = "serde")]
pub(crate) fn format_coins(amount: Amount) -> String {
  let (sat, coin) = (amount.to_sat(), Amount::ONE_BTC.to_sat());
  let text = format!("{}.{:08}", sat / coin, sat % coin);
  text.trim_end_matches('0').trim_end_matches('.').into()
}

#[cfg(all(test, feature = "serde"))]
mod tests {
  use super::*;

  use dash_dev::Corpus;
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct AmountVector {
    amount: String,
    duffs: Option<u64>,
  }

  #[rstest]
  fn corpus_payment_amounts() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "payment_amounts");
    for v in corpus.vectors::<AmountVector>("payment_amounts") {
      let parsed = parse_coins(&v.amount);
      assert_eq!(parsed.map(Amount::to_sat), v.duffs, "{:?}", v.amount);
      if let Some(amount) = parsed {
        assert_eq!(parse_coins(&format_coins(amount)), parsed, "{:?}", v.amount);
      }
    }
  }
}
