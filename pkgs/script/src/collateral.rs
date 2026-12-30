//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Shared masternode collateral template script.

/// Script of a shared masternode collateral, `0x04 "DSHC" OP_DROP OP_TRUE`.
///
/// Anyone can spend it at the script layer. From v24, consensus allows it only
/// as the collateral of a shared registration, which only a dissolution spends.
pub const SHARED_COLLATERAL_SCRIPT: [u8; 7] = [0x04, b'D', b'S', b'H', b'C', 0x75, 0x51];

/// Whether `script` is exactly [`SHARED_COLLATERAL_SCRIPT`].
pub fn is_shared_collateral_script(script: &[u8]) -> bool {
  script == SHARED_COLLATERAL_SCRIPT
}

#[cfg(test)]
mod tests {
  use super::*;

  use hex_conservative::hex;
  use rstest::rstest;

  #[rstest]
  #[case::exact(&hex!("04445348437551"), true)]
  #[case::empty(&[], false)]
  #[case::truncated(&hex!("044453484375"), false)]
  #[case::extended(&hex!("0444534843755100"), false)]
  #[case::other_tag(&hex!("04445348447551"), false)]
  fn matches_exactly(#[case] script: &[u8], #[case] expected: bool) {
    assert_eq!(is_shared_collateral_script(script), expected);
  }
}
