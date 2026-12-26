//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Random sources.

use dash_types::qtypestr;
#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use rand_core::{TryCryptoRng, TryRng};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// Errors produced by random sources.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error)]
pub enum RngError {
  /// draw is longer than the bytes left to hand out
  #[error("draw is longer than the bytes left to hand out")]
  Exhausted,
  /// random source failed
  #[error("random source failed")]
  Unavailable,
}

/// Draws from the operating system, or from the processor in a build that
/// selects one of the hardware backends of `getrandom`.
///
/// Unix, Windows and WASI provide it. Other targets need a custom backend of
/// `getrandom`.
#[cfg(all(
  feature = "std",
  any(unix, windows, target_os = "wasi", getrandom_backend = "custom")
))]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct RngOs;

#[cfg(all(
  feature = "std",
  any(unix, windows, target_os = "wasi", getrandom_backend = "custom")
))]
impl TryRng for RngOs {
  type Error = RngError;

  fn try_next_u32(&mut self) -> Result<u32, RngError> {
    getrandom::SysRng.try_next_u32().map_err(|_| RngError::Unavailable)
  }

  fn try_next_u64(&mut self) -> Result<u64, RngError> {
    getrandom::SysRng.try_next_u64().map_err(|_| RngError::Unavailable)
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
    getrandom::SysRng.try_fill_bytes(dst).map_err(|_| RngError::Unavailable)
  }
}

#[cfg(all(
  feature = "std",
  any(unix, windows, target_os = "wasi", getrandom_backend = "custom")
))]
impl TryCryptoRng for RngOs {}

/// Draws from bytes supplied by the caller, in order and without reuse.
///
/// Anyone who knows the bytes can derive the secrets drawn from them. Supply
/// fresh bytes from a cryptographic source for each operation and keep them
/// secret.
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct RngPattern<'a>(&'a [u8]);

impl<'a> RngPattern<'a> {
  /// Hands out `bytes`.
  pub fn new(bytes: &'a [u8]) -> Self {
    Self(bytes)
  }
}

impl Debug for RngPattern<'_> {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

impl TryRng for RngPattern<'_> {
  type Error = RngError;

  fn try_next_u32(&mut self) -> Result<u32, RngError> {
    let mut bytes = [0u8; 4];
    self.try_fill_bytes(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
  }

  fn try_next_u64(&mut self) -> Result<u64, RngError> {
    let mut bytes = [0u8; 8];
    self.try_fill_bytes(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
  }

  /// Fills `dst`, or leaves it and the pattern as they were.
  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), RngError> {
    let (head, rest) = self.0.split_at_checked(dst.len()).ok_or(RngError::Exhausted)?;
    dst.copy_from_slice(head);
    self.0 = rest;
    Ok(())
  }
}

impl TryCryptoRng for RngPattern<'_> {}

#[cfg(test)]
mod tests {
  use super::*;

  use rstest::rstest;

  /// Draws of any size continue where the last one ended, and a draw past the
  /// end takes nothing.
  #[rstest]
  fn pattern_hands_out_each_byte_once() {
    let bytes: [u8; 20] = core::array::from_fn(|index| index as u8);
    let mut rng = RngPattern::new(&bytes);
    let mut drawn = [0xffu8; 7];
    assert_eq!(rng.try_fill_bytes(&mut drawn), Ok(()));
    assert_eq!(drawn, [0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(rng.try_next_u32(), Ok(u32::from_le_bytes([7, 8, 9, 10])));
    assert_eq!(
      rng.try_next_u64(),
      Ok(u64::from_le_bytes([11, 12, 13, 14, 15, 16, 17, 18]))
    );
    assert_eq!(rng.try_fill_bytes(&mut drawn), Err(RngError::Exhausted));
    assert_eq!(drawn, [0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(rng.try_fill_bytes(&mut drawn[..1]), Ok(()));
    assert_eq!(drawn[0], 19);
    assert_eq!(rng.try_next_u32(), Err(RngError::Exhausted));
  }
}
