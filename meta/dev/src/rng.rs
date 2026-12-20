//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Deterministic random number generators for tests.

use rand_core::{TryCryptoRng, TryRng};

use core::convert::Infallible;
use core::error::Error;
use core::fmt::{Display, Formatter, Result as FmtResult};

/// Fills every byte with a fixed constant, for tests that pin a value
/// derived from randomness.
///
/// References
///
/// - "Random Number" <https://xkcd.com/221/>
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct RngXkcd221;

impl TryRng for RngXkcd221 {
  type Error = Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Infallible> {
    Ok(u32::from_le_bytes([4; 4]))
  }

  fn try_next_u64(&mut self) -> Result<u64, Infallible> {
    Ok(u64::from_le_bytes([4; 8]))
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
    dst.fill(4);
    Ok(())
  }
}

impl TryCryptoRng for RngXkcd221 {}

/// A SplitMix64 stream from a seed, for property tests that need varied
/// draws which reproduce from run to run.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RngSeeded(pub u64);

impl TryRng for RngSeeded {
  type Error = Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.try_next_u64().map(|value| value as u32)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    Ok(z ^ (z >> 31))
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    for chunk in dst.chunks_mut(8) {
      let word = self.try_next_u64()?.to_le_bytes();
      chunk.copy_from_slice(&word[..chunk.len()]);
    }
    Ok(())
  }
}

impl TryCryptoRng for RngSeeded {}

/// Fills zeros on the first `fill_bytes`, then draws from the inner RNG. It
/// tests that sampling draws again after a zero.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RngZeroOnce<R>(bool, R);

impl<R> RngZeroOnce<R> {
  /// Wraps `inner`, whose stream follows the first fill of zeros.
  pub fn new(inner: R) -> Self {
    Self(false, inner)
  }
}

impl<R: TryRng<Error = Infallible>> TryRng for RngZeroOnce<R> {
  type Error = Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.1.try_next_u32()
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    self.1.try_next_u64()
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    if core::mem::replace(&mut self.0, true) {
      self.1.try_fill_bytes(dst)
    } else {
      dst.fill(0);
      Ok(())
    }
  }
}

impl<R: TryCryptoRng<Error = Infallible>> TryCryptoRng for RngZeroOnce<R> {}

/// Draws from the inner RNG until `left` draws are spent, then fails. It
/// tests that a failed draw reaches the caller.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RngFailAfter<R> {
  left: usize,
  inner: R,
}

impl<R> RngFailAfter<R> {
  /// Wraps `inner`, whose stream ends after `left` draws.
  pub fn new(left: usize, inner: R) -> Self {
    Self { left, inner }
  }
}

impl<R: TryRng<Error = Infallible>> RngFailAfter<R> {
  fn draw<T>(&mut self, draw: impl FnOnce(&mut R) -> Result<T, Infallible>) -> Result<T, FailedDraw> {
    self.left = self.left.checked_sub(1).ok_or(FailedDraw)?;
    let Ok(drawn) = draw(&mut self.inner);
    Ok(drawn)
  }
}

impl<R: TryRng<Error = Infallible>> TryRng for RngFailAfter<R> {
  type Error = FailedDraw;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    self.draw(R::try_next_u32)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    self.draw(R::try_next_u64)
  }

  /// Writes over half of `dst` before it fails, as a source may.
  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
    if self.left == 0 {
      dst.split_at_mut(dst.len() / 2).0.fill(0xff);
    }
    self.draw(|inner| inner.try_fill_bytes(dst))
  }
}

impl<R: TryCryptoRng<Error = Infallible>> TryCryptoRng for RngFailAfter<R> {}

/// The error of a draw that [`RngFailAfter`] refuses.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FailedDraw;

impl Display for FailedDraw {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    f.write_str("draw refused")
  }
}

impl Error for FailedDraw {}
