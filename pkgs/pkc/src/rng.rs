//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Random sources.

use dash_types::qtypestr;
#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use rand_core::{Infallible, Rng, SeedableRng, TryCryptoRng, TryRng};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

/// Draws from the keystream of ChaCha20 under a seed. Every draw succeeds.
///
/// A process that forks must seed its child afresh, or both draw one stream.
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub struct RngChaCha20(chacha20::ChaCha20Rng);

impl Debug for RngChaCha20 {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

/// A seed must come from a cryptographic source, stay secret and serve once.
/// [`seed_from_u64`](SeedableRng::seed_from_u64) spans 64 bits at most, which
/// is too few for keys.
impl SeedableRng for RngChaCha20 {
  type Seed = [u8; 32];

  fn from_seed(mut seed: Self::Seed) -> Self {
    let expanded = chacha20::ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    Self(expanded)
  }

  fn from_rng<R: Rng + ?Sized>(rng: &mut R) -> Self {
    let Ok(expanded) = Self::try_from_rng(rng);
    expanded
  }

  fn try_from_rng<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
    let mut seed = Zeroizing::new(Self::Seed::default());
    rng.try_fill_bytes(&mut *seed)?;
    Ok(Self::from_seed(*seed))
  }
}

impl TryRng for RngChaCha20 {
  type Error = Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Infallible> {
    self.0.try_next_u32()
  }

  fn try_next_u64(&mut self) -> Result<u64, Infallible> {
    self.0.try_next_u64()
  }

  fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
    self.0.try_fill_bytes(dst)
  }
}

impl TryCryptoRng for RngChaCha20 {}

impl ZeroizeOnDrop for RngChaCha20 {}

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
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::prelude::*;

  use dash_dev::{arr_from_hex, Corpus};
  use rand_core::UnwrapErr;
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct KeystreamVector {
    seed: String,
    keystream: String,
  }

  /// A seed expands to the published keystream, whichever way it arrives.
  #[rstest]
  fn chacha20_draws_its_keystream() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "chacha20_keystream");
    for v in corpus.vectors::<KeystreamVector>("from_seed") {
      let seed: [u8; 32] = arr_from_hex(&v.seed);
      let expected: [u8; 320] = arr_from_hex(&v.keystream);
      for mut rng in [
        RngChaCha20::from_seed(seed),
        RngChaCha20::from_rng(&mut UnwrapErr(RngPattern::new(&seed))),
        RngChaCha20::try_from_rng(&mut RngPattern::new(&seed)).unwrap(),
      ] {
        let mut stream = [0u8; 320];
        rng.fill_bytes(&mut stream);
        assert_eq!(stream, expected);
      }
    }
  }

  #[rstest]
  fn chacha20_reports_a_seed_that_fails_to_draw() {
    let refused = RngChaCha20::try_from_rng(&mut RngPattern::new(&[0; 31]));
    assert_eq!(refused.err(), Some(RngError::Exhausted));
  }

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
