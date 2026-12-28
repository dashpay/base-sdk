//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Decoded points that C holds by pointer.

use dash_pkc::bls24::{Bls24PublicKey, Bls24Signature, BLS24_PK_LEN, BLS24_SIG_LEN};

use core::hash::{Hash, Hasher};
use std::sync::OnceLock;

/// A public key behind a `dashpkc_bls24_pk`.
pub type Bls24PkHandle = Bls24Handle<Bls24PublicKey, BLS24_PK_LEN>;

/// A signature behind a `dashpkc_bls24_sig`.
pub type Bls24SigHandle = Bls24Handle<Bls24Signature, BLS24_SIG_LEN>;

/// A point that passed every check, and its encoding once it is needed.
#[derive(Clone, Debug)]
pub struct Bls24Handle<T, const N: usize> {
  point: T,
  bytes: OnceLock<[u8; N]>,
}

impl<T, const N: usize> Bls24Handle<T, N> {
  /// Holds a point that `bytes` decoded to.
  pub(crate) fn decoded(point: T, bytes: [u8; N]) -> Self {
    // A point has one encoding, so these bytes are the ones it encodes to.
    Self {
      point,
      bytes: OnceLock::from(bytes),
    }
  }

  pub(crate) fn as_point(&self) -> &T {
    &self.point
  }

  /// Borrows the encoding, which `encode` makes the first time.
  pub(crate) fn as_bytes(&self, encode: impl FnOnce(&T) -> [u8; N]) -> &[u8; N] {
    self.bytes.get_or_init(|| encode(&self.point))
  }
}

// Whether a point was encoded yet leaves its value as it is.
impl<T: PartialEq, const N: usize> PartialEq for Bls24Handle<T, N> {
  fn eq(&self, other: &Self) -> bool {
    self.point == other.point
  }
}

impl<T: Eq, const N: usize> Eq for Bls24Handle<T, N> {}

impl<T: Hash, const N: usize> Hash for Bls24Handle<T, N> {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.point.hash(state);
  }
}

impl<T, const N: usize> From<T> for Bls24Handle<T, N> {
  fn from(point: T) -> Self {
    Self {
      point,
      bytes: OnceLock::new(),
    }
  }
}
