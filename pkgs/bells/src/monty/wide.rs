//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Sums of products ahead of their reduction.

use crypto_bigint::modular::ConstMontyParams;
use crypto_bigint::{Limb, Uint};

use core::ops::{Add, Sub};

/// A signed sum of products ahead of its reduction, in two's complement over
/// the low and the high words.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Wide<const L: usize>(pub(super) Uint<L>, pub(super) Uint<L>);

impl<const L: usize> Add for Wide<L> {
  type Output = Self;

  #[inline(always)]
  fn add(self, rhs: Self) -> Self {
    let (low, carry) = self.0.carrying_add(&rhs.0, Limb::ZERO);
    Self(low, self.1.carrying_add(&rhs.1, carry).0)
  }
}

impl<const L: usize> Sub for Wide<L> {
  type Output = Self;

  #[inline(always)]
  fn sub(self, rhs: Self) -> Self {
    let (low, borrow) = self.0.borrowing_sub(&rhs.0, Limb::ZERO);
    Self(low, self.1.borrowing_sub(&rhs.1, borrow).0)
  }
}

/// Returns how many squares of the modulus bound a [`Wide`] that
/// [`super::reduce`] takes, above or below zero.
pub(crate) const fn wide_terms<M: ConstMontyParams<L>, const L: usize>() -> usize {
  Uint::<L>::MAX
    .wrapping_div_vartime(M::PARAMS.modulus().as_nz_ref())
    .as_words()[0] as usize
}
