//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Sums of products ahead of their reduction.

use super::portable;

use crypto_bigint::modular::ConstMontyParams;
use crypto_bigint::{Uint, Word};

use core::ops::{AddAssign, SubAssign};

/// A signed sum of products ahead of its reduction, in two's complement over
/// the low and the high words. Sums and differences take the place of their
/// first term, as a copy of one would hold up the loads that follow it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Wide<const L: usize>(pub(super) [[Word; L]; 2]);

impl<const L: usize> Wide<L> {
  /// Returns the low and the high words.
  #[inline(always)]
  pub(super) fn halves(&self) -> (Uint<L>, Uint<L>) {
    (Uint::from_words(self.0[0]), Uint::from_words(self.0[1]))
  }
}

impl<const L: usize> Default for Wide<L> {
  #[inline(always)]
  fn default() -> Self {
    Self([[0; L]; 2])
  }
}

impl<const L: usize> AddAssign<&Self> for Wide<L> {
  #[inline(always)]
  fn add_assign(&mut self, rhs: &Self) {
    portable::wide_add(self, rhs);
  }
}

impl<const L: usize> SubAssign<&Self> for Wide<L> {
  #[inline(always)]
  fn sub_assign(&mut self, rhs: &Self) {
    portable::wide_sub(self, rhs);
  }
}

/// Returns how many squares of the modulus bound a [`Wide`] that
/// [`super::reduce`] takes, above or below zero.
pub(crate) const fn wide_terms<M: ConstMontyParams<L>, const L: usize>() -> usize {
  Uint::<L>::MAX
    .wrapping_div_vartime(M::PARAMS.modulus().as_nz_ref())
    .as_words()[0] as usize
}
