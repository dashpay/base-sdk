//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Arithmetic of prime fields in portable code.

use super::wide::Wide;

use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams};
use crypto_bigint::{Choice, CtSelect, Limb, Uint};

pub(crate) fn add<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> ConstMontyForm<M, L> {
  a.add(b)
}

pub(crate) fn sub<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> ConstMontyForm<M, L> {
  a.sub(b)
}

pub(crate) fn neg<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> ConstMontyForm<M, L> {
  a.neg()
}

pub(crate) fn double<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> ConstMontyForm<M, L> {
  a.double()
}

pub(crate) fn mul<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> ConstMontyForm<M, L> {
  a.mul(b)
}

pub(crate) fn square<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> ConstMontyForm<M, L> {
  a.square()
}

/// Pairs that one sum of both signs holds.
const PAIRS: usize = 8;

/// Returns the sum of the products of the `plus` pairs, less the products of
/// the `minus` pairs. A product of a `minus` pair goes in by the negative of
/// its first factor, and sums past [`PAIRS`] reduce once per sign.
pub(crate) fn sum_of_products<M: ConstMontyParams<L>, const L: usize, const N: usize, const Q: usize>(
  plus: &[(ConstMontyForm<M, L>, ConstMontyForm<M, L>); N],
  minus: &[(ConstMontyForm<M, L>, ConstMontyForm<M, L>); Q],
) -> ConstMontyForm<M, L> {
  if Q == 0 {
    ConstMontyForm::lincomb(plus)
  } else if N + Q <= PAIRS {
    let mut pairs = [(ConstMontyForm::ZERO, ConstMontyForm::ZERO); PAIRS];
    pairs[..N].copy_from_slice(plus);
    for (pair, (a, b)) in pairs[N..].iter_mut().zip(minus) {
      *pair = (a.neg(), *b);
    }
    ConstMontyForm::lincomb(&pairs[..N + Q])
  } else {
    ConstMontyForm::lincomb(plus).sub(&ConstMontyForm::lincomb(minus))
  }
}

/// Adds `rhs` to `sum` modulo the range of a [`Wide`].
#[inline(always)]
pub(super) fn wide_add<const L: usize>(sum: &mut Wide<L>, rhs: &Wide<L>) {
  let ((low, high), (rhs_low, rhs_high)) = (sum.halves(), rhs.halves());
  let (low, carry) = low.carrying_add(&rhs_low, Limb::ZERO);
  sum.0 = [low.to_words(), high.carrying_add(&rhs_high, carry).0.to_words()];
}

/// Takes `rhs` from `difference` modulo the range of a [`Wide`].
#[inline(always)]
pub(super) fn wide_sub<const L: usize>(difference: &mut Wide<L>, rhs: &Wide<L>) {
  let ((low, high), (rhs_low, rhs_high)) = (difference.halves(), rhs.halves());
  let (low, borrow) = low.borrowing_sub(&rhs_low, Limb::ZERO);
  difference.0 = [low.to_words(), high.borrowing_sub(&rhs_high, borrow).0.to_words()];
}

/// Leaves in `out` the product of the sum of the forms of `a` with the sum of
/// the forms of `b`. Neither sum may pass the Montgomery radix.
#[inline(always)]
pub(crate) fn wide_product<M: ConstMontyParams<L>, const L: usize, const N: usize>(
  out: &mut Wide<L>,
  a: [&ConstMontyForm<M, L>; N],
  b: [&ConstMontyForm<M, L>; N],
) {
  let sum = |forms: [&ConstMontyForm<M, L>; N]| {
    forms
      .iter()
      .fold(Uint::<L>::ZERO, |sum, form| sum.wrapping_add(form.as_montgomery()))
  };
  let (a, b) = (sum(a), sum(b));
  let (a, b) = (a.as_limbs(), b.as_limbs());
  // The window holds the words of the sum that later rows still reach.
  let (mut low, mut window) = ([Limb::ZERO; L], [Limb::ZERO; L]);
  for i in 0..L {
    let mut carry;
    (low[i], carry) = a[i].carrying_mul_add(b[0], window[0], Limb::ZERO);
    for j in 1..L {
      (window[j - 1], carry) = a[i].carrying_mul_add(b[j], window[j], carry);
    }
    window[L - 1] = carry;
  }
  out.0 = [Uint::new(low).to_words(), Uint::new(window).to_words()];
}

/// Returns the form of `wide`, within the bound of [`super::wide_terms`].
///
/// # References
///
/// - Algorithm 14.32, "Handbook of Applied Cryptography" <https://cacr.uwaterloo.ca/hac/about/chap14.pdf>
#[inline(always)]
pub(crate) fn reduce<M: ConstMontyParams<L>, const L: usize>(wide: &Wide<L>) -> ConstMontyForm<M, L> {
  let modulus: &Uint<L> = M::PARAMS.modulus().as_ref();
  let (n, inverse) = (modulus.as_limbs(), M::PARAMS.mod_neg_inv());
  let (low, high) = wide.halves();
  let (mut window, high) = (low.to_limbs(), high.as_limbs());
  let negative = Choice::from_u8_lsb((high[L - 1].0 >> (Limb::BITS - 1)) as u8);
  let mut over = Limb::ZERO;
  for word in high {
    let q = window[0].wrapping_mul(inverse);
    let (_, mut carry) = q.carrying_mul_add(n[0], window[0], Limb::ZERO);
    for j in 1..L {
      (window[j - 1], carry) = q.carrying_mul_add(n[j], window[j], carry);
    }
    (window[L - 1], over) = word.carrying_add(carry, over);
  }
  // The last carry drops, and the offset of two's complement goes with it. A
  // sum below zero is then within one modulus of zero and takes the modulus,
  // which leaves less than two of it.
  let high = Uint::new(window).wrapping_add(&Uint::ZERO.ct_select(modulus, negative));
  let (less, borrow) = high.borrowing_sub(modulus, Limb::ZERO);
  ConstMontyForm::from_montgomery(less.ct_select(&high, Choice::from_u8_lsb((borrow.0 & 1) as u8)))
}

/// Returns `base^exponent`, in time that varies with the exponent alone.
pub(crate) fn pow_vartime<M: ConstMontyParams<L>, const L: usize>(
  base: &ConstMontyForm<M, L>,
  exponent: &Uint<L>,
) -> ConstMontyForm<M, L> {
  base.pow_vartime(exponent)
}
