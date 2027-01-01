//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Extension fields of a BLS24 curve.

use crate::field::{batch_invert_vartime, Element, Quadratic, QuadraticConfig, SignedField};
use crate::macros::impl_coefficient_ops;
use crate::params::{BaseField, Bls24Params, Twist};
use crate::prelude::*;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

use core::fmt::Debug;
use core::marker::PhantomData;
use core::ops::Mul;

/// `Fp2 = Fp[u] / (u^2 + 1)` over the base field of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp2Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp2Config<P> {
  type Base = P::Fp;

  fn mul_by_non_residue(a: P::Fp) -> P::Fp {
    -a
  }

  fn mul(a: Fp2<P>, b: Fp2<P>) -> Fp2<P> {
    Fp2::new(
      P::Fp::sum_of_products(&[(a.c0, b.c0)], &[(a.c1, b.c1)]),
      P::Fp::sum_of_products(&[(a.c0, b.c1), (a.c1, b.c0)], &[]),
    )
  }

  /// Returns `(c0 + c1) * (c0 - c1)` and `2 * c0 * c1`.
  fn square(a: Fp2<P>) -> Fp2<P> {
    Fp2::new((a.c0 + a.c1) * (a.c0 - a.c1), (a.c0 * a.c1).double())
  }

  /// The root by two powers in the base field.
  fn sqrt_vartime(a: &Fp2<P>) -> Option<Fp2<P>> {
    // `half` is `(c0 + s) / 2` for the root `s` of the norm. Its product with
    // `(c0 - s) / 2` is `-c1^2 / 4`, so one of the two is a square.
    let half = if bool::from(a.c1.is_zero()) {
      a.c0
    } else {
      (a.c0 + a.norm().sqrt_vartime()?).halve()
    };
    let inverse = half.inverse_sqrt_or_of_negative();
    let (x, y) = (inverse * half, (a.c1 * inverse).halve());
    // The inverse is `1 / x` for a square `half` and `-1 / x` else. The root
    // is `x + (c1 / (2 x)) u` for a square `half` and `c1 / (2 x) + x u` else.
    let root = if x.square() == half {
      Fp2::new(x, y)
    } else {
      Fp2::new(-y, x)
    };
    (root.square() == *a).then_some(root)
  }
}

/// The quadratic extension of the base field.
pub type Fp2<P> = Quadratic<Fp2Config<P>>;

/// A coefficient over the base field ahead of its reduction.
type Wide<P> = <<P as Bls24Params>::Fp as BaseField>::Wide;

impl<P: Bls24Params> Fp2<P> {
  /// Leaves in `real` and `imaginary` the sum of the products of the `pairs`
  /// ahead of its reduction, each by the method of Karatsuba. A factor is the
  /// sum of its `N` elements, for `M = 2 * N`.
  #[inline(always)]
  fn wide_sum_of_products<const K: usize, const N: usize, const M: usize>(
    real: &mut Wide<P>,
    imaginary: &mut Wide<P>,
    pairs: [([&Self; N], [&Self; N]); K],
  ) {
    const { assert!(M == 2 * N, "the cross product sums both coefficients") };
    const { assert!(K > 0, "a sum needs a product") };
    // The products of the first coefficients, of the second, and of the sums
    // of both.
    let products = |low: &mut Wide<P>, high: &mut Wide<P>, cross: &mut Wide<P>, (a, b): &([&Self; N], [&Self; N])| {
      P::Fp::wide_product(low, a.map(|element| &element.c0), b.map(|element| &element.c0));
      P::Fp::wide_product(high, a.map(|element| &element.c1), b.map(|element| &element.c1));
      P::Fp::wide_product::<M>(cross, Self::coefficients(*a), Self::coefficients(*b));
    };
    let Some((first, rest)) = pairs.split_first() else {
      return;
    };
    let mut high = Wide::<P>::default();
    products(real, &mut high, imaginary, first);
    for pair in rest {
      let mut terms = [(); 3].map(|()| Wide::<P>::default());
      let [low, second, cross] = &mut terms;
      products(low, second, cross, pair);
      *real += low;
      high += second;
      *imaginary += cross;
    }
    *imaginary -= real;
    *imaginary -= &high;
    *real -= &high;
  }

  /// Returns the `M = 2 * N` coefficients of the `elements`, those of `c0`
  /// first.
  #[inline(always)]
  fn coefficients<const N: usize, const M: usize>(elements: [&Self; N]) -> [&P::Fp; M] {
    core::array::from_fn(|index| {
      if index < N {
        &elements[index].c0
      } else {
        &elements[index - N].c1
      }
    })
  }
}

/// `Fp4 = Fp2[v] / (v^2 - (1 + u))` over `Fp2` of `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp4Config<P>(PhantomData<P>);

impl<P: Bls24Params> Fp4Config<P> {
  /// Returns the sum of the products of the `pairs`, two at most, reduced
  /// once for each coefficient. Of the 16 products of the base field that one
  /// takes term by term, the method of Karatsuba keeps nine.
  ///
  /// For elements below the modulus `p`, a product in `Fp2` has a real part
  /// within `p^2` of zero and an imaginary part from zero to `2 p^2`. Each
  /// coefficient of a product here sums at most three such parts, which lie
  /// within `5 p^2` of zero, and within `10 p^2` for two products.
  ///
  /// # References
  ///
  /// - Theorem 1, "Faster Explicit Formulas for Computing Pairings over Ordinary Curves", IACR ePrint 2010/526 <https://eprint.iacr.org/2010/526>
  fn karatsuba<const K: usize>(pairs: [(&Fp4<P>, &Fp4<P>); K]) -> Fp4<P> {
    const {
      assert!(
        5 * K <= P::Fp::WIDE_TERMS,
        "the sum keeps to the bound of its reduction"
      )
    };
    let [mut low, mut high, mut cross] = [(); 3].map(|()| [Wide::<P>::default(), Wide::<P>::default()]);
    let ([low0, low1], [high0, high1], [cross0, cross1]) = (&mut low, &mut high, &mut cross);
    Fp2::wide_sum_of_products::<K, 1, 2>(low0, low1, pairs.map(|(a, b)| ([&a.c0], [&b.c0])));
    Fp2::wide_sum_of_products::<K, 1, 2>(high0, high1, pairs.map(|(a, b)| ([&a.c1], [&b.c1])));
    Fp2::wide_sum_of_products::<K, 2, 4>(cross0, cross1, pairs.map(|(a, b)| ([&a.c0, &a.c1], [&b.c0, &b.c1])));
    // `low` takes `high`, and `cross` gives up that sum.
    *low0 += high0;
    *low1 += high1;
    *cross0 -= low0;
    *cross1 -= low1;
    // `(1 + u) * high` is `high` and `high[0] * u - high[1]`. The sum held
    // `high` and now holds that product.
    *low0 -= high1;
    *low1 += high0;
    Self::reduce([low0, low1, cross0, cross1])
  }

  /// Returns the element of the coefficients `wide`.
  #[inline(always)]
  fn reduce(wide: [&Wide<P>; 4]) -> Fp4<P> {
    Fp4::from_coefficients(wide.map(P::Fp::reduce))
  }
}

impl<P: Bls24Params> QuadraticConfig for Fp4Config<P> {
  type Base = Fp2<P>;

  /// Returns `a * (1 + u)`.
  fn mul_by_non_residue(a: Fp2<P>) -> Fp2<P> {
    Fp2::new(a.c0 - a.c1, a.c0 + a.c1)
  }

  fn mul(a: Fp4<P>, b: Fp4<P>) -> Fp4<P> {
    Self::karatsuba([(&a, &b)])
  }

  fn sum_of_two_products(a: Fp4<P>, b: Fp4<P>, c: Fp4<P>, d: Fp4<P>) -> Fp4<P> {
    Self::karatsuba([(&a, &b), (&c, &d)])
  }

  fn square(a: Fp4<P>) -> Fp4<P> {
    // `(c0 + c1) * (c0 + (1 + u) * c1)` holds `(2 + u) * c0 * c1` beside the
    // even part of the square.
    let shifted = Self::mul_by_non_residue(a.c1);
    let [mut product, mut cross] = [(); 2].map(|()| [Wide::<P>::default(), Wide::<P>::default()]);
    let ([product0, product1], [cross0, cross1]) = (&mut product, &mut cross);
    Fp2::wide_sum_of_products::<1, 1, 2>(product0, product1, [([&a.c0], [&a.c1])]);
    Fp2::wide_sum_of_products::<1, 2, 4>(cross0, cross1, [([&a.c0, &a.c1], [&a.c0, &shifted])]);
    // The even part is `cross - (2 + u) * product`.
    *cross0 -= product0;
    *cross0 -= product0;
    *cross0 += product1;
    *cross1 -= product1;
    *cross1 -= product1;
    *cross1 -= product0;
    let [even0, even1, half0, half1] = [cross0, cross1, product0, product1].map(|wide| P::Fp::reduce(wide));
    Fp4::from_coefficients([even0, even1, half0.double(), half1.double()])
  }
}

/// The quartic extension of the base field, the field of the twist.
pub type Fp4<P> = Quadratic<Fp4Config<P>>;

impl<P: Bls24Params> Fp4<P> {
  /// Returns `(c0 + c1 * u) + (c2 + c3 * u) * v`.
  pub(crate) const fn from_coefficients(c: [P::Fp; 4]) -> Self {
    Self::new(Fp2::new(c[0], c[1]), Fp2::new(c[2], c[3]))
  }

  /// Returns the product with an element of the base field.
  pub(crate) fn mul_by_fp(&self, factor: P::Fp) -> Self {
    Self::new(self.c0.mul_by_base(factor), self.c1.mul_by_base(factor))
  }

  /// Returns the sum with an element of the base field.
  pub(crate) fn add_fp(&self, term: P::Fp) -> Self {
    Self::new(Fp2::new(self.c0.c0 + term, self.c0.c1), self.c1)
  }

  /// Returns the product with `v`.
  pub(crate) fn mul_by_v(&self) -> Self {
    Self::new(Fp4Config::<P>::mul_by_non_residue(self.c1), self.c0)
  }

  /// Returns the power to `p` times `w^(k (p - 1))`, which takes the
  /// coefficient of `w^k` of an element of `Fp24` to that of its power to
  /// `p`. A `k` of zero gives the power to `p`.
  pub(crate) fn frobenius_at(&self, k: usize) -> Self {
    let [[f0, f1], [s0, s1]] = P::Fp::FROBENIUS[k];
    let first = self.c0.conjugate() * Fp2::new(f0, f1);
    let second = self.c1.conjugate() * Fp2::new(s0, s1);
    if k.is_multiple_of(2) {
      Self::new(first, second)
    } else {
      Self::new(second, first)
    }
  }
}

/// Returns `(low + high * y)^2` in `Fp4[y] / (y^2 - v)`.
fn fp8_square<P: Bls24Params>(low: Fp4<P>, high: Fp4<P>) -> (Fp4<P>, Fp4<P>) {
  let product = low * high;
  let c0 = (low + high) * (low + high.mul_by_v()) - product - product.mul_by_v();
  (c0, product.double())
}

/// Returns `3 * a + 2 * b`, by three sums.
fn triple_plus_double<F: Element>(a: F, b: F) -> F {
  (a + b).double() + a
}

/// Returns `3 * a - 2 * b`, by three sums.
fn triple_less_double<F: Element>(a: F, b: F) -> F {
  (a - b).double() + a
}

/// The element `c0 + c1 * s + c2 * s^2` of `Fp12 = Fp4[s] / (s^3 - v)`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp12<P: Bls24Params> {
  pub(crate) c0: Fp4<P>,
  pub(crate) c1: Fp4<P>,
  pub(crate) c2: Fp4<P>,
}

impl<P: Bls24Params> Fp12<P> {
  pub(crate) const fn new(c0: Fp4<P>, c1: Fp4<P>, c2: Fp4<P>) -> Self {
    Self { c0, c1, c2 }
  }

  /// Returns the product with `s`.
  pub(crate) fn mul_by_s(&self) -> Self {
    Self::new(self.c2.mul_by_v(), self.c0, self.c1)
  }

  /// Returns the product with `b0 + b1 * s`, each coefficient a sum of two
  /// products.
  pub(crate) fn mul_by_01(&self, b0: Fp4<P>, b1: Fp4<P>) -> Self {
    Self::new(
      Fp4::sum_of_two_products(self.c0, b0, self.c2.mul_by_v(), b1),
      Fp4::sum_of_two_products(self.c0, b1, self.c1, b0),
      Fp4::sum_of_two_products(self.c1, b1, self.c2, b0),
    )
  }

  /// Returns the norm to `Fp4` and the coefficients of the norm over the
  /// element, which its inverse scales.
  fn norm(&self) -> (Fp4<P>, [Fp4<P>; 3]) {
    let t0 = self.c0.square() - (self.c1 * self.c2).mul_by_v();
    let t1 = self.c2.square().mul_by_v() - self.c0 * self.c1;
    let t2 = self.c1.square() - self.c0 * self.c2;
    let norm = self.c0 * t0 + (self.c2 * t1 + self.c1 * t2).mul_by_v();
    (norm, [t0, t1, t2])
  }

  /// Returns the product with an element of `Fp4`.
  pub(crate) fn mul_by_fp4(&self, factor: Fp4<P>) -> Self {
    Self::new(self.c0 * factor, self.c1 * factor, self.c2 * factor)
  }

  /// Returns the product with an element of the base field.
  pub(crate) fn mul_by_fp(&self, factor: P::Fp) -> Self {
    Self::new(
      self.c0.mul_by_fp(factor),
      self.c1.mul_by_fp(factor),
      self.c2.mul_by_fp(factor),
    )
  }
}

impl_coefficient_ops!([P: Bls24Params] Fp12<P> { c0, c1, c2 });

impl<P: Bls24Params> Mul for Fp12<P> {
  type Output = Self;

  fn mul(self, rhs: Self) -> Self {
    let v0 = self.c0 * rhs.c0;
    let v1 = self.c1 * rhs.c1;
    let v2 = self.c2 * rhs.c2;
    let c0 = v0 + ((self.c1 + self.c2) * (rhs.c1 + rhs.c2) - v1 - v2).mul_by_v();
    let c1 = (self.c0 + self.c1) * (rhs.c0 + rhs.c1) - v0 - v1 + v2.mul_by_v();
    let c2 = (self.c0 + self.c2) * (rhs.c0 + rhs.c2) - v0 - v2 + v1;
    Self::new(c0, c1, c2)
  }
}

impl<P: Bls24Params> Element for Fp12<P> {
  const ZERO: Self = Self::new(Fp4::ZERO, Fp4::ZERO, Fp4::ZERO);
  const ONE: Self = Self::new(Fp4::ONE, Fp4::ZERO, Fp4::ZERO);

  fn invert(&self) -> CtOption<Self> {
    let (norm, [t0, t1, t2]) = self.norm();
    norm
      .invert()
      .map(|inverse| Self::new(t0 * inverse, t1 * inverse, t2 * inverse))
  }

  fn invert_vartime(&self) -> Option<Self> {
    let (norm, [t0, t1, t2]) = self.norm();
    norm
      .invert_vartime()
      .map(|inverse| Self::new(t0 * inverse, t1 * inverse, t2 * inverse))
  }
}

/// `Fp24 = Fp12[w] / (w^2 - s)` over `Fp12` of `P`, so `w^6 = v`. `c0` holds
/// the `Fp4` coefficients of even powers of `w`, `c1` those of odd powers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct Fp24Config<P>(PhantomData<P>);

impl<P: Bls24Params> QuadraticConfig for Fp24Config<P> {
  type Base = Fp12<P>;

  fn mul_by_non_residue(a: Fp12<P>) -> Fp12<P> {
    a.mul_by_s()
  }
}

/// The extension of degree 24, the field of the pairing.
pub type Fp24<P> = Quadratic<Fp24Config<P>>;

impl<P: Bls24Params> Fp24<P> {
  /// Returns the element whose coefficients of `w^0` to `w^5` are given.
  pub(crate) const fn from_coefficients(a: [Fp4<P>; 6]) -> Self {
    Self::new(Fp12::new(a[0], a[2], a[4]), Fp12::new(a[1], a[3], a[5]))
  }

  /// Returns the coefficients of `w^0` to `w^5`.
  pub fn coefficients(&self) -> [Fp4<P>; 6] {
    [self.c0.c0, self.c1.c0, self.c0.c1, self.c1.c1, self.c0.c2, self.c1.c2]
  }

  /// Returns the power to `p`.
  pub(crate) fn frobenius(&self) -> Self {
    let mut coefficients = self.coefficients();
    for (k, coefficient) in coefficients.iter_mut().enumerate() {
      *coefficient = coefficient.frobenius_at(k);
    }
    Self::from_coefficients(coefficients)
  }

  /// Returns the power to `p^k`.
  pub(crate) fn frobenius_k(&self, k: u32) -> Self {
    (0..k).fold(*self, |f, _| f.frobenius())
  }

  /// Returns the square of an element of the cyclotomic subgroup, by Granger
  /// and Scott.
  ///
  /// # References
  ///
  /// - Section 3.2, "Fq6 as a cubic over a quadratic extension", "Faster Squaring in the Cyclotomic Subgroup of Sixth Degree Extensions", IACR ePrint 2009/565 <https://eprint.iacr.org/2009/565>
  pub fn cyclotomic_square(&self) -> Self {
    let a = self.coefficients();
    let (t0, t1) = fp8_square(a[0], a[3]);
    let [a1, a2, a4, a5] = Self::compressed_square(self.compress());
    Self::from_coefficients([
      triple_less_double(t0, a[0]),
      a1,
      a2,
      triple_plus_double(t1, a[3]),
      a4,
      a5,
    ])
  }

  /// Returns the coefficients of `w`, `w^2`, `w^4` and `w^5`, which determine
  /// an element of the cyclotomic subgroup.
  pub(crate) fn compress(&self) -> [Fp4<P>; 4] {
    [self.c1.c0, self.c0.c1, self.c0.c2, self.c1.c2]
  }

  /// Returns the compressed square of a compressed element of the cyclotomic
  /// subgroup. The four coefficients of the square depend on those of the
  /// element alone, which spares a third of the square.
  ///
  /// # References
  ///
  /// - Theorem 3.2, "Squaring in Cyclotomic Subgroups", IACR ePrint 2010/542 <https://eprint.iacr.org/2010/542>
  pub(crate) fn compressed_square([a1, a2, a4, a5]: [Fp4<P>; 4]) -> [Fp4<P>; 4] {
    let (t2, t3) = fp8_square(a1, a4);
    let (t4, t5) = fp8_square(a2, a5);
    [
      triple_plus_double(t5.mul_by_v(), a1),
      triple_less_double(t2, a2),
      triple_less_double(t4, a4),
      triple_plus_double(t3, a5),
    ]
  }

  /// Returns the elements of the cyclotomic subgroup that `compressed` holds,
  /// with one inversion for all, in variable time.
  ///
  /// An element is `A + B w + C w^2` over `Fp4[y] / (y^2 - v)`, for `y = w^3`.
  /// The square of Granger and Scott takes `2 A B + y C^2` to
  /// `3 y C^2 + 2 conj(B)`, so `A` is `(y C^2 + conj(B)) / B`.
  ///
  /// # References
  ///
  /// - Section 3.2, "Fq6 as a cubic over a quadratic extension", "Faster Squaring in the Cyclotomic Subgroup of Sixth Degree Extensions", IACR ePrint 2009/565 <https://eprint.iacr.org/2009/565>
  pub(crate) fn decompress(compressed: &[[Fp4<P>; 4]]) -> Vec<Self> {
    let mut inverses: Vec<Fp4<P>> = compressed
      .iter()
      .map(|[a1, _, a4, _]| a1.square() - a4.square().mul_by_v())
      .collect();
    batch_invert_vartime(&mut inverses);
    compressed
      .iter()
      .zip(inverses)
      .map(|(&[a1, a2, a4, a5], inverse)| {
        let (t0, t1) = fp8_square(a2, a5);
        let (r0, r1) = (t1.mul_by_v() + a1, t0 - a4);
        let a0 = (r0 * a1 - (r1 * a4).mul_by_v()) * inverse;
        let a3 = (r1 * a1 - r0 * a4) * inverse;
        // `B` is zero for the element one alone.
        let a0 = Fp4::conditional_select(&a0, &Fp4::ONE, inverse.is_zero());
        Self::from_coefficients([a0, a1, a2, a3, a4, a5])
      })
      .collect()
  }

  /// Returns the product with the line of a point of the twist `P::TWIST`,
  /// `for_y + for_x w + constant w^3` of a D-type twist and
  /// `constant + for_x w^2 + for_y w^3` of an M-type.
  pub(crate) fn mul_by_line(&self, for_y: Fp4<P>, for_x: Fp4<P>, constant: Fp4<P>) -> Self {
    self.mul_by_terms(P::TWIST, |half| half.mul_by_fp4(for_y), for_y + for_x, for_x, constant)
  }

  /// Returns the product with a line of [`Self::mul_by_line`] whose first term
  /// `for_y` is an element of the base field.
  pub(crate) fn mul_by_monic_line(&self, for_y: P::Fp, for_x: Fp4<P>, constant: Fp4<P>) -> Self {
    self.mul_by_terms(
      P::TWIST,
      |half| half.mul_by_fp(for_y),
      for_x.add_fp(for_y),
      for_x,
      constant,
    )
  }

  /// Returns the product with a line of [`Self::mul_by_line`] on `twist`.
  /// `by_y` takes an element of `Fp12` to its product with the term `for_y`,
  /// and `for_xy` is the sum of `for_x` with that term.
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn mul_by_terms(
    &self,
    twist: Twist,
    by_y: impl Fn(&Fp12<P>) -> Fp12<P>,
    for_xy: Fp4<P>,
    for_x: Fp4<P>,
    constant: Fp4<P>,
  ) -> Self {
    let sum = self.c0 + self.c1;
    let (low, high, cross) = match twist {
      Twist::D => (
        by_y(&self.c0),
        self.c1.mul_by_01(for_x, constant),
        sum.mul_by_01(for_xy, constant),
      ),
      Twist::M => (
        self.c0.mul_by_01(constant, for_x),
        by_y(&self.c1).mul_by_s(),
        sum.mul_by_01(constant, for_xy),
      ),
    };
    Self::new(low + high.mul_by_s(), cross - low - high)
  }
}

#[cfg(all(test, feature = "p509"))]
mod tests {
  use super::*;
  use crate::tests::{be_words, modulus_be, per_curve, sample_fp, sample_fp24, sample_fp4};

  fn check_field<F: Element>(elements: &[F]) {
    let [a, b, c] = [elements[0], elements[1], elements[2]];
    assert_eq!((a * b) * c, a * (b * c));
    assert_eq!(a * b, b * a);
    assert_eq!(a * (b + c), a * b + a * c);
    assert_eq!(a * (b - c), a * b - a * c);
    assert_eq!(a.square(), a * a);
    assert_eq!(a.double(), a + a);
    assert_eq!(a * F::ONE, a);
    assert_eq!(a + -a, F::ZERO);
    assert_eq!(a * a.invert().unwrap(), F::ONE);
    assert!(bool::from(F::ZERO.invert().is_none()));
    assert!(bool::from(F::ZERO.is_zero()) && !bool::from(a.is_zero()));
    assert_ne!(F::ONE, F::ZERO);
    assert!(bool::from(a.ct_eq(&a)) && !bool::from(a.ct_eq(&(a + F::ONE))));
    assert_eq!(a.pow_vartime(&[5]), a.square().square() * a);
    assert_eq!(a.pow_vartime(&[0, 1]), (0..64).fold(a, |x, _| x.square()));
  }

  /// The extensions are fields that adjoin the roots the tower names.
  fn assert_tower_is_a_field<P: Bls24Params>() {
    let fp4 = sample_fp4::<P>(18);
    let fp2: Vec<Fp2<P>> = fp4.iter().map(|a| a.c0).collect();
    let fp12: Vec<Fp12<P>> = fp4.chunks(3).map(|c| Fp12::new(c[0], c[1], c[2])).collect();
    let fp24: Vec<Fp24<P>> = fp12.chunks(2).map(|c| Fp24::new(c[0], c[1])).collect();
    check_field(&sample_fp::<P>(3));
    check_field(&fp2);
    check_field(&fp4);
    check_field(&fp12);
    check_field(&fp24);

    let u = Fp2::<P>::new(P::Fp::ZERO, P::Fp::ONE);
    assert_eq!(u.square(), -Fp2::ONE);
    let v = Fp4::<P>::new(Fp2::ZERO, Fp2::ONE);
    assert_eq!(v.square(), Fp4::new(Fp2::ONE + u, Fp2::ZERO));
    assert_eq!(Fp4Config::<P>::mul_by_non_residue(u), (Fp2::ONE + u) * u);
    let s = Fp12::<P>::new(Fp4::ZERO, Fp4::ONE, Fp4::ZERO);
    assert_eq!(s * s * s, Fp12::new(v, Fp4::ZERO, Fp4::ZERO));
    let mut coefficients = [Fp4::ZERO; 6];
    coefficients[1] = Fp4::ONE;
    let w = Fp24::<P>::from_coefficients(coefficients);
    assert_eq!(w.square(), Fp24::new(s, Fp12::ZERO));
    for a in &fp24[..2] {
      assert_eq!(Fp24::from_coefficients(a.coefficients()), *a);
      assert_eq!(a.conjugate(), a.frobenius_k(12));
    }
  }

  per_curve!(tower_is_a_field, assert_tower_is_a_field);

  /// The Frobenius constants give the power to `p`.
  fn assert_frobenius_is_the_power_to_the_prime<P: Bls24Params>() {
    let p = be_words(&modulus_be::<P>());
    for a in sample_fp4::<P>(2) {
      assert_eq!(a.frobenius_at(0), a.pow_vartime(&p));
    }
    for a in sample_fp24::<P>(1) {
      assert_eq!(a.frobenius(), a.pow_vartime(&p));
      assert_eq!(a.frobenius_k(2), a.pow_vartime(&p).pow_vartime(&p));
    }
  }

  per_curve!(
    frobenius_is_the_power_to_the_prime,
    assert_frobenius_is_the_power_to_the_prime
  );

  /// The sparse products, the cyclotomic square and the Frobenius map agree
  /// with products of whole elements.
  fn assert_shortcuts_agree_with_products<P: Bls24Params>() {
    let zero = Fp4::<P>::ZERO;
    let fp4 = sample_fp4::<P>(3);
    let [a, b, c] = [fp4[0], fp4[1], fp4[2]];
    let fp24 = sample_fp24::<P>(4);
    for pair in fp24.chunks(2) {
      let (f, g) = (pair[0], pair[1]);
      // A curve takes one twist, so both are tested by name.
      let by_y = |half: &Fp12<P>| half.mul_by_fp4(a);
      let lines = [
        (Twist::D, [a, b, zero, c, zero, zero]),
        (Twist::M, [c, zero, b, a, zero, zero]),
      ];
      for (twist, line) in lines {
        let product = f * Fp24::from_coefficients(line);
        assert_eq!(f.mul_by_terms(twist, by_y, a + b, b, c), product);
        if twist == P::TWIST {
          assert_eq!(f.mul_by_line(a, b, c), product);
        }
      }
      let k = c.c1.c0;
      let lifted = Fp4::new(Fp2::new(k, P::Fp::ZERO), Fp2::ZERO);
      assert_eq!(f.mul_by_monic_line(k, b, c), f.mul_by_line(lifted, b, c));
      assert_eq!(f.c0.mul_by_fp4(a), f.c0 * Fp12::new(a, zero, zero));
      assert_eq!(Fp4::sum_of_two_products(a, b, c, g.c0.c0), a * b + c * g.c0.c0);
      assert_eq!(f.c0.mul_by_01(a, b), f.c0 * Fp12::new(a, b, zero));
      assert_eq!(f.c0.mul_by_s(), f.c0 * Fp12::new(zero, Fp4::ONE, zero));
      assert_eq!(a.mul_by_v(), a * Fp4::new(Fp2::ZERO, Fp2::ONE));
      let pairs = [
        (a.c0.c0, a.c0.c1),
        (a.c1.c0, a.c1.c1),
        (b.c0.c0, b.c0.c1),
        (b.c1.c0, b.c1.c1),
      ];
      let [first, second, third, fourth] = pairs.map(|(x, y)| x * y);
      assert_eq!(P::Fp::sum_of_products(&pairs, &[]), first + second + third + fourth);
      assert_eq!(
        P::Fp::sum_of_products(&[pairs[0], pairs[1]], &[pairs[2], pairs[3]]),
        first + second - third - fourth
      );
      let k = b.c0.c0;
      assert_eq!(a.mul_by_fp(k), a * Fp4::new(Fp2::new(k, P::Fp::ZERO), Fp2::ZERO));

      assert_eq!((f * g).frobenius(), f.frobenius() * g.frobenius());
      assert_eq!(f.frobenius_k(24), f);
      let unitary = f.conjugate() * f.invert().unwrap();
      let cyclotomic = unitary.frobenius_k(4) * unitary;
      assert_eq!(cyclotomic * cyclotomic.conjugate(), Fp24::ONE);
      assert_eq!(cyclotomic.cyclotomic_square(), cyclotomic.square());
      let squared = Fp24::compressed_square(cyclotomic.compress());
      assert_eq!(squared, cyclotomic.square().compress());
      assert_eq!(
        Fp24::decompress(&[cyclotomic.compress(), Fp24::<P>::ONE.compress(), squared]),
        [cyclotomic, Fp24::ONE, cyclotomic.square()]
      );
    }
  }

  per_curve!(shortcuts_agree_with_products, assert_shortcuts_agree_with_products);

  /// The products of `Fp4` agree with products of the base field taken term
  /// by term, for coefficients whose Montgomery form is zero or `p - 1`. The
  /// sums ahead of a reduction are linear in each form, so they peak there.
  fn assert_products_at_the_bounds<P: Bls24Params>() {
    let radix_bits = 8 * size_of::<P::Fp>();
    let radix = (0..radix_bits).fold(P::Fp::ONE, |power, _| power.double());
    let most = -radix.invert().unwrap();
    let corner = |bits: usize| {
      let coefficient = |i: usize| if bits >> i & 1 == 1 { most } else { P::Fp::ZERO };
      Fp4::<P>::from_coefficients(core::array::from_fn(coefficient))
    };
    let by_terms = |a: Fp4<P>, b: Fp4<P>| {
      let fp2 = |a: Fp2<P>, b: Fp2<P>| Fp2::<P>::new(a.c0 * b.c0 - a.c1 * b.c1, a.c0 * b.c1 + a.c1 * b.c0);
      let high = fp2(a.c1, b.c1);
      let shifted = Fp2::new(high.c0 - high.c1, high.c0 + high.c1);
      Fp4::new(fp2(a.c0, b.c0) + shifted, fp2(a.c0, b.c1) + fp2(a.c1, b.c0))
    };
    for bits in 0..256 {
      let (a, b) = (corner(bits % 16), corner(bits / 16));
      let product = by_terms(a, b);
      assert_eq!(a * b, product);
      assert_eq!(Fp4::sum_of_two_products(a, b, a, b), product.double());
      assert_eq!(Fp4::sum_of_two_products(a, b, b, a), product.double());
    }
    for bits in 0..16 {
      let a = corner(bits);
      assert_eq!(a.square(), by_terms(a, a));
    }

    let square = most * most;
    let [mut above, mut below, mut term] = [(); 3].map(|()| <P::Fp as BaseField>::Wide::default());
    P::Fp::wide_product(&mut term, [&most], [&most]);
    let mut sum = P::Fp::ZERO;
    for _ in 0..P::Fp::WIDE_TERMS {
      above += &term;
      below -= &term;
      sum = sum + square;
      assert_eq!(P::Fp::reduce(&above), sum);
      assert_eq!(P::Fp::reduce(&below), -sum);
    }
  }

  per_curve!(products_at_the_bounds, assert_products_at_the_bounds);
}
