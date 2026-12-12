//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Projective points of `y^2 = x^3 + b` and their group law.

use crate::error::Error;
use crate::field::{Element, SignedField};
use crate::macros::impl_coefficient_ops;
use crate::params::{naf, Repr, ScalarField};
use crate::prelude::*;

use crypto_bigint::U256;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

use core::fmt::Debug;

/// A curve `y^2 = x^3 + b` and the scalars that multiply its points.
pub trait CurveSpec: 'static + Copy + Debug + Default + Eq + core::hash::Hash + Send + Sync {
  /// The field of the coordinates.
  type Base: SignedField;

  /// The field of the scalars, of order `r`.
  type Scalar: ScalarField;

  /// The compressed encoding of a point.
  type Repr: Repr;

  /// The operations on the points.
  type Ops: PointOps<Self>;

  /// `b` of the curve.
  const B: Self::Base;

  /// The generator of the group of order `r`.
  const GENERATOR: Projective<Self>;

  /// Returns `3 b a`.
  fn mul_by_3b(a: Self::Base) -> Self::Base;

  /// Whether a point of the curve is in the group of order `r`. Its input is
  /// public.
  fn is_torsion_free(point: &Projective<Self>) -> bool;

  /// Returns `[|x0|^i] point` for `i` from 0 to 3, for a point of the group.
  fn seed_multiples(point: &Projective<Self>) -> [Projective<Self>; 4];

  /// Returns `[x0^4] point` by a map of the curve, for a point of the group.
  fn mul_by_seed_fourth(point: &Projective<Self>) -> Projective<Self>;

  /// The digits in base `|x0|` of a term of a sum of products. A term takes
  /// one digit where [`Self::seed_multiples`] is a map of the curve, else
  /// the four that [`Self::mul_by_seed_fourth`] spans.
  const TERM_DIGITS: usize;
}

/// Returns the non-adjacent form of width 4 of `value`, least significant
/// digit first. A digit is zero or odd and below 8 in magnitude.
fn wnaf(mut value: U256) -> Vec<i8> {
  let mut digits = Vec::new();
  while value != U256::ZERO {
    let low = (value.as_limbs()[0].0 & 15) as i8;
    let digit = match low {
      _ if low & 1 == 0 => 0,
      9.. => low - 16,
      _ => low,
    };
    let magnitude = U256::from_u8(digit.unsigned_abs());
    value = if digit < 0 {
      value.wrapping_add(&magnitude)
    } else {
      value.wrapping_sub(&magnitude)
    };
    digits.push(digit);
    value = value.shr_vartime(1);
  }
  digits
}

/// The arithmetic and encoding of the points of `C`.
pub trait PointOps<C: CurveSpec> {
  /// Returns the sum of two points.
  fn add(lhs: &Projective<C>, rhs: &Projective<C>) -> Projective<C>;

  /// Returns twice the point.
  fn double(point: &Projective<C>) -> Projective<C>;

  /// Returns the point times a scalar that may be secret, in constant time.
  fn times(point: &Projective<C>, scalar: &C::Scalar) -> Projective<C>;

  /// Returns the point times a public scalar, in variable time.
  fn times_vartime(point: &Projective<C>, scalar: &C::Scalar) -> Projective<C>;

  /// Returns the sum of the products of the pairs of points and public
  /// scalars, in variable time.
  fn msm_vartime<'a>(pairs: impl Iterator<Item = (Projective<C>, &'a C::Scalar)>) -> Projective<C>;

  /// Reads a compressed point of the group or the point at infinity.
  ///
  /// # Errors
  ///
  /// Returns the errors of `encoding::decode`.
  fn decode(bytes: &C::Repr) -> Result<Projective<C>, Error>;

  /// Writes the point, compressed.
  fn encode(point: &Projective<C>) -> C::Repr;
}

/// The point `(x / z, y / z)`, or the point at infinity when `z` is zero.
#[derive(Clone, Copy, Debug)]
pub struct Projective<C: CurveSpec> {
  pub(crate) x: C::Base,
  pub(crate) y: C::Base,
  pub(crate) z: C::Base,
}

/// Coordinates of a point other than the point at infinity.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Affine<F> {
  pub(crate) x: F,
  pub(crate) y: F,
}

impl<C: CurveSpec> Projective<C> {
  pub(crate) const IDENTITY: Self = Self {
    x: C::Base::ZERO,
    y: C::Base::ONE,
    z: C::Base::ZERO,
  };

  pub(crate) const fn from_affine(x: C::Base, y: C::Base) -> Self {
    Self { x, y, z: C::Base::ONE }
  }

  pub(crate) fn is_identity(&self) -> Choice {
    self.z.is_zero()
  }

  /// Returns the coordinates, none for the point at infinity.
  pub(crate) fn affine(&self) -> Option<Affine<C::Base>> {
    let z_inverse = Option::<C::Base>::from(self.z.invert())?;
    Some(Affine {
      x: self.x * z_inverse,
      y: self.y * z_inverse,
    })
  }

  /// Returns the coordinates in variable time, none for the point at
  /// infinity. A `z` of one leaves the coordinates as they are.
  pub(crate) fn affine_vartime(&self) -> Option<Affine<C::Base>> {
    if self.z == C::Base::ONE {
      return Some(Affine { x: self.x, y: self.y });
    }
    let z_inverse = self.z.invert_vartime()?;
    Some(Affine {
      x: self.x * z_inverse,
      y: self.y * z_inverse,
    })
  }

  /// Whether `y^2 z = x^3 + b z^3`. The point at infinity is on the curve.
  #[cfg(all(test, feature = "p509"))]
  pub(crate) fn is_on_curve(&self) -> Choice {
    let z_squared = self.z.square();
    let lhs = self.y.square() * self.z;
    let rhs = self.x.square() * self.x + C::B * z_squared * self.z;
    lhs.ct_eq(&rhs) | (self.x.is_zero() & self.z.is_zero())
  }

  pub(crate) fn neg(&self) -> Self {
    Self { y: -self.y, ..*self }
  }

  /// Returns the sum, by algorithm 7 of Renes, Costello and Batina, complete
  /// for pairs whose difference has an order other than 2.
  pub(crate) fn add(&self, rhs: &Self) -> Self {
    let t0 = self.x * rhs.x;
    let t1 = self.y * rhs.y;
    let t2 = self.z * rhs.z;
    let t3 = (self.x + self.y) * (rhs.x + rhs.y) - (t0 + t1);
    let t4 = (self.y + self.z) * (rhs.y + rhs.z) - (t1 + t2);
    let x3 = (self.x + self.z) * (rhs.x + rhs.z);
    let y3 = x3 - (t0 + t2);
    let t0 = t0.double() + t0;
    let t2 = C::mul_by_3b(t2);
    let z3 = t1 + t2;
    let t1 = t1 - t2;
    let y3 = C::mul_by_3b(y3);
    let x3 = C::Base::sum_of_two_products(t3, t1, -t4, y3);
    let y3 = C::Base::sum_of_two_products(t1, z3, y3, t0);
    let z3 = C::Base::sum_of_two_products(z3, t4, t0, t3);
    Self { x: x3, y: y3, z: z3 }
  }

  /// Returns twice the point, by algorithm 9 of Renes, Costello and Batina.
  pub(crate) fn double(&self) -> Self {
    let t0 = self.y.square();
    let z3 = t0.double().double().double();
    let t1 = self.y * self.z;
    let t2 = C::mul_by_3b(self.z.square());
    let y3 = t0 + t2;
    let t0 = t0 - (t2.double() + t2);
    let y3 = C::Base::sum_of_two_products(t2, z3, t0, y3);
    let z3 = t1 * z3;
    let x3 = (t0 * (self.x * self.y)).double();
    Self { x: x3, y: y3, z: z3 }
  }

  /// Returns the sums of the subsets of `points`. The sum at an index takes
  /// the points of the bits set in the index.
  fn subset_sums(points: &[Self; 4]) -> [Self; 16] {
    let mut sums = [Self::IDENTITY; 16];
    for index in 1..16usize {
      let point = &points[index.trailing_zeros() as usize];
      let rest = index & (index - 1);
      sums[index] = if rest == 0 { *point } else { sums[rest].add(point) };
    }
    sums
  }

  /// Returns the entry of `table` at a secret `index`, in constant time.
  fn select(table: &[Self; 16], index: u8) -> Self {
    let mut entry = Self::IDENTITY;
    for (i, candidate) in table.iter().enumerate() {
      entry.conditional_assign(candidate, (i as u8).ct_eq(&index));
    }
    entry
  }

  /// Returns a point of the group times a scalar that may be secret, in
  /// constant time.
  ///
  /// The point is in the group of order `r`, where the maps of the curve are
  /// scalar multiples. [`Point`](crate::group::Point) holds only such points.
  ///
  /// # References
  ///
  /// - "Exponentiating in Pairing Groups", IACR ePrint 2013/458 <https://eprint.iacr.org/2013/458>
  pub(crate) fn mul_ct(&self, scalar: &C::Scalar) -> Self {
    // The scalar is `d0 + d1 |x0| + ... + d7 |x0|^7`. The maps of the curve
    // give `[|x0|^i] point`, so the eight digits share the doublings of one.
    let low = Self::subset_sums(&C::seed_multiples(self));
    let mut high = low;
    for sum in &mut high {
      *sum = C::mul_by_seed_fourth(sum);
    }
    let mut digits = scalar.seed_digits();
    let mut product = Self::IDENTITY;
    for bit in (0..u64::BITS - C::Scalar::DIGIT_BASE.leading_zeros()).rev() {
      product = product.double();
      for (table, digits) in [(&low, &digits[..4]), (&high, &digits[4..])] {
        let index = digits
          .iter()
          .rev()
          .fold(0, |index, digit| 2 * index + ((digit >> bit) & 1) as u8);
        product = product.add(&Self::select(table, index));
      }
    }
    digits.zeroize();
    product
  }

  /// Returns the sum of any two public points of the curve. `add` gives
  /// `(0, 0, 0)` exactly for a difference of order 2, and the chord through
  /// the two points gives the sum then.
  ///
  /// # References
  ///
  /// - Sections 2 and 3, "Preliminaries" and "Complete addition formulas", "Complete addition formulas for prime order elliptic curves", IACR ePrint 2015/1060 <https://eprint.iacr.org/2015/1060>
  ///
  ///   > Then either X3 , Y3 and Z3 are all zero at P and Q, or else
  ///   > (X3 : Y3 : Z3 ) is an element of E(K) and is equal to P + Q. If the
  ///   > first holds, we say that the pair (P, Q) is exceptional for the
  ///   > addition law.
  ///
  ///   > Bosma and Lenstra prove that a pair of points (P, Q) is exceptional
  ///   > for this addition law if and only if P - Q is a point of order two.
  ///
  /// - Section 2.2.1, "Elliptic Curves over Fp", SEC 1: Elliptic Curve Cryptography, version 2.0 <https://www.secg.org/sec1-v2.pdf>
  ///
  ///   > 3. Rule to add two points with the same x-coordinates when the points
  ///   > are either distinct or have y-coordinate 0
  ///
  ///   > 4. Rule to add two points with different x-coordinates
  pub(crate) fn add_vartime(&self, rhs: &Self) -> Self {
    let sum = self.add(rhs);
    if !bool::from(sum.z.is_zero() & sum.y.is_zero()) {
      return sum;
    }
    match (self.affine(), rhs.affine()) {
      (None, _) => *rhs,
      (_, None) => *self,
      // Points of one abscissa differ by a point of order 2 only as `P`
      // and `-P`.
      (Some(p), Some(q)) if p.x == q.x => Self::IDENTITY,
      (Some(p), Some(q)) => {
        let slope = (q.y - p.y) * (q.x - p.x).invert().unwrap_or(C::Base::ZERO);
        let x = slope.square() - p.x - q.x;
        Self::from_affine(x, slope * (p.x - x) - p.y)
      }
    }
  }

  /// Returns the sum of the products of points of the group and public
  /// scalars, in variable time.
  ///
  /// A scalar splits over the maps of the curve as [`Self::mul_ct`] splits
  /// it. The terms share their doublings, by tables of each or by buckets of
  /// all, whichever takes fewer additions.
  pub(crate) fn msm_vartime<'a>(pairs: impl Iterator<Item = (Self, &'a C::Scalar)>) -> Self {
    let base = U256::from_u64(C::Scalar::DIGIT_BASE);
    let (mut points, mut values) = (Vec::new(), Vec::new());
    for (point, scalar) in pairs.filter(|(point, _)| !bool::from(point.is_identity())) {
      points.push(point);
      values.extend(scalar.seed_digits().chunks(C::TERM_DIGITS).map(|part| {
        part.iter().rev().fold(U256::ZERO, |sum, digit| {
          sum.wrapping_mul(&base).wrapping_add(&U256::from_u64(*digit))
        })
      }));
    }
    let count = values.iter().filter(|value| **value != U256::ZERO).count();
    let bits = values.iter().map(U256::bit_width_vartime).max().unwrap_or(0) as usize;
    let mut terms = Vec::with_capacity(count);
    Self::for_each_term(&points, &values, |point, value| terms.push((point, value)));
    let Some(window) = Self::window(count, bits) else {
      return Self::sum_by_tables(&terms);
    };
    Self::sum_by_buckets(&terms, window)
  }

  /// Returns the window of the buckets for `count` terms of `bits` bits,
  /// none where the tables take fewer additions.
  fn window(count: usize, bits: usize) -> Option<u32> {
    let by_buckets = |window: &u32| (bits + 1).div_ceil(*window as usize) * (count + (1 << window));
    let window = (2..=12).min_by_key(by_buckets)?;
    (by_buckets(&window) < count * (4 + bits / 5)).then_some(window)
  }

  /// Calls `f` with each term of the sum, a point under a map of the curve
  /// and its nonzero value. Each point takes its values of `values` in turn.
  fn for_each_term(points: &[Self], values: &[U256], mut f: impl FnMut(Self, U256)) {
    for (point, values) in points.iter().zip(values.chunks(8 / C::TERM_DIGITS)) {
      let multiples = if C::TERM_DIGITS == 1 {
        C::seed_multiples(point)
      } else {
        [*point; 4]
      };
      for (index, value) in values.iter().enumerate() {
        let power = index * C::TERM_DIGITS;
        match power {
          _ if *value == U256::ZERO => {}
          0..4 => f(multiples[power], *value),
          _ => f(C::mul_by_seed_fourth(&multiples[power - 4]), *value),
        }
      }
    }
  }

  /// Returns the sum of the products of `terms`, by the non-adjacent forms
  /// of width 4 over a table of the odd multiples of each point.
  ///
  /// # References
  ///
  /// - "Algorithms for Multi-exponentiation", Selected Areas in Cryptography 2001 <https://doi.org/10.1007/3-540-45537-X_13>
  fn sum_by_tables(terms: &[(Self, U256)]) -> Self {
    let terms: Vec<([Self; 4], Vec<i8>)> = terms
      .iter()
      .map(|(point, value)| {
        let double = point.double();
        let mut odd = [*point; 4];
        for i in 1..4 {
          odd[i] = odd[i - 1].add(&double);
        }
        (odd, wnaf(*value))
      })
      .collect();
    let len = terms.iter().map(|(_, digits)| digits.len()).max().unwrap_or(0);
    let mut sum = Self::IDENTITY;
    for bit in (0..len).rev() {
      sum = sum.double();
      for (odd, digits) in &terms {
        let digit = digits.get(bit).copied().unwrap_or(0);
        let multiple = &odd[usize::from(digit.unsigned_abs() / 2)];
        match digit {
          0 => {}
          1.. => sum = sum.add(multiple),
          _ => sum = sum.add(&multiple.neg()),
        }
      }
    }
    sum
  }

  /// Returns the sum of the products of `terms`, by signed digits of
  /// `window` bits. The points of one digit gather in a bucket, and running
  /// sums weigh the buckets.
  ///
  /// # References
  ///
  /// - `POINTS_MULT_PIPPENGER_IMPL` <https://github.com/supranational/blst/blob/54e6e556/src/multi_scalar.c#L322-L425>
  fn sum_by_buckets(terms: &[(Self, U256)], window: u32) -> Self {
    let half = 1i32 << (window - 1);
    let bits = terms
      .iter()
      .map(|(_, value)| value.bit_width_vartime())
      .max()
      .unwrap_or(0) as usize;
    // A digit lies in `(-2^(window - 1), 2^(window - 1)]`. The digits span one
    // bit more than the largest value, which keeps the top digit in range.
    let len = (bits + 1).div_ceil(window as usize);
    if len == 0 {
      return Self::IDENTITY;
    }
    let mut digits = vec![0i32; terms.len() * len];
    for ((_, value), digits) in terms.iter().zip(digits.chunks_mut(len)) {
      let (mut value, mut carry) = (*value, 0);
      for digit in digits {
        let low = (value.as_limbs()[0].0 & (2 * half as crypto_bigint::Word - 1)) as i32 + carry;
        carry = i32::from(low > half);
        *digit = low - 2 * half * carry;
        value = value.shr_vartime(window);
      }
      debug_assert!(carry == 0 && value == U256::ZERO);
    }
    let mut sum = Self::IDENTITY;
    for index in (0..len).rev() {
      sum = (0..window).fold(sum, |sum, _| sum.double());
      let mut buckets = vec![Self::IDENTITY; half as usize];
      for ((point, _), digits) in terms.iter().zip(digits.chunks(len)) {
        let digit = digits[index];
        if let Some(bucket) = (digit.unsigned_abs() as usize).checked_sub(1) {
          buckets[bucket] = buckets[bucket].add(&if digit < 0 { point.neg() } else { *point });
        }
      }
      let mut running = Self::IDENTITY;
      for bucket in buckets.iter().rev() {
        running = running.add(bucket);
        sum = sum.add(&running);
      }
    }
    sum
  }

  /// Returns the point times a public number given as big-endian bytes.
  #[cfg(all(test, feature = "p509"))]
  pub(crate) fn mul_vartime_be(&self, scalar: &[u8]) -> Self {
    let mut product = Self::IDENTITY;
    for byte in scalar {
      for shift in (0..8).rev() {
        product = product.double();
        if (byte >> shift) & 1 == 1 {
          product = product.add_vartime(self);
        }
      }
    }
    product
  }

  /// Returns the point times a public `value`.
  pub(crate) fn mul_vartime(&self, value: i64) -> Self {
    let (plus, minus) = if value < 0 {
      (self.neg(), *self)
    } else {
      (*self, self.neg())
    };
    naf(value.unsigned_abs())
      .iter()
      .rev()
      .fold(Self::IDENTITY, |product, digit| {
        let product = product.double();
        match digit {
          1 => product.add_vartime(&plus),
          -1 => product.add_vartime(&minus),
          _ => product,
        }
      })
  }
}

impl_coefficient_ops!(@select [C: CurveSpec] Projective<C> { x, y, z });

impl<C: CurveSpec> ConstantTimeEq for Projective<C> {
  fn ct_eq(&self, other: &Self) -> Choice {
    let same = (self.x * other.z).ct_eq(&(other.x * self.z)) & (self.y * other.z).ct_eq(&(other.y * self.z));
    self.is_identity().ct_eq(&other.is_identity()) & same
  }
}

impl<C: CurveSpec> PartialEq for Projective<C> {
  fn eq(&self, other: &Self) -> bool {
    self.ct_eq(other).into()
  }
}

impl<C: CurveSpec> Eq for Projective<C> {}

impl<C: CurveSpec> Default for Projective<C> {
  fn default() -> Self {
    Self::IDENTITY
  }
}

impl<C: CurveSpec> core::hash::Hash for Projective<C> {
  fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
    self.affine().hash(state);
  }
}

#[cfg(all(test, feature = "p509"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::encoding::lift_x;
  use crate::group::{G1Curve, G2Curve};
  use crate::params::Bls24Params;
  use crate::tests::{increment, order_be, per_curve, sample_fp};

  use dash_dev::rng::SeededRng;
  use ff::{Field, PrimeField};

  /// The complete formulas give a group law on points in and out of G1.
  fn assert_group_law<P: Bls24Params>() {
    let points: Vec<_> = sample_fp::<P>(12)
      .into_iter()
      .filter_map(|x| lift_x::<G1Curve<P>>(x, false).ok())
      .collect();
    let [p, q, r] = [points[0], points[1], points[2]];
    assert_eq!(p.add(&q).add(&r), p.add(&q.add(&r)));
    assert_eq!(p.add(&q), q.add(&p));
    assert_eq!(p.add(&p), p.double());
    assert!(bool::from(p.add(&p.neg()).is_identity()));
    assert_eq!(p.add(&Projective::IDENTITY), p);
    assert!(bool::from(Projective::<G1Curve<P>>::IDENTITY.double().is_identity()));
    assert_eq!(p.mul_vartime(5), p.double().double().add(&p));
    assert_eq!(p.mul_vartime(-3), p.add(&p).add(&p).neg());
    let in_group = G1Curve::<P>::clear_cofactor(&p);
    for k in [0u64, 1, 2, 15, 16, 17, 0x1234_5678_9abc_def1, P::SEED.unsigned_abs()] {
      assert_eq!(in_group.mul_ct(&P::Fr::from(k)), in_group.mul_vartime(k as i64), "{k}");
      assert_eq!(p.mul_vartime(-(k as i64)), p.mul_vartime(k as i64).neg(), "{k}");
    }
    let minus_one = -P::Fr::ONE;
    assert_eq!(
      in_group.mul_ct(&minus_one),
      in_group.mul_vartime_be(minus_one.to_repr().as_ref())
    );
    let affine = p.affine().unwrap();
    assert_eq!(Projective::<G1Curve<P>>::from_affine(affine.x, affine.y), p);
    assert!(Projective::<G1Curve<P>>::IDENTITY.affine().is_none());
  }

  per_curve!(group_law, assert_group_law);

  /// Constant-time multiples agree with double-and-add at the ends of the
  /// scalar field and at random scalars, and the group order annihilates.
  fn assert_scalar_multiples<P: Bls24Params>() {
    fn check<C: CurveSpec>(generator: Projective<C>, order: &[u8]) {
      let mut rng = SeededRng(5);
      let mut above = order.to_vec();
      increment(&mut above);
      let (a, b) = (C::Scalar::random(&mut rng), C::Scalar::random(&mut rng));
      for k in [C::Scalar::ZERO, C::Scalar::ONE, -C::Scalar::ONE, a] {
        assert_eq!(generator.mul_ct(&k), generator.mul_vartime_be(k.to_repr().as_ref()));
      }
      let point = generator.mul_ct(&a);
      assert_eq!(point.add(&generator.mul_ct(&b)), generator.mul_ct(&(a + b)));
      assert_eq!(point.mul_ct(&b), generator.mul_ct(&(a * b)));
      assert!(bool::from(point.mul_vartime_be(order).is_identity()));
      assert_eq!(point.mul_vartime_be(&above), point);
      assert!(bool::from(
        point.mul_ct(&C::Scalar::from_be_bytes_reduced(order)).is_identity()
      ));

      let short = C::Scalar::from(0x1234_5678_9abc_def1);
      let scalars = [C::Scalar::ZERO, C::Scalar::ONE, -C::Scalar::ONE, a, b, short];
      let points = [point, generator, point.double(), generator, Projective::IDENTITY, point];
      let products = points.iter().zip(&scalars).map(|(point, k)| point.mul_ct(k));
      let sum = products.fold(Projective::IDENTITY, |sum, product| sum.add(&product));
      assert_eq!(Projective::msm_vartime(points.into_iter().zip(&scalars)), sum);
      assert_eq!(
        Projective::msm_vartime([(point, &short)].into_iter()),
        point.mul_ct(&short)
      );
      assert!(bool::from(Projective::<C>::msm_vartime([].into_iter()).is_identity()));
      let many: Vec<(Projective<C>, C::Scalar)> = (1..=40)
        .map(|index| (point.mul_vartime(index), a + C::Scalar::from(index.unsigned_abs())))
        .collect();
      let sum = many
        .iter()
        .fold(Projective::IDENTITY, |sum, (point, k)| sum.add(&point.mul_ct(k)));
      assert_eq!(Projective::msm_vartime(many.iter().map(|(point, k)| (*point, k))), sum);
      let terms = [
        (point, U256::from_u64(0xfedc_ba98)),
        (generator, U256::MAX.shr_vartime(4)),
      ];
      assert_eq!(Projective::sum_by_buckets(&terms, 5), Projective::sum_by_tables(&terms));
      assert_eq!(point.mul_ct(&C::Scalar::from_be_bytes_reduced(&above)), point);
    }
    let order = order_be::<P>();
    check(G1Curve::<P>::GENERATOR, &order);
    check(G2Curve::<P>::GENERATOR, &order);
  }

  per_curve!(scalar_multiples, assert_scalar_multiples);
}
