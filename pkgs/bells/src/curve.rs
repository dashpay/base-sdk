//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Projective points of `y^2 = x^3 + b` and their group law.

use crate::error::Error;
use crate::field::{batch_invert_vartime, Element, SignedField};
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
  /// The widest window of the buckets, which bounds their memory.
  const MAX_WINDOW: u32 = 20;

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
  /// - Section 3.4, "8-GLS on G2 for BLS curves k = 24", "Exponentiating in Pairing Groups", IACR ePrint 2013/458 <https://eprint.iacr.org/2013/458>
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
  ///   > Then either X3, Y3 and Z3 are all zero at P and Q, or else
  ///   > (X3 : Y3 : Z3) is an element of E(K) and is equal to P + Q. If the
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
  /// The points are in the group of order `r`, where the maps of the curve
  /// are scalar multiples. [`Point`](crate::group::Point) holds only such
  /// points.
  pub(crate) fn msm_vartime<'a>(pairs: impl Iterator<Item = (Self, &'a C::Scalar)>) -> Self {
    // A scalar splits over the maps of the curve as `mul_ct` splits it.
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
    // The terms share their doublings, by tables of each or by buckets of all,
    // whichever takes fewer additions.
    let Some(window) = Self::window(count, bits) else {
      let mut terms = Vec::with_capacity(count);
      Self::for_each_term(&points, &values, |point, value| terms.push((point, value)));
      return Self::sum_by_tables(&terms);
    };
    let points: Vec<Self> = Self::batch_affine_vartime(&points)
      .into_iter()
      .map(|point| point.map_or(Self::IDENTITY, |point| Self::from_affine(point.x, point.y)))
      .collect();
    // The maps of the curve may scale `z`, and those terms share a second
    // inversion.
    let (mut terms, mut rest) = (Vec::with_capacity(count), Vec::new());
    Self::for_each_term(&points, &values, |point, value| {
      if point.z != C::Base::ONE {
        rest.push((terms.len(), point));
      }
      terms.push((Affine { x: point.x, y: point.y }, value));
    });
    let projective: Vec<Self> = rest.iter().map(|(_, point)| *point).collect();
    for ((index, _), point) in rest.iter().zip(Self::batch_affine_vartime(&projective)) {
      match point {
        Some(point) => terms[*index].0 = point,
        None => terms[*index].1 = U256::ZERO,
      }
    }
    Self::sum_by_buckets(&terms, window)
  }

  /// Returns the window of the buckets for `count` terms of `bits` bits,
  /// none where the tables take fewer additions.
  fn window(count: usize, bits: usize) -> Option<u32> {
    let (count, bits) = (count as u64, bits as u64);
    // Costs count quarters of a projective addition, by measurement. A window
    // takes three per affine addition into a bucket, four per bucket to weigh
    // them, and 320 for its inversions and for rounds too small for one.
    let by_buckets = |window: &u32| bits.div_ceil(u64::from(*window)) * (3 * count + (4 << window) + 320);
    let window = (2..=Self::MAX_WINDOW).min_by_key(by_buckets)?;
    // An addition of the tables takes six. The top window of the buckets is
    // sparse, so their cost counts only the windows that `bits` fill.
    (by_buckets(&window) < 6 * count * (4 + bits / 5)).then_some(window)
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

  /// Returns the coordinates of each point, none for the point at infinity,
  /// with one inversion for all. A `z` of one leaves the coordinates as they
  /// are.
  fn batch_affine_vartime(points: &[Self]) -> Vec<Option<Affine<C::Base>>> {
    let is_affine = |point: &Self| point.z == C::Base::ONE;
    let mut affine: Vec<_> = points
      .iter()
      .map(|point| is_affine(point).then_some(Affine { x: point.x, y: point.y }))
      .collect();
    let mut inverses: Vec<C::Base> = points
      .iter()
      .filter(|point| !is_affine(point))
      .map(|point| point.z)
      .collect();
    batch_invert_vartime(&mut inverses);
    let rest = points.iter().zip(&mut affine).filter(|(point, _)| !is_affine(point));
    for ((point, slot), inverse) in rest.zip(inverses) {
      if !bool::from(point.z.is_zero()) {
        *slot = Some(Affine {
          x: point.x * inverse,
          y: point.y * inverse,
        });
      }
    }
    affine
  }

  /// Returns the sum of the products of `terms`, by the non-adjacent forms
  /// of width 4 over a table of the odd multiples of each point.
  ///
  /// # References
  ///
  /// - Section 3.2, "wNAF-Based Interleaving Exponentiation Method", "Algorithms for Multi-exponentiation", Selected Areas in Cryptography 2001 <https://doi.org/10.1007/3-540-45537-X_13>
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
  fn sum_by_buckets(terms: &[(Affine<C::Base>, U256)], window: u32) -> Self {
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
    let mut buckets = Buckets::<C>::new(half as usize);
    let mut sum = Self::IDENTITY;
    for index in (0..len).rev() {
      sum = (0..window).fold(sum, |sum, _| sum.double());
      let queue = digits
        .chunks(len)
        .enumerate()
        .map(|(term, digits)| (term, digits[index]));
      buckets.fill(terms, queue.filter(|(_, digit)| *digit != 0));
      let mut running = Self::IDENTITY;
      for bucket in buckets.sums.iter().rev().skip_while(|bucket| bucket.is_none()) {
        if let Some(point) = bucket {
          running = running.add_vartime(&Self::from_affine(point.x, point.y));
        }
        sum = sum.add_vartime(&running);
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

/// Buckets of affine points, filled in rounds of additions that share one
/// inversion.
///
/// # References
///
/// - `batch_bucketed_add` <https://github.com/arkworks-rs/algebra/blob/96a6d751/ec/src/bucketed_add.rs#L33-L213>
/// - `processChunkG1BatchAffine` <https://github.com/Consensys/gnark-crypto/blob/b7834396/ecc/bls24-317/multiexp_affine.go#L24-L231>
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Buckets<C: CurveSpec> {
  sums: Vec<Option<Affine<C::Base>>>,
  starts: Vec<usize>,
  ends: Vec<usize>,
  order: Vec<(usize, i32)>,
  active: Vec<usize>,
  pending: Vec<(usize, i32, C::Base, C::Base)>,
  denominators: Vec<C::Base>,
}

impl<C: CurveSpec> Buckets<C> {
  /// The fewest additions of a round that pay for its inversion.
  const MIN_ROUND: usize = 16;

  fn new(len: usize) -> Self {
    Self {
      sums: vec![None; len],
      starts: vec![0; len + 1],
      ends: vec![0; len + 1],
      order: Vec::new(),
      active: Vec::new(),
      pending: Vec::new(),
      denominators: Vec::new(),
    }
  }

  /// Returns the bucket of a nonzero digit.
  fn bucket(digit: i32) -> usize {
    digit.unsigned_abs() as usize - 1
  }

  /// Returns the point of a term, negated for a negative digit.
  fn point(terms: &[(Affine<C::Base>, U256)], term: usize, digit: i32) -> Affine<C::Base> {
    let point = terms[term].0;
    if digit < 0 {
      Affine {
        x: point.x,
        y: -point.y,
      }
    } else {
      point
    }
  }

  /// Returns the terms that a bucket holds.
  fn queued(&self, bucket: usize) -> &[(usize, i32)] {
    &self.order[self.starts[bucket]..self.starts[bucket + 1]]
  }

  /// Empties the buckets, then adds the point of each term of `queue` into
  /// the bucket of its nonzero digit.
  fn fill(&mut self, terms: &[(Affine<C::Base>, U256)], queue: impl Iterator<Item = (usize, i32)> + Clone) {
    self.sums.fill(None);
    self.starts.fill(0);
    for (_, digit) in queue.clone() {
      self.starts[Self::bucket(digit) + 1] += 1;
    }
    for bucket in 1..self.starts.len() {
      self.starts[bucket] += self.starts[bucket - 1];
    }
    self.ends.copy_from_slice(&self.starts);
    self.order.resize(self.starts[self.sums.len()], (0, 0));
    for (term, digit) in queue {
      let end = &mut self.ends[Self::bucket(digit)];
      self.order[*end] = (term, digit);
      *end += 1;
    }
    self.active.clear();
    let starts = &self.starts;
    self
      .active
      .extend((0..self.sums.len()).filter(|bucket| starts[bucket + 1] > starts[*bucket]));
    for &bucket in &self.active {
      let (term, digit) = self.order[self.starts[bucket]];
      self.sums[bucket] = Some(Self::point(terms, term, digit));
    }
    // The points of a bucket queue in order, and the bucket takes one of them
    // a round.
    let mut round = 1;
    self.active.retain(|bucket| starts[bucket + 1] - starts[*bucket] > 1);
    while !self.active.is_empty() {
      for &bucket in &self.active {
        let (term, digit) = self.order[self.starts[bucket] + round];
        let q = Self::point(terms, term, digit);
        // Points of the group of order `r` meet `P = Q` and `P = -Q` alone
        // among the exceptions of the chord. The rounds branch on both, and
        // `Projective::add_vartime` covers the rest.
        let (numerator, denominator) = match self.sums[bucket] {
          None => {
            self.sums[bucket] = Some(q);
            continue;
          }
          Some(p) if p.x != q.x => (q.y - p.y, q.x - p.x),
          Some(p) if p.y == q.y && !bool::from(p.y.is_zero()) => {
            let square = p.x.square();
            (square.double() + square, p.y.double())
          }
          Some(_) => {
            self.sums[bucket] = None;
            continue;
          }
        };
        self.pending.push((term, digit, q.x, numerator));
        self.denominators.push(denominator);
      }
      round += 1;
      let starts = &self.starts;
      self
        .active
        .retain(|bucket| starts[bucket + 1] - starts[*bucket] > round);
      // A round too small to pay for its inversion ends the filling in
      // projective coordinates.
      if self.pending.len() < Self::MIN_ROUND && !self.active.is_empty() {
        self.finish(terms, round);
        return;
      }
      batch_invert_vartime(&mut self.denominators);
      for ((_, digit, x, numerator), inverse) in self.pending.drain(..).zip(self.denominators.drain(..)) {
        if let Some(p) = &mut self.sums[Self::bucket(digit)] {
          let slope = numerator * inverse;
          let x = slope.square() - p.x - x;
          *p = Affine {
            x,
            y: slope * (p.x - x) - p.y,
          };
        }
      }
    }
  }

  /// Adds the points of the pending terms and of the terms from `round` on
  /// in projective coordinates, bucket by bucket, then returns the sums to
  /// affine.
  fn finish(&mut self, terms: &[(Affine<C::Base>, U256)], round: usize) {
    let mut rest: Vec<(usize, i32)> = self
      .pending
      .drain(..)
      .map(|(term, digit, _, _)| (term, digit))
      .collect();
    self.denominators.clear();
    for &bucket in &self.active {
      rest.extend_from_slice(&self.queued(bucket)[round..]);
    }
    rest.sort_by_key(|(_, digit)| digit.unsigned_abs());
    let mut sums: Vec<(usize, Projective<C>)> = Vec::new();
    for (term, digit) in rest {
      let bucket = Self::bucket(digit);
      let q = Self::point(terms, term, digit);
      let q = Projective::from_affine(q.x, q.y);
      match sums.last_mut() {
        Some((last, sum)) if *last == bucket => *sum = sum.add_vartime(&q),
        _ => {
          let start = self.sums[bucket].map_or(Projective::IDENTITY, |p| Projective::from_affine(p.x, p.y));
          sums.push((bucket, start.add_vartime(&q)));
        }
      }
    }
    let points: Vec<Projective<C>> = sums.iter().map(|(_, sum)| *sum).collect();
    for ((bucket, _), point) in sums.iter().zip(Projective::batch_affine_vartime(&points)) {
      self.sums[*bucket] = point;
    }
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
  use rand_core::Rng;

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
      let affine = terms.map(|(point, value)| (point.affine().unwrap(), value));
      assert_eq!(
        Projective::sum_by_buckets(&affine, 5),
        Projective::sum_by_tables(&terms)
      );
      assert_eq!(point.mul_ct(&C::Scalar::from_be_bytes_reduced(&above)), point);
    }
    let order = order_be::<P>();
    check(G1Curve::<P>::GENERATOR, &order);
    check(G2Curve::<P>::GENERATOR, &order);
  }

  per_curve!(scalar_multiples, assert_scalar_multiples);

  /// Returns `len` points of the group with their logarithms to the base
  /// `generator` and their scalars. Some points repeat or negate an earlier
  /// point with its scalar, and some are the point at infinity.
  fn msm_inputs<C: CurveSpec>(
    generator: Projective<C>,
    len: usize,
    rng: &mut SeededRng,
  ) -> Vec<(Projective<C>, C::Scalar, C::Scalar)> {
    let step_log = C::Scalar::random(&mut *rng);
    let step = generator.mul_ct(&step_log);
    let mut fresh = (generator, C::Scalar::ONE);
    let mut inputs: Vec<(Projective<C>, C::Scalar, C::Scalar)> = Vec::with_capacity(len);
    for index in 0..len {
      let scalar = match index % 6 {
        1 => C::Scalar::ZERO,
        4 => -C::Scalar::ONE,
        _ => C::Scalar::random(&mut *rng),
      };
      let input = match index % 8 {
        3 => inputs[index - 1],
        5 => {
          let (point, log, scalar) = inputs[index - 2];
          (point.neg(), -log, scalar)
        }
        6 => (Projective::IDENTITY, C::Scalar::ZERO, scalar),
        _ => {
          fresh = (fresh.0.add(&step), fresh.1 + step_log);
          (fresh.0, fresh.1, scalar)
        }
      };
      inputs.push(input);
    }
    inputs
  }

  /// Sums of products agree with the sum of the logarithms times the
  /// scalars, and with the sum of single products where those are cheap.
  fn assert_msm<P: Bls24Params>() {
    fn check<C: CurveSpec>(generator: Projective<C>) {
      let mut rng = SeededRng(7);
      for len in [0, 1, 2, 3, 17, 240, 2000] {
        let inputs = msm_inputs(generator, len, &mut rng);
        let sum = Projective::msm_vartime(inputs.iter().map(|(point, _, scalar)| (*point, scalar)));
        let log = inputs
          .iter()
          .fold(C::Scalar::ZERO, |sum, (_, log, scalar)| sum + *log * scalar);
        assert_eq!(sum, generator.mul_ct(&log), "{len}");
        if len <= 240 {
          let naive = inputs.iter().fold(Projective::IDENTITY, |sum, (point, _, scalar)| {
            sum.add(&Projective::msm_vartime([(*point, scalar)].into_iter()))
          });
          assert_eq!(sum, naive, "{len}");
        }
      }
    }
    check(G1Curve::<P>::GENERATOR);
    check(G2Curve::<P>::GENERATOR);
  }

  per_curve!(msm, assert_msm);

  /// Single products take the tables, and the window of the buckets widens
  /// with the count of terms within its bound.
  fn assert_window<P: Bls24Params>() {
    fn check<C: CurveSpec>(bits: usize) {
      assert_eq!(Projective::<C>::window(8 / C::TERM_DIGITS, bits), None);
      let windows: Vec<u32> = [1 << 10, 1 << 14, 1 << 18, 1 << 22, 1 << 30]
        .into_iter()
        .map(|count| Projective::<C>::window(count, bits).unwrap())
        .collect();
      assert!(windows.is_sorted(), "{windows:?}");
      assert!(windows.iter().all(|window| *window <= Projective::<C>::MAX_WINDOW));
    }
    let bits = 64 - P::SEED.unsigned_abs().leading_zeros() as usize;
    check::<G1Curve<P>>(4 * bits);
    check::<G2Curve<P>>(bits);
  }

  per_curve!(window, assert_window);

  /// The buckets agree with the tables at the edge cases of their rounds.
  fn assert_buckets<P: Bls24Params>() {
    fn check<C: CurveSpec>(generator: Projective<C>) {
      let mut rng = SeededRng(9);
      let points: Vec<Projective<C>> = msm_inputs(generator, 300, &mut rng)
        .into_iter()
        .map(|(point, _, _)| point)
        .filter(|point| !bool::from(point.is_identity()))
        .collect();
      let affine = |terms: &[(Projective<C>, U256)]| -> Vec<(Affine<C::Base>, U256)> {
        terms
          .iter()
          .map(|(point, value)| (point.affine().unwrap(), *value))
          .collect()
      };
      // Forty buckets take a point, then the point again or its negation
      // in one round, then a third point in the next.
      let mut terms = Vec::new();
      for index in 0..40 {
        let p = generator.mul_vartime(index + 2);
        let value = U256::from_u64(index.unsigned_abs() + 1);
        let twin = if index < 20 { p } else { p.neg() };
        terms.extend([(p, value), (twin, value), (generator.mul_vartime(index + 50), value)]);
      }
      assert_eq!(
        Projective::sum_by_buckets(&affine(&terms), 7),
        Projective::sum_by_tables(&terms)
      );
      let mut wide = [0u8; 32];
      let terms: Vec<(Projective<C>, U256)> = points
        .iter()
        .map(|point| {
          rng.fill_bytes(&mut wide[27..]);
          (*point, U256::from_be_slice(&wide))
        })
        .collect();
      let ones: Vec<(Projective<C>, U256)> = points.iter().map(|point| (*point, U256::ONE)).collect();
      // The windows and the terms of one cover rounds that all finish in
      // projective coordinates, collisions queued over many rounds, and
      // mostly empty buckets.
      for (terms, window) in [(&terms, 2), (&terms, 6), (&terms, 12), (&ones, 6)] {
        assert_eq!(
          Projective::sum_by_buckets(&affine(terms), window),
          Projective::sum_by_tables(terms),
          "{window}"
        );
      }
    }
    check(G1Curve::<P>::GENERATOR);
    check(G2Curve::<P>::GENERATOR);
  }

  per_curve!(buckets, assert_buckets);
}
