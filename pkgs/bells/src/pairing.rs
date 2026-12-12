//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Pairing of a BLS24 curve.

use crate::curve::{Affine, CurveSpec, Projective};
use crate::field::{batch_invert_vartime, Element, SignedField};
use crate::group::{G2Curve, G1, G2};
use crate::params::{naf, Bls24Params};
use crate::prelude::*;
use crate::tower::{Fp24, Fp4};

use subtle::{Choice, ConditionallySelectable};

/// A line through points of the twist, as its factors of the ordinate and the
/// abscissa of the point of G1, and its constant.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Line<P: Bls24Params> {
  /// The factor of the ordinate.
  for_y: Fp4<P>,
  /// The factor of the abscissa.
  for_x: Fp4<P>,
  /// The constant term.
  constant: Fp4<P>,
}

impl<P: Bls24Params> Projective<G2Curve<P>> {
  /// Doubles the point and returns the tangent at it.
  fn double_with_line(&mut self) -> Line<P> {
    let a = (self.x * self.y).halve();
    let y_squared = self.y.square();
    let z_squared = self.z.square();
    let e = G2Curve::<P>::mul_by_3b(z_squared);
    let f = e.double() + e;
    let g = (y_squared + f).halve();
    let h = (self.y + self.z).square() - (y_squared + z_squared);
    let x_squared = self.x.square();
    let e_squared = e.square();
    self.x = a * (y_squared - f);
    self.y = g.square() - (e_squared.double() + e_squared);
    self.z = y_squared * h;
    Line {
      for_y: -h,
      for_x: x_squared.double() + x_squared,
      constant: e - y_squared,
    }
  }

  /// Adds `q`, which is neither this point nor its negative, and returns the
  /// line through the two.
  fn add_with_line(&mut self, q: &Affine<Fp4<P>>) -> Line<P> {
    let theta = self.y - q.y * self.z;
    let lambda = self.x - q.x * self.z;
    let c = theta.square();
    let d = lambda.square();
    let e = lambda * d;
    let f = self.z * c;
    let g = self.x * d;
    let h = e + f - g.double();
    self.x = lambda * h;
    self.y = theta * (g - h) - e * self.y;
    self.z = self.z * e;
    Line {
      for_y: lambda,
      for_x: -theta,
      constant: theta * q.x - lambda * q.y,
    }
  }
}

/// Returns `f` times the line evaluated at the point of G1. The line of an
/// M-type twist comes times `w^3`, which the final exponentiation takes to
/// one.
fn mul_by_line<P: Bls24Params>(f: Fp24<P>, line: &Line<P>, point: &Affine<P::Fp>) -> Fp24<P> {
  f.mul_by_line(
    line.for_y.mul_by_fp(point.y),
    line.for_x.mul_by_fp(point.x),
    line.constant,
  )
}

/// A pair of the loop, with its running point.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Pair<P: Bls24Params> {
  /// The point of G1.
  g1: Affine<P::Fp>,
  /// The point of G2.
  g2: Affine<Fp4<P>>,
  /// The multiple of `g2` the loop has reached.
  running: Projective<G2Curve<P>>,
}

/// The lines the Miller loop takes over the multiples of a point of G2, for
/// a point that enters many pairings. The point at infinity has no lines.
///
/// # References
///
/// - Section 3, "R-dependent versus S-dependent Computations", "Fixed Argument Pairings", IACR ePrint 2010/342 <https://eprint.iacr.org/2010/342>
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct G2Prepared<P: Bls24Params>(Vec<[Fp4<P>; 2]>);

impl<P: Bls24Params> G2Prepared<P> {
  /// Returns the lines of `point` in the order the loop takes them, in
  /// variable time. One inversion scales them all.
  pub fn new(point: &G2<P>) -> Self {
    let Some(g2) = point.0.affine_vartime() else {
      return Self(Vec::new());
    };
    let mut running = Projective::from_affine(g2.x, g2.y);
    let mut lines = Vec::new();
    for digit in naf(P::SEED.unsigned_abs()).iter().rev().skip(1) {
      lines.push(running.double_with_line());
      if *digit != 0 {
        let y = if *digit == 1 { g2.y } else { -g2.y };
        lines.push(running.add_with_line(&Affine { x: g2.x, y }));
      }
    }
    // A line keeps its factor of the abscissa and its constant, scaled to a
    // factor of one for the ordinate. The final exponentiation takes the scale
    // in `Fp4` to one.
    let mut scales: Vec<Fp4<P>> = lines.iter().map(|line| line.for_y).collect();
    batch_invert_vartime(&mut scales);
    Self(
      lines
        .iter()
        .zip(scales)
        .map(|(line, scale)| [line.for_x * scale, line.constant * scale])
        .collect(),
    )
  }
}

/// Returns the product of the Miller functions of length `x0` of the pairs, in
/// time that varies with the public pairs. A pair with a point at infinity
/// counts as one.
pub fn miller_loop<P: Bls24Params>(pairs: &[(G1<P>, G2<P>)]) -> Fp24<P> {
  miller_loop_prepared(&[], pairs)
}

/// Returns the product of [`miller_loop`] of the `pairs` with the Miller
/// functions of the `prepared` pairs, in variable time.
///
/// A prepared pair takes its lines as they are, which spares it the group law
/// of G2. The first term of each line is in the base field, which shortens the
/// product by it.
///
/// Prepared lines are scaled, so the result agrees with [`miller_loop`] over
/// every pair once both pass [`final_exponentiation`].
pub fn miller_loop_prepared<P: Bls24Params>(prepared: &[(G1<P>, &G2Prepared<P>)], pairs: &[(G1<P>, G2<P>)]) -> Fp24<P> {
  let mut prepared: Vec<_> = prepared
    .iter()
    .filter_map(|(g1, g2)| Some((g1.0.affine_vartime()?, g2.0.iter())))
    .collect();
  let mut pairs: Vec<Pair<P>> = pairs
    .iter()
    .filter_map(|(g1, g2)| {
      let g1 = g1.0.affine_vartime()?;
      let g2 = g2.0.affine_vartime()?;
      Some(Pair {
        g1,
        g2,
        running: Projective::from_affine(g2.x, g2.y),
      })
    })
    .collect();

  let digits = naf(P::SEED.unsigned_abs());
  let mut f = Fp24::<P>::ONE;
  for digit in digits.iter().rev().skip(1) {
    f = f.square();
    // A doubling takes one line of each prepared pair, and an addition one
    // more.
    for _ in 0..1 + usize::from(*digit != 0) {
      for (g1, lines) in &mut prepared {
        if let Some([for_x, constant]) = lines.next() {
          f = f.mul_by_monic_line(g1.y, for_x.mul_by_fp(g1.x), *constant);
        }
      }
    }
    for pair in &mut pairs {
      let line = pair.running.double_with_line();
      f = mul_by_line(f, &line, &pair.g1);
    }
    if *digit != 0 {
      for pair in &mut pairs {
        let y = if *digit == 1 { pair.g2.y } else { -pair.g2.y };
        let line = pair.running.add_with_line(&Affine { x: pair.g2.x, y });
        f = mul_by_line(f, &line, &pair.g1);
      }
    }
  }
  // The loop ran to `|x0|`. The conjugate inverts a Miller function up to a
  // factor the final exponentiation takes to one.
  signed::<P>(f)
}

/// Returns the conjugate of `f` for a negative seed, and `f` for a positive.
fn signed<P: Bls24Params>(f: Fp24<P>) -> Fp24<P> {
  Fp24::conditional_select(&f, &f.conjugate(), Choice::from(u8::from(P::SEED < 0)))
}

/// Returns the power to the seed, for `f` in the cyclotomic subgroup. The
/// squares run compressed, and those of the digits of the seed decompress
/// together.
///
/// # References
///
/// - Section 4.1, "Squaring in Cyclotomic Subgroups", IACR ePrint 2010/542 <https://eprint.iacr.org/2010/542>
fn pow_seed<P: Bls24Params>(f: Fp24<P>) -> Fp24<P> {
  let digits = naf(P::SEED.unsigned_abs());
  let mut compressed = f.compress();
  let mut squares = Vec::new();
  for digit in digits.iter().skip(1) {
    compressed = Fp24::compressed_square(compressed);
    if *digit != 0 {
      squares.push(compressed);
    }
  }
  let lowest = digits.first().filter(|digit| **digit != 0).map(|_| f);
  let power = digits
    .iter()
    .filter(|digit| **digit != 0)
    .zip(lowest.into_iter().chain(Fp24::decompress(&squares)))
    .map(|(digit, power)| if *digit < 0 { power.conjugate() } else { power })
    .reduce(|product, power| product * power)
    .unwrap_or(Fp24::ONE);
  // The conjugate is the inverse in the cyclotomic subgroup.
  signed::<P>(power)
}

/// Returns `f` to the power `3 * (p^24 - 1) / r`, in variable time.
///
/// The exponent is `(p^12 - 1) * (p^4 + 1)` times
/// `(x0 - 1)^2 * (x0 + p) * (x0^2 + p^2) * (x0^4 + p^4 - 1) + 3`.
///
/// # References
///
/// - Section 5, "Efficient Final Exponentiation via Cyclotomic Structure for Pairings over Families of Elliptic Curves", IACR ePrint 2020/875 <https://eprint.iacr.org/2020/875>
/// - Appendix B.1, "Cofactors in Existing Libraries", draft-irtf-cfrg-pairing-friendly-curves-16 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/>
pub fn final_exponentiation<P: Bls24Params>(f: Fp24<P>) -> Fp24<P> {
  let f = f.conjugate() * f.invert_vartime().unwrap_or(Fp24::ZERO);
  let f = f.frobenius_k(4) * f;

  let a = pow_seed(f) * f.conjugate();
  let b = pow_seed(a) * a.conjugate();
  let c = pow_seed(b) * b.frobenius();
  let d = pow_seed(pow_seed(c)) * c.frobenius_k(2);
  let e = pow_seed(pow_seed(pow_seed(pow_seed(d)))) * d.frobenius_k(4) * d.conjugate();
  e * f.cyclotomic_square() * f
}

/// Whether the product of the pairings of the pairs of both kinds is one.
pub(crate) fn pairing_product_is_one<P: Bls24Params>(
  prepared: &[(G1<P>, &G2Prepared<P>)],
  pairs: &[(G1<P>, G2<P>)],
) -> bool {
  final_exponentiation(miller_loop_prepared(prepared, pairs)) == Fp24::ONE
}

#[cfg(all(test, feature = "p509"))]
mod tests {
  use super::*;
  use crate::tests::{be_words, modulus_be, order_be, pairing, per_curve, sample_fp24, seed_plus, wide};

  use crypto_bigint::U4096;
  use dash_dev::rng::SeededRng;
  use ff::Field;
  use group::Group;

  /// `final_exponentiation` raises to `3 * (p^24 - 1) / r`. The hard part of
  /// the exponent is `lambda = 3 * (p^8 - p^4 + 1) / r`, checked by its product
  /// with `r`, and the easy part `(p^12 - 1) * (p^4 + 1)` is a Frobenius map.
  fn assert_final_exponent<P: Bls24Params>() {
    let (p, r) = (wide(&modulus_be::<P>()), wide(&order_be::<P>()));
    let (s, less) = (seed_plus::<P>(0), seed_plus::<P>(-1));
    let (one, three) = (U4096::ONE, U4096::from(3u64));
    let (s2, p2) = (s * s, p * p);
    let (s4, p4) = (s2 * s2, p2 * p2);
    let sum = if P::SEED < 0 { p - s } else { p + s };
    let lambda = less * less * sum * (s2 + p2) * (s4 + p4 - one) + three;
    assert_eq!(lambda * r, (p4 * p4 - p4 + one) * three);
    let lambda = be_words(lambda.to_be_bytes().as_ref());

    for f in sample_fp24::<P>(1) {
      let easy = f.frobenius_k(12) * f.invert().unwrap();
      let easy = easy.frobenius_k(4) * easy;
      assert_eq!(final_exponentiation(f), easy.pow_vartime(&lambda));
    }
  }

  per_curve!(final_exponent, assert_final_exponent);

  /// The pairing is bilinear and not degenerate, products of pairings multiply
  /// their Miller functions, and a point at infinity pairs to one.
  fn assert_bilinearity<P: Bls24Params>()
  where
    G1<P>: Group<Scalar = P::Fr>,
    G2<P>: Group<Scalar = P::Fr>,
  {
    let (g1, g2) = (G1::<P>::generator(), G2::<P>::generator());
    let e = pairing(&g1, &g2);
    assert_ne!(e, Fp24::ONE);
    assert_eq!(e.pow_vartime(&be_words(&order_be::<P>())), Fp24::ONE);

    let (a, b) = (0x1234_5678_9abc_def1u64, 0x0fed_cba9_8765_4321u64);
    let (fa, fb) = (P::Fr::from(a), P::Fr::from(b));
    assert_eq!(pairing(&(g1 * fa), &g2), e.pow_vartime(&[a]));
    assert_eq!(pairing(&g1, &(g2 * fb)), e.pow_vartime(&[b]));
    assert_eq!(pairing(&(g1 * fa), &(g2 * fb)), e.pow_vartime(&[a]).pow_vartime(&[b]));
    assert_eq!(pairing(&-g1, &g2), e.conjugate());

    let mut rng = SeededRng(7);
    let (c, d) = (P::Fr::random(&mut rng), P::Fr::random(&mut rng));
    let wide = pairing(&(g1 * c), &(g2 * d));
    assert_eq!(wide, pairing(&(g1 * (c * d)), &g2));
    assert_eq!(wide, pairing(&g1, &(g2 * (c * d))));
    assert_eq!(
      pairing(&(g1 * (c + fa)), &(g2 * d)),
      wide * pairing(&(g1 * fa), &(g2 * d))
    );
    assert_eq!(
      pairing(&(g1 * c), &(g2 * (d + fb))),
      wide * pairing(&(g1 * c), &(g2 * fb))
    );

    let pairs = [(g1 * fa, g2), (g1, g2 * fb)];
    assert_eq!(miller_loop(&pairs), miller_loop(&pairs[..1]) * miller_loop(&pairs[1..]));
    assert!(pairing_product_is_one(
      &[],
      &[(g1 * fa, g2 * fb), (-(g1 * fb), g2 * fa)]
    ));
    assert!(!pairing_product_is_one(&[], &[(g1, g2)]));
    assert!(pairing_product_is_one::<P>(&[], &[]));
    assert!(pairing_product_is_one(
      &[],
      &[(G1::identity(), g2), (g1, G2::identity())]
    ));

    // Prepared lines give the pairing of their point, alone and beside
    // other pairs, and a point at infinity on either side counts as one.
    let (point, lines) = (g1 * c, G2Prepared::new(&(g2 * d)));
    let prepared = [(point, &lines)];
    assert_eq!(final_exponentiation(miller_loop_prepared(&prepared, &[])), wide);
    assert_eq!(
      final_exponentiation(miller_loop_prepared(&prepared, &pairs)),
      final_exponentiation(miller_loop(&pairs)) * wide
    );
    assert!(pairing_product_is_one(&[(-point, &lines)], &[(point, g2 * d)]));
    assert!(!pairing_product_is_one(&prepared, &[]));
    let infinity = G2Prepared::new(&G2::identity());
    assert!(pairing_product_is_one(
      &[(g1, &infinity), (G1::identity(), &lines)],
      &[]
    ));
  }

  per_curve!(bilinearity, assert_bilinearity);
}
