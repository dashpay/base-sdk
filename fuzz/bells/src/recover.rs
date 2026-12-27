//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Recovery of signatures from shares.

use crate::common::signature;

use bells::scheme::Signature;
use bells::util::{threshold, MultiScalarMul};
use bells::{Bls24Params, Error, G1, G2};
use ff::Field;
use group::Group;

/// An input lists at most `SHARES` shares, each in two bytes.
const SHARES: usize = 8;

/// Terms of a sum of products at most, sixteen for each byte of the input.
const TERMS: usize = 256;

/// Recovery from shares at any ids agrees with the interpolation of their
/// scalars, and refuses too few shares, shares at infinity, and repeated or
/// zero ids.
pub fn recover<P: Bls24Params>(data: &[u8])
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  let (ids, multiples): (Vec<P::Fr>, Vec<P::Fr>) = data
    .chunks_exact(2)
    .take(SHARES)
    .map(|chunk| (P::Fr::from(u64::from(chunk[0])), P::Fr::from(u64::from(chunk[1]))))
    .unzip();
  let shares: Vec<(P::Fr, Signature<P>)> = ids
    .iter()
    .zip(&multiples)
    .map(|(id, multiple)| (*id, signature::<P>(&(G1::<P>::generator() * multiple))))
    .collect();
  let expected = if shares.len() < 2 {
    Err(Error::InsufficientShares)
  } else if multiples.iter().any(|multiple| bool::from(multiple.is_zero())) {
    Err(Error::PointAtInfinity)
  } else {
    match threshold::interpolate_scalar(&ids, &multiples) {
      Ok(secret) if bool::from(secret.is_zero()) => Err(Error::PointAtInfinity),
      Ok(secret) => Ok(G1::<P>::generator() * secret),
      Err(err) => Err(Error::from(err)),
    }
  };
  assert_eq!(Signature::recover(&shares).map(|sig| *sig.as_point()), expected);
  msm::<P, G1<P>>(data);
  msm::<P, G2<P>>(data);
}

/// A sum of products of small multiples of the generator agrees with the
/// generator times the sum of the products of their factors.
fn msm<P: Bls24Params, G: MultiScalarMul<Scalar = P::Fr>>(data: &[u8]) {
  let len = data.len();
  let generator = G::generator();
  let multiples: Vec<G> = (0..=128)
    .scan(G::identity(), |multiple, _| {
      let current = *multiple;
      *multiple += generator;
      Some(current)
    })
    .collect();
  let small = |byte: u8| {
    let (value, magnitude) = (byte.cast_signed(), byte.cast_signed().unsigned_abs());
    let (scalar, point) = (P::Fr::from(u64::from(magnitude)), multiples[usize::from(magnitude)]);
    if value < 0 {
      (-scalar, -point)
    } else {
      (scalar, point)
    }
  };
  // The input repeats, negates and zeroes the factors and the scalars, which
  // drives the buckets into doublings, opposite points and collisions.
  let (mut points, mut scalars, mut log) = (Vec::new(), Vec::new(), P::Fr::ZERO);
  for i in 0..(16 * len).min(TERMS) {
    let ((factor, point), (scalar, _)) = (small(data[i % len]), small(data[(i / len + 2 * i + 1) % len]));
    points.push(point);
    scalars.push(scalar);
    log += factor * scalar;
  }
  assert_eq!(G::msm_vartime(&points, &scalars), generator * log);
}
