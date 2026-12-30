//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Division steps in batches on the low words of two numbers, in constant time.

use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams};
use crypto_bigint::{Choice, CtEq, CtSelect, Uint};
use subtle::CtOption;
use zeroize::Zeroizing;

/// The division steps of a batch. The magnitudes of a row of its matrix sum
/// to at most `2^STEPS`, which fits a word with a sign.
const STEPS: u32 = u64::BITS - 2;

/// The matrix `[[a, b], [c, e]]` of a batch of division steps. Over
/// `2^STEPS`, `a g + b f` and `c g + e f` take the places of `g` and `f`.
type Matrix = [[i64; 2]; 2];

/// Returns the batches that hold every division step for the modulus of `M`
/// and a number below it, from a delta of one half. Steps past the last one
/// leave `g` at zero and `f` as it is.
///
/// # References
///
/// - Algorithm 7, "Kronecker symbol based on JumpDivsteps", "Faster Constant-time Evaluation of the Kronecker Symbol with Application to Elliptic Curve Hashing", IACR ePrint 2023/1261 <https://eprint.iacr.org/2023/1261>
const fn batches<M: ConstMontyParams<L>, const L: usize>() -> u32 {
  let bits = M::PARAMS.modulus().as_ref().bit_width_vartime();
  // A coefficient of the inverse is above the negative of twice the modulus.
  assert!(bits + 2 <= Uint::<L>::BITS, "twice the modulus fits a sign");
  // A modulus of 509 bits takes 1173 steps, which 19 batches hold.
  let steps = (45907 * bits + 26313) / 19929;
  let batches = steps.div_ceil(STEPS);
  assert!(batches * STEPS >= steps, "the batches hold every step");
  batches
}

/// Returns whether `x` is below zero in two's complement.
fn negative<const L: usize>(x: &Uint<L>) -> Choice {
  Choice::from_u64_lsb(x.as_words()[L - 1] >> (u64::BITS - 1))
}

/// Returns whether `f` is one or its negative, as it is after every division
/// step for a `g` that shares no factor with it.
fn is_unit<const L: usize>(f: &Uint<L>) -> Choice {
  f.wrapping_neg_if(negative(f)).ct_eq(&Uint::<L>::ONE)
}

/// Returns the sum of each number of `terms` times its factor, over
/// `2^STEPS`. The numbers and the quotient are in two's complement, and the
/// low [`STEPS`] bits of the sum are zero.
///
/// The magnitudes of the factors sum to at most `2^63`. The products of a
/// word then sum to at most `2^127 - 2^63` in magnitude, and a carry lies
/// from `-2^63` to below `2^63`.
#[inline(always)]
fn combine<const L: usize, const N: usize>(terms: [(&Uint<L>, i64); N]) -> Uint<L> {
  let (mut out, mut low, mut carry) = ([0; L], 0, 0);
  for i in 0..L {
    let mut sum: i128 = carry;
    for (number, factor) in terms {
      let word = number.as_words()[i];
      // The top word of a number in two's complement holds its sign.
      let word = if i == L - 1 {
        i128::from(word as i64)
      } else {
        i128::from(word)
      };
      sum += word * i128::from(factor);
    }
    if i > 0 {
      out[i - 1] = low >> STEPS | (sum as u64) << (u64::BITS - STEPS);
    }
    (low, carry) = (sum as u64, sum >> u64::BITS);
  }
  out[L - 1] = low >> STEPS | (carry as u64) << (u64::BITS - STEPS);
  Uint::from_words(out)
}

/// Takes `g` and `f`, the `numbers`, through a batch of division steps from
/// twice `delta`, and returns its matrix. `f` is odd, and the low words of
/// `f` and `g` decide the steps of a batch.
///
/// A step halves an even `g`. For an odd `g` it halves `g - f` and leaves `g`
/// in `f` where delta is above zero, and else it halves `g + f`. `g` and `f`
/// stay within the greater of their magnitudes.
///
/// The rows of the matrix follow `g` and `f`. The row of `f` doubles where
/// the row of `g` would halve, so both hold whole numbers.
///
/// A `count` gathers the symbol of `g` over `f` modulo 4. Its low bit follows
/// the sign of `f`, by the sign of `c` within a batch. A step reads the three
/// low bits of its `f`, which a batch of [`STEPS`] leaves exact.
///
/// # References
///
/// - Theorem 9.4, "Fast constant-time gcd computation and modular inversion", IACR ePrint 2019/266 <https://eprint.iacr.org/2019/266>
/// - Algorithm 6, "JumpDivsteps_k for Kronecker symbol", "Faster Constant-time Evaluation of the Kronecker Symbol with Application to Elliptic Curve Hashing", IACR ePrint 2023/1261 <https://eprint.iacr.org/2023/1261>
/// - Theorem 3.5, Section 3.2, "Word-oriented JumpDivsteps version", "Faster Constant-time Evaluation of the Kronecker Symbol with Application to Elliptic Curve Hashing", IACR ePrint 2023/1261 <https://eprint.iacr.org/2023/1261>
#[inline(always)]
fn batch<const L: usize>(numbers: &mut [Uint<L>; 2], delta: &mut i64, count: Option<&mut i64>) -> Zeroizing<Matrix> {
  let (mut g, mut f) = (numbers[0].as_words()[0] as i64, numbers[1].as_words()[0] as i64);
  let [[mut a, mut b], [mut c, mut e]] = [[1i64, 0], [0, 1]];
  let mut changes = 0;
  for _ in 0..STEPS {
    // All ones for an odd `g`, and for a delta above zero.
    let (odd, above) = (-(g & 1), !(*delta >> (i64::BITS - 1)));
    let swap = odd & above;
    let before = f;
    // Returns what the step adds to `g`, which is `y`, its negative or zero.
    let term = |y: i64| (y ^ above).wrapping_sub(above) & odd;
    // Returns what the step leaves in `f`, which is `x` where it swaps.
    let pick = |y: i64, x: i64| y ^ ((y ^ x) & swap);
    (f, g) = (pick(f, g), g.wrapping_add(term(f)) >> 1);
    (c, a) = (pick(c, a) << 1, a.wrapping_add(term(c)));
    (e, b) = (pick(e, b) << 1, b.wrapping_add(term(e)));
    *delta = pick(*delta + 2, 2 - *delta);
    // Two for the reciprocity of a swap and for the symbol of two over `f`.
    changes += ((before & f) ^ (f >> 1)) & 2;
    changes += (changes & 1) ^ i64::from(c < 0);
  }
  let [g, f] = &*numbers;
  *numbers = [combine([(g, a), (f, b)]), combine([(g, c), (f, e)])];
  if let Some(count) = count {
    *count += changes;
    *count += (*count & 1) ^ i64::from(negative(&numbers[1]).to_u8());
  }
  Zeroizing::new([[a, b], [c, e]])
}

/// Returns `(v s + u t) / 2^STEPS` modulo the modulus `m` of `M`, within `m`
/// of zero as `v` and `u` are. `|s| + |t|` is at most `2^STEPS`.
///
/// # References
///
/// - Section 2, "Montgomery Multiplication", "Analyzing and Comparing Montgomery Multiplication Algorithms", IEEE Micro 16 (1996) <https://www.microsoft.com/en-us/research/wp-content/uploads/1996/01/j37acmon.pdf>
#[inline(always)]
fn divide<M: ConstMontyParams<L>, const L: usize>([v, u]: &[Uint<L>; 2], [s, t]: [i64; 2]) -> Uint<L> {
  let modulus = M::PARAMS.modulus().as_ref();
  let low = (v.as_words()[0].wrapping_mul(s as u64)).wrapping_add(u.as_words()[0].wrapping_mul(t as u64));
  // The sum less `q` times the modulus has its low `STEPS` bits at zero.
  let q = low.wrapping_mul(M::PARAMS.mod_neg_inv().0.wrapping_neg()) & (u64::MAX >> (u64::BITS - STEPS));
  let quotient = combine([(v, s), (u, t), (modulus, -(q as i64))]);
  // The sum is within `2^STEPS` moduli of zero and `q` is below `2^STEPS`,
  // so the quotient is above `-2 m` and below `m`.
  quotient.wrapping_add(&Uint::ZERO.ct_select(modulus, negative(&quotient)))
}

/// Returns the inverse of `form` in constant time, none where `form` shares a
/// factor with the modulus of `M`.
///
/// The division steps start from a delta of one half, and [`batches`] counts
/// them. Theorem 11.2 starts from a delta of one and takes more steps. Its
/// relation of the last `f` to `g` holds from either start.
///
/// # References
///
/// - Theorem 11.2, "Fast constant-time gcd computation and modular inversion", IACR ePrint 2019/266 <https://eprint.iacr.org/2019/266>
#[inline(never)]
pub(super) fn invert<M: ConstMontyParams<L>, const L: usize>(
  form: &ConstMontyForm<M, L>,
) -> CtOption<ConstMontyForm<M, L>> {
  let modulus = M::PARAMS.modulus().as_ref();
  let mut numbers = Zeroizing::new([*form.as_montgomery(), *modulus]);
  // For the Montgomery radix `R` and modulo the modulus, `g R^2` is `v` times
  // the form and `f R^2` is `u` times the form. `f` ends at one or at its
  // negative, where `u` or its negative is the form of the inverse.
  let mut coefficients = Zeroizing::new([*M::PARAMS.r2(), Uint::ZERO]);
  let mut delta = Zeroizing::new(1);
  for _ in 0..const { batches::<M, L>() } {
    let matrix = batch(&mut numbers, &mut delta, None);
    *coefficients = matrix.map(|row| divide::<M, L>(&coefficients, row));
  }
  let [_, f] = &*numbers;
  let inverse = Zeroizing::new(coefficients[1].wrapping_neg_if(negative(f)));
  let inverse = inverse.wrapping_add(&Uint::ZERO.ct_select(modulus, negative(&inverse)));
  CtOption::new(ConstMontyForm::from_montgomery(inverse), is_unit(f).into())
}

/// Returns the Jacobi symbol of `form` over the modulus of `M` in constant
/// time, zero where they share a factor. The Montgomery radix is a square,
/// so the symbol of the form is that of its element.
///
/// # References
///
/// - Algorithm 7, "Kronecker symbol based on JumpDivsteps", "Faster Constant-time Evaluation of the Kronecker Symbol with Application to Elliptic Curve Hashing", IACR ePrint 2023/1261 <https://eprint.iacr.org/2023/1261>
#[inline(never)]
pub(super) fn symbol<M: ConstMontyParams<L>, const L: usize>(form: &ConstMontyForm<M, L>) -> i8 {
  let mut numbers = Zeroizing::new([*form.as_montgomery(), *M::PARAMS.modulus().as_ref()]);
  let (mut delta, mut count) = (Zeroizing::new(1), Zeroizing::new(0));
  for _ in 0..const { batches::<M, L>() } {
    batch(&mut numbers, &mut delta, Some(&mut count));
  }
  // An odd count rounds up, and the even count is zero or two modulo 4.
  let count = (*count + (*count & 1)) & 2;
  is_unit(&numbers[1]).select_i64(0, 1 - count) as i8
}

#[cfg(all(test, feature = "p509"))]
mod tests {
  use super::*;
  use crate::field::Prime;
  use crate::p509::Params;
  use crate::prelude::*;

  use dash_dev::rng::RngSeeded;
  use rand_core::Rng;
  use rstest::rstest;

  /// A form of the base field of BLS24-509.
  type Form = ConstMontyForm<Prime<Params>, 8>;

  /// Returns the forms that division steps read as zero, as each power of two
  /// and as the modulus less each power of two, then as draws of every length.
  fn forms() -> Vec<Form> {
    let modulus = <Prime<Params> as ConstMontyParams<8>>::PARAMS.modulus();
    let bits = modulus.as_ref().bit_width_vartime();
    let powers = (0..bits).map(|bit| Uint::ONE.shl_vartime(bit));
    let mut numbers = vec![Uint::ZERO];
    numbers.extend(powers.flat_map(|power| [power, modulus.as_ref().wrapping_sub(&power)]));
    let mut rng = RngSeeded(1);
    numbers.extend((0..256).map(|_| {
      let draw = Uint::<8>::from_words(core::array::from_fn(|_| rng.next_u64()));
      draw
        .rem_vartime(modulus.as_nz_ref())
        .shr_vartime(rng.next_u64() as u32 % bits)
    }));
    numbers.into_iter().map(Form::from_montgomery).collect()
  }

  /// The steps of the 509-bit prime are those of the bound of [`batches`].
  /// Every other input here ends before the last two batches.
  #[rstest]
  fn batches_hold_the_steps_of_the_bound() {
    assert_eq!(batches::<Prime<Params>, 8>(), 19);
  }

  /// The inverse is that of `crypto-bigint`, and zero has none.
  #[rstest]
  fn inverses_match_crypto_bigint() {
    for form in forms() {
      let expected: Option<Form> = form.invert().into();
      assert_eq!(Option::from(invert(&form)), expected, "{form:?}");
    }
  }

  /// The symbol is that of `crypto-bigint`, zero for zero.
  #[rstest]
  fn symbols_match_crypto_bigint() {
    for form in forms() {
      assert_eq!(symbol(&form), form.jacobi_symbol() as i8, "{form:?}");
    }
  }
}
