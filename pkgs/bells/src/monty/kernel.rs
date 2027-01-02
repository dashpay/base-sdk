//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Field arithmetic by the kernel of the target, else by portable code.

#[cfg(all(target_pointer_width = "64", not(cpubits = "32")))]
use super::divstep;
use super::portable;
use super::wide::{wide_terms, Wide};

use crypto_bigint::modular::{ConstMontyForm, ConstMontyParams};
use crypto_bigint::{Uint, Word};
use subtle::{Choice, ConstantTimeEq, CtOption};
use zeroize::Zeroizing;

use core::marker::PhantomData;

/// A sum, a difference or a Montgomery product modulo the modulus of the last
/// argument, for operands below it.
pub(super) type Modular = fn(&mut [Word; 8], &[Word; 8], &[Word; 8], &[Word; 9]);

/// A sum or a difference modulo `2^1024` that takes the place of its first
/// term.
pub(super) type Plain = fn(&mut [Word; 16], &[Word; 16]);

/// The arithmetic of a field of eight words in the assembly of the target.
#[derive(Clone, Debug)]
pub(super) struct Kernel {
  pub(super) add: Modular,
  pub(super) sub: Modular,
  pub(super) mul: Modular,
  /// A sum modulo `2^512`.
  pub(super) sum: fn(&mut [Word; 8], &[Word; 8], &[Word; 8]),
  /// The sixteen words of a product.
  pub(super) product: fn(&mut [Word; 16], &[Word; 8], &[Word; 8]),
  /// The Montgomery form of a number in two's complement, within the modulus
  /// times `2^512` of zero.
  pub(super) reduce: fn(&mut [Word; 8], &[Word; 16], &[Word; 9]),
  pub(super) wide_add: Plain,
  pub(super) wide_sub: Plain,
}

cfg_if::cfg_if! {
  if #[cfg(all(
    target_arch = "aarch64",
    target_pointer_width = "64",
    not(any(cpubits = "32", miri, feature = "portable"))
  ))] {
    /// The kernel of the target.
    const KERNEL: Option<Kernel> = Some(super::aarch64::KERNEL);
  } else if #[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    not(any(cpubits = "32", miri, feature = "portable"))
  ))] {
    /// The kernel of the target.
    const KERNEL: Option<Kernel> = Some(super::x86_64v3::KERNEL);
  } else {
    /// The kernel of the target.
    const KERNEL: Option<Kernel> = None;
  }
}

/// The modulus of `M` as a kernel takes it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Modulus<M, const L: usize>(PhantomData<M>);

impl<M: ConstMontyParams<L>, const L: usize> Modulus<M, L> {
  /// The words of the modulus, then the negative of its inverse modulo the
  /// radix of a word.
  const WORDS: [Word; 9] = {
    let modulus = M::PARAMS.modulus().as_ref();
    assert!(
      kernel::<L>().is_none() || modulus.bit_width_vartime() + 2 <= Uint::<L>::BITS,
      "a sum of four numbers below the modulus fits the words of a kernel"
    );
    let (mut out, words) = ([0; 9], modulus.as_words());
    let mut i = 0;
    while i < L && i < 8 {
      out[i] = words[i];
      i += 1;
    }
    out[8] = M::PARAMS.mod_neg_inv().0;
    out
  };
}

/// Returns the kernel for a field of `L` words, none where the target has no
/// kernel of that width.
#[inline(always)]
pub(super) const fn kernel<const L: usize>() -> Option<&'static Kernel> {
  if L == 8 {
    KERNEL.as_ref()
  } else {
    None
  }
}

/// Returns the form the kernel gives by `op` for `a` and `b`, none without a
/// kernel.
#[inline(always)]
fn by_kernel<M: ConstMontyParams<L>, const L: usize>(
  op: impl FnOnce(&Kernel) -> Modular,
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> Option<ConstMontyForm<M, L>> {
  let mut out = Uint::<L>::ZERO;
  op(kernel::<L>()?)(
    out.as_mut_words().as_mut_slice().try_into().ok()?,
    a.as_montgomery().as_words().as_slice().try_into().ok()?,
    b.as_montgomery().as_words().as_slice().try_into().ok()?,
    &Modulus::<M, L>::WORDS,
  );
  Some(ConstMontyForm::from_montgomery(out))
}

pub(crate) fn add<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> ConstMontyForm<M, L> {
  by_kernel(|kernel| kernel.add, a, b).unwrap_or_else(|| portable::add(a, b))
}

pub(crate) fn sub<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> ConstMontyForm<M, L> {
  by_kernel(|kernel| kernel.sub, a, b).unwrap_or_else(|| portable::sub(a, b))
}

pub(crate) fn neg<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> ConstMontyForm<M, L> {
  by_kernel(|kernel| kernel.sub, &ConstMontyForm::ZERO, a).unwrap_or_else(|| portable::neg(a))
}

pub(crate) fn double<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> ConstMontyForm<M, L> {
  by_kernel(|kernel| kernel.add, a, a).unwrap_or_else(|| portable::double(a))
}

pub(crate) fn mul<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
  b: &ConstMontyForm<M, L>,
) -> ConstMontyForm<M, L> {
  by_kernel(|kernel| kernel.mul, a, b).unwrap_or_else(|| portable::mul(a, b))
}

pub(crate) fn square<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> ConstMontyForm<M, L> {
  by_kernel(|kernel| kernel.mul, a, a).unwrap_or_else(|| portable::square(a))
}

/// Returns the sum of the products of the `plus` pairs, less the products of
/// the `minus` pairs. A kernel sums whole products where [`reduce`] admits
/// them, and reduces once.
pub(crate) fn sum_of_products<M: ConstMontyParams<L>, const L: usize, const N: usize, const Q: usize>(
  plus: &[(ConstMontyForm<M, L>, ConstMontyForm<M, L>); N],
  minus: &[(ConstMontyForm<M, L>, ConstMontyForm<M, L>); Q],
) -> ConstMontyForm<M, L> {
  if kernel::<L>().is_some() && N + Q <= const { wide_terms::<M, L>() } {
    let (mut sum, mut term) = (Wide::default(), Wide::default());
    if let Some(((a, b), rest)) = plus.split_first() {
      wide_product::<M, L, 1>(&mut sum, [a], [b]);
      for (a, b) in rest {
        wide_product::<M, L, 1>(&mut term, [a], [b]);
        sum += &term;
      }
    }
    for (a, b) in minus {
      wide_product::<M, L, 1>(&mut term, [a], [b]);
      sum -= &term;
    }
    reduce(&sum)
  } else {
    portable::sum_of_products(plus, minus)
  }
}

/// Returns `a + b` modulo the Montgomery radix.
#[inline(always)]
fn wrapping_sum<const L: usize>(a: &Uint<L>, b: &Uint<L>) -> Uint<L> {
  let mut sum = Uint::ZERO;
  if let (Some(kernel), Ok(out), Ok(a), Ok(b)) = (
    kernel::<L>(),
    sum.as_mut_words().as_mut_slice().try_into(),
    a.as_words().as_slice().try_into(),
    b.as_words().as_slice().try_into(),
  ) {
    (kernel.sum)(out, a, b);
    return sum;
  }
  a.wrapping_add(b)
}

/// Leaves in `out` the product of the sum of the forms of `a` with the sum of
/// the forms of `b`. Neither sum may pass the Montgomery radix.
#[inline(always)]
pub(crate) fn wide_product<M: ConstMontyParams<L>, const L: usize, const N: usize>(
  out: &mut Wide<L>,
  a: [&ConstMontyForm<M, L>; N],
  b: [&ConstMontyForm<M, L>; N],
) {
  if kernel::<L>().is_some() {
    let sum = |forms: [&ConstMontyForm<M, L>; N]| match forms.split_first() {
      Some((first, rest)) => rest.iter().fold(*first.as_montgomery(), |sum, form| {
        wrapping_sum(&sum, form.as_montgomery())
      }),
      None => Uint::ZERO,
    };
    let (a, b) = (sum(a), sum(b));
    if let (Some(kernel), Ok(out), Ok(a), Ok(b)) = (
      kernel::<L>(),
      out.0.as_flattened_mut().try_into(),
      a.as_words().as_slice().try_into(),
      b.as_words().as_slice().try_into(),
    ) {
      return (kernel.product)(out, a, b);
    }
  }
  portable::wide_product(out, a, b)
}

/// Returns the form of `wide`, within the bound of [`wide_terms`].
#[inline(always)]
pub(crate) fn reduce<M: ConstMontyParams<L>, const L: usize>(wide: &Wide<L>) -> ConstMontyForm<M, L> {
  let mut form = Uint::<L>::ZERO;
  if let (Some(kernel), Ok(out), Ok(wide)) = (
    kernel::<L>(),
    form.as_mut_words().as_mut_slice().try_into(),
    wide.0.as_flattened().try_into(),
  ) {
    (kernel.reduce)(out, wide, &Modulus::<M, L>::WORDS);
    return ConstMontyForm::from_montgomery(form);
  }
  portable::reduce(wide)
}

/// Returns `base^exponent`, in time that varies with the exponent alone.
///
/// # References
///
/// - Algorithm 14.85, "Sliding-window exponentiation", "Handbook of Applied Cryptography" <https://cacr.uwaterloo.ca/hac/about/chap14.pdf>
pub(crate) fn pow_vartime<M: ConstMontyParams<L>, const L: usize>(
  base: &ConstMontyForm<M, L>,
  exponent: &Uint<L>,
) -> ConstMontyForm<M, L> {
  if kernel::<L>().is_none() {
    return portable::pow_vartime(base, exponent);
  }
  // Windows of up to five bits that end in a set bit, over the odd powers.
  let bit = |index: u32| usize::from(exponent.bit_vartime(index));
  let twice = Zeroizing::new(square(base));
  let mut powers = Zeroizing::new([*base; 16]);
  for i in 1..powers.len() {
    powers[i] = mul(&powers[i - 1], &twice);
  }
  let mut power = ConstMontyForm::ONE;
  let mut left = exponent.bit_width_vartime();
  while left > 0 {
    if bit(left - 1) == 0 {
      power = square(&power);
      left -= 1;
      continue;
    }
    let mut low = left.saturating_sub(5);
    while bit(low) == 0 {
      low += 1;
    }
    let window = (low..left).rev().fold(0, |window, index| 2 * window + bit(index));
    for _ in low..left {
      power = square(&power);
    }
    power = mul(&power, &powers[window / 2]);
    left = low;
  }
  power
}

/// Returns the inverse of `a` in constant time, none for zero. Words of 64
/// bits take division steps.
pub(crate) fn invert<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
) -> CtOption<ConstMontyForm<M, L>> {
  cfg_if::cfg_if! {
    if #[cfg(all(target_pointer_width = "64", not(cpubits = "32")))] {
      divstep::invert(a)
    } else {
      a.invert().into()
    }
  }
}

/// Returns the inverse of `a`, none for zero, in time that may vary with
/// `a`. Words of 64 bits take the division steps of [`invert`], the faster
/// of the two.
pub(crate) fn invert_vartime<M: ConstMontyParams<L>, const L: usize>(
  a: &ConstMontyForm<M, L>,
) -> Option<ConstMontyForm<M, L>> {
  cfg_if::cfg_if! {
    if #[cfg(all(target_pointer_width = "64", not(cpubits = "32")))] {
      invert(a).into()
    } else {
      a.invert_vartime().into()
    }
  }
}

/// Returns whether `a` is a square modulo the prime of `M`, as zero is, in
/// constant time. Words of 64 bits take division steps.
pub(crate) fn is_square<M: ConstMontyParams<L>, const L: usize>(a: &ConstMontyForm<M, L>) -> Choice {
  cfg_if::cfg_if! {
    if #[cfg(all(target_pointer_width = "64", not(cpubits = "32")))] {
      let symbol = divstep::symbol(a);
    } else {
      let symbol = a.jacobi_symbol() as i8;
    }
  }
  !symbol.ct_eq(&-1)
}

#[cfg(all(
  test,
  feature = "p509",
  not(any(cpubits = "32", feature = "portable")),
  target_pointer_width = "64"
))]
mod tests {
  use super::*;
  use crate::field::Prime;
  use crate::p509::Params;
  use crate::prelude::*;

  use dash_dev::rng::RngSeeded;
  use rand_core::Rng;

  /// The modulus of the tests.
  type P = Prime<Params>;

  /// Returns the modulus.
  fn modulus() -> Uint<8> {
    *<P as ConstMontyParams<8>>::PARAMS.modulus().as_ref()
  }

  /// Returns `count` draws of eight words from `rng`.
  fn draws(rng: &mut RngSeeded, count: usize) -> Vec<Uint<8>> {
    (0..count)
      .map(|_| Uint::from_words(core::array::from_fn(|_| rng.next_u64())))
      .collect()
  }

  /// Returns the numbers of eight words at the edges of their range, then
  /// `count` draws.
  fn plain(count: usize) -> Vec<Uint<8>> {
    let (p, one, top) = (modulus(), Uint::ONE, Word::MAX << 63);
    let mut numbers = vec![
      Uint::ZERO,
      one,
      Uint::MAX,
      Uint::MAX.wrapping_sub(&one),
      Uint::from_word(Word::MAX),
      Uint::from_words([0, Word::MAX, 0, Word::MAX, 0, Word::MAX, 0, Word::MAX]),
      Uint::from_words([Word::MAX, 0, Word::MAX, 0, Word::MAX, 0, Word::MAX, 0]),
      Uint::from_words([0, 0, 0, 0, 0, 0, 0, top]),
      Uint::from_words([
        0,
        Word::MAX,
        Word::MAX,
        Word::MAX,
        Word::MAX,
        Word::MAX,
        Word::MAX,
        Word::MAX,
      ]),
      p,
      p.wrapping_sub(&one),
      p.wrapping_add(&one),
      // The sum of four elements, each the modulus less one.
      p.wrapping_sub(&one).wrapping_mul(&Uint::<1>::from_u64(4)),
    ];
    numbers.extend(draws(&mut RngSeeded(1), count));
    numbers
  }

  /// Returns the numbers below the modulus at the edges of their range, then
  /// `count` draws.
  fn reduced(count: usize) -> Vec<Uint<8>> {
    let (p, one, half) = (modulus(), Uint::ONE, modulus().shr_vartime(1));
    let mut numbers = vec![
      Uint::ZERO,
      one,
      p.wrapping_sub(&one),
      p.wrapping_sub(&one).wrapping_sub(&one),
      half,
      half.wrapping_add(&one),
      Uint::from_word(Word::MAX),
      Uint::from_words([0, 0, 0, 0, 0, 0, 0, 1 << 60]),
      Uint::from_words([
        Word::MAX,
        Word::MAX,
        Word::MAX,
        Word::MAX,
        Word::MAX,
        Word::MAX,
        Word::MAX,
        (1 << 60) - 1,
      ]),
      Uint::from_words([0, Word::MAX, 0, Word::MAX, 0, Word::MAX, 0, (1 << 60) - 1]),
    ];
    let draws = draws(&mut RngSeeded(2), count);
    numbers.extend(
      draws
        .iter()
        .map(|draw| draw.rem_vartime(P::PARAMS.modulus().as_nz_ref())),
    );
    numbers
  }

  /// Leaves in `out` the product of `a` and `b`, in portable code.
  fn multiply(out: &mut Wide<8>, a: &Uint<8>, b: &Uint<8>) {
    let [a, b] = [a, b].map(|words| ConstMontyForm::<P, 8>::from_montgomery(*words));
    portable::wide_product(out, [&a], [&b]);
  }

  /// Returns the negative of `wide`.
  fn negative(wide: &Wide<8>) -> Wide<8> {
    let mut negative = Wide::default();
    portable::wide_sub(&mut negative, wide);
    negative
  }

  /// The sum, the difference and the product of the kernel are those of
  /// portable code, for every pair of numbers below the modulus.
  #[rstest::rstest]
  fn modular_kernels_match_portable_code() {
    let Some(kernel) = KERNEL.as_ref() else {
      return;
    };
    let numbers = reduced(48);
    for a in &numbers {
      for b in &numbers {
        let forms = [a, b].map(|words| ConstMontyForm::<P, 8>::from_montgomery(*words));
        for (name, op, expected) in [
          ("add", kernel.add, forms[0].add(&forms[1])),
          ("sub", kernel.sub, forms[0].sub(&forms[1])),
          ("mul", kernel.mul, forms[0].mul(&forms[1])),
        ] {
          let mut out = [0; 8];
          op(&mut out, a.as_words(), b.as_words(), &Modulus::<P, 8>::WORDS);
          assert_eq!(&out, expected.as_montgomery().as_words(), "{name} of {a} and {b}");
        }
      }
    }
  }

  /// The plain sums, differences and products of the kernel are those of
  /// portable code, for every pair of numbers.
  #[rstest::rstest]
  fn plain_kernels_match_portable_code() {
    let Some(kernel) = KERNEL.as_ref() else {
      return;
    };
    let numbers = plain(24);
    for a in &numbers {
      for b in &numbers {
        let (mut sum, mut words, mut expected) = ([0; 8], [0; 16], Wide::default());
        (kernel.sum)(&mut sum, a.as_words(), b.as_words());
        assert_eq!(&sum, a.wrapping_add(b).as_words(), "sum of {a} and {b}");
        (kernel.product)(&mut words, a.as_words(), b.as_words());
        multiply(&mut expected, a, b);
        assert_eq!(words.as_slice(), expected.0.as_flattened(), "product of {a} and {b}");
      }
    }
    let numbers = plain(4);
    let wides: Vec<_> = numbers
      .iter()
      .flat_map(|low| numbers.iter().map(|high| Wide([low.to_words(), high.to_words()])))
      .collect();
    for a in &wides {
      for b in &wides {
        for (name, op, portable) in [
          ("sum", kernel.wide_add, portable::wide_add as fn(&mut Wide<8>, &Wide<8>)),
          ("difference", kernel.wide_sub, portable::wide_sub),
        ] {
          let (mut out, mut expected) = (a.clone(), a.clone());
          portable(&mut expected, b);
          if let (Ok(acc), Ok(rhs)) = (out.0.as_flattened_mut().try_into(), b.0.as_flattened().try_into()) {
            op(acc, rhs);
          }
          assert_eq!(out, expected, "{name} of {a:?} and {b:?}");
        }
      }
    }
  }

  /// The reduction of the kernel is that of portable code, out to the bound
  /// on either side of zero.
  #[rstest::rstest]
  fn reduce_kernel_matches_portable_code() {
    let Some(kernel) = KERNEL.as_ref() else {
      return;
    };
    let (p, terms) = (modulus(), wide_terms::<P, 8>());
    let assert_reduces = |wide: &Wide<8>| {
      let mut out = [0; 8];
      if let Ok(words) = wide.0.as_flattened().try_into() {
        (kernel.reduce)(&mut out, words, &Modulus::<P, 8>::WORDS);
      }
      let expected = portable::reduce::<P, 8>(wide);
      assert_eq!(&out, expected.as_montgomery().as_words(), "reduction of {wide:?}");
      out
    };
    // The bound is the square of the modulus, `terms` times.
    let (mut bound, mut inside) = (Wide::default(), Wide::default());
    multiply(&mut bound, &p, &p.wrapping_mul(&Uint::<1>::from_u64(terms as u64)));
    let below = Uint::from_words(bound.0[1]).wrapping_sub(&Uint::ONE).to_words();
    let most = p.wrapping_sub(&Uint::ONE);
    multiply(
      &mut inside,
      &most,
      &most.wrapping_mul(&Uint::<1>::from_u64(terms as u64)),
    );
    let mut wides = vec![Wide::default(), bound.clone(), inside];
    for low in plain(24) {
      wides.extend([[0; 8], [0, 0, 0, 0, 0, 0, 0, 1], below].map(|high| Wide([low.to_words(), high])));
    }
    let numbers = reduced(8);
    for a in &numbers {
      for b in &numbers {
        let mut product = Wide::default();
        multiply(&mut product, a, b);
        wides.push(product);
      }
    }
    for wide in &wides {
      assert_reduces(wide);
      assert_reduces(&negative(wide));
    }
    assert_eq!(assert_reduces(&bound), [0; 8]);
    assert_eq!(assert_reduces(&negative(&bound)), [0; 8]);
    // Sums of products of either sign, against the forms of their terms.
    let mut rng = RngSeeded(3);
    for trial in 0..96 {
      let (mut sum, mut expected) = (Wide::default(), ConstMontyForm::<P, 8>::ZERO);
      for _ in 0..=trial % terms {
        let (mut product, factors) = (Wide::default(), draws(&mut rng, 2));
        let [a, b] = [0, 1].map(|i| factors[i].rem_vartime(P::PARAMS.modulus().as_nz_ref()));
        multiply(&mut product, &a, &b);
        let term = ConstMontyForm::from_montgomery(a).mul(&ConstMontyForm::from_montgomery(b));
        if rng.next_u64().is_multiple_of(2) {
          portable::wide_add(&mut sum, &product);
          expected = expected.add(&term);
        } else {
          portable::wide_sub(&mut sum, &product);
          expected = expected.sub(&term);
        }
      }
      assert_eq!(&assert_reduces(&sum), expected.as_montgomery().as_words());
    }
  }
}
