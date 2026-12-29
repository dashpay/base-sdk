//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Arithmetic of a prime field of eight words for AArch64.

use super::kernel::Kernel;

use core::arch::asm;

/// The words of a modulus under `2^510`, then the negative of its inverse
/// modulo `2^64`.
type Modulus = [u64; 9];

/// The arithmetic of this module.
pub(super) const KERNEL: Kernel = Kernel {
  add,
  sub,
  mul,
  sum,
  product,
  reduce,
  wide_add,
  wide_sub,
};

/// Loads the eight words at `$base + $at` into `$r0..$r7`.
#[rustfmt::skip]
macro_rules! load {
  (
    $base:literal + $at:literal;
    $r0:literal $r1:literal $r2:literal $r3:literal $r4:literal $r5:literal $r6:literal $r7:literal
  ) => {
    concat!(
      "ldp ", $r0, ", ", $r1, ", [", $base, ", #", $at, "]\n",
      "ldp ", $r2, ", ", $r3, ", [", $base, ", #", $at, " + 16]\n",
      "ldp ", $r4, ", ", $r5, ", [", $base, ", #", $at, " + 32]\n",
      "ldp ", $r6, ", ", $r7, ", [", $base, ", #", $at, " + 48]\n",
    )
  };
}

/// Sets the eight words `$d` to the eight words `$a` through `$first` with the
/// eight words `$b`, then `$rest` for each word above the lowest.
macro_rules! chain {
  (
    $first:literal $rest:literal;
    $d0:literal $($d:literal)+; $a0:literal $($a:literal)+; $b0:literal $($b:literal)+
  ) => {
    concat!(
      $first, " ", $d0, ", ", $a0, ", ", $b0, "\n",
      $($rest, " ", $d, ", ", $a, ", ", $b, "\n"),+
    )
  };
}

/// Adds `x30` times the eight words `x3..x10` to the nine words of
/// `$w0..$w7` and `$top`, and leaves the eight words above the lowest in
/// `$w0..$w7`. `$first` takes the lowest word and leaves its carry.
///
/// The sum is under `2^576` at every use and takes nine words. The low
/// halves leave a carry of one bit for the ninth word, and the high halves
/// end in that word with no carry.
#[rustfmt::skip]
macro_rules! row {
  (
    $first:expr; $top:literal;
    $w0:literal $w1:literal $w2:literal $w3:literal $w4:literal $w5:literal $w6:literal $w7:literal
  ) => {
    concat!(
      $first,
      "mul x0, x4, x30\n", "adcs ", $w0, ", ", $w1, ", x0\n",
      "mul x0, x5, x30\n", "adcs ", $w1, ", ", $w2, ", x0\n",
      "mul x0, x6, x30\n", "adcs ", $w2, ", ", $w3, ", x0\n",
      "mul x0, x7, x30\n", "adcs ", $w3, ", ", $w4, ", x0\n",
      "mul x0, x8, x30\n", "adcs ", $w4, ", ", $w5, ", x0\n",
      "mul x0, x9, x30\n", "adcs ", $w5, ", ", $w6, ", x0\n",
      "mul x0, x10, x30\n", "adcs ", $w6, ", ", $w7, ", x0\n",
      "adc ", $w7, ", ", $top, ", xzr\n",
      "umulh x0, x3, x30\n", "adds ", $w0, ", ", $w0, ", x0\n",
      "umulh x0, x4, x30\n", "adcs ", $w1, ", ", $w1, ", x0\n",
      "umulh x0, x5, x30\n", "adcs ", $w2, ", ", $w2, ", x0\n",
      "umulh x0, x6, x30\n", "adcs ", $w3, ", ", $w3, ", x0\n",
      "umulh x0, x7, x30\n", "adcs ", $w4, ", ", $w4, ", x0\n",
      "umulh x0, x8, x30\n", "adcs ", $w5, ", ", $w5, ", x0\n",
      "umulh x0, x9, x30\n", "adcs ", $w6, ", ", $w6, ", x0\n",
      "umulh x0, x10, x30\n", "adc ", $w7, ", ", $w7, ", x0\n",
    )
  };
}

/// Adds the factor in `x3..x10` times the word at `x1 + $at` to the high
/// words `x11..x17` and `x20`, and leaves the lowest word of the sum in
/// `$low`.
macro_rules! product_row {
  ($at:literal $low:literal) => {
    concat!(
      "ldr x30, [x1, #", $at, "]\n",
      row!(
        concat!("mul x0, x3, x30\n", "adds ", $low, ", x11, x0\n"); "xzr";
        "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"
      ),
    )
  };
}

/// Adds the multiple of the modulus in `x3..x10` that clears the lowest of
/// the nine words of `x21..x28` and `$top`, and takes the sum down by one
/// word. `$inverse` holds the negative of the inverse of the modulus.
///
/// The lowest word and the low half of its multiple sum to zero modulo
/// `2^64`. Their carry is one for a lowest word other than zero, which `cmp`
/// leaves.
macro_rules! redc_row {
  ($inverse:literal $top:literal) => {
    concat!(
      "mul x30, x21, ", $inverse, "\n",
      row!("cmp x21, #1\n"; $top; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"),
    )
  };
}

/// Adds the factor in `x11..x17` and `x20` times the word at `x1 + $at` to
/// `x21..x28`, with the ninth word of the sum in `x2`. Then takes the nine
/// words down by one word through [`redc_row`], with the inverse at `sp`.
///
/// The eight words are under twice the modulus ahead of each row, a number
/// under `2^511`. With one word times a factor under `2^510` they are under
/// `2^575`, so the high halves end in the ninth word with no carry.
macro_rules! mul_row {
  ($at:literal) => {
    concat!(
      "ldr x30, [x1, #", $at, "]\n",
      "mul x0, x11, x30\n", "adds x21, x21, x0\n",
      "mul x0, x12, x30\n", "adcs x22, x22, x0\n",
      "mul x0, x13, x30\n", "adcs x23, x23, x0\n",
      "mul x0, x14, x30\n", "adcs x24, x24, x0\n",
      "mul x0, x15, x30\n", "adcs x25, x25, x0\n",
      "mul x0, x16, x30\n", "adcs x26, x26, x0\n",
      "mul x0, x17, x30\n", "adcs x27, x27, x0\n",
      "mul x0, x20, x30\n", "adcs x28, x28, x0\n",
      "adc x2, xzr, xzr\n",
      "umulh x0, x11, x30\n", "adds x22, x22, x0\n",
      "umulh x0, x12, x30\n", "adcs x23, x23, x0\n",
      "umulh x0, x13, x30\n", "adcs x24, x24, x0\n",
      "umulh x0, x14, x30\n", "adcs x25, x25, x0\n",
      "umulh x0, x15, x30\n", "adcs x26, x26, x0\n",
      "umulh x0, x16, x30\n", "adcs x27, x27, x0\n",
      "umulh x0, x17, x30\n", "adcs x28, x28, x0\n",
      "umulh x0, x20, x30\n", "adc x2, x2, x0\n",
      "ldr x0, [sp]\n",
      redc_row!("x0" "x2"),
    )
  };
}

/// Adds the modulus in `x3..x10` to the low words where `x30` is all ones,
/// and nothing where it is zero. The carry of a sum that was below zero
/// drops with the offset of two's complement.
#[rustfmt::skip]
macro_rules! add_masked_modulus {
  () => {
    concat!(
      "and x0, x3, x30\n", "adds x21, x21, x0\n", "and x0, x4, x30\n", "adcs x22, x22, x0\n",
      "and x0, x5, x30\n", "adcs x23, x23, x0\n", "and x0, x6, x30\n", "adcs x24, x24, x0\n",
      "and x0, x7, x30\n", "adcs x25, x25, x0\n", "and x0, x8, x30\n", "adcs x26, x26, x0\n",
      "and x0, x9, x30\n", "adcs x27, x27, x0\n", "and x0, x10, x30\n", "adc x28, x28, x0\n",
    )
  };
}

/// Takes the modulus in `x3..x10` from the low words where that leaves no
/// borrow, for low words under twice the modulus.
macro_rules! finish {
  () => {
    concat!(
      chain!(
        "subs" "sbcs"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20";
        "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"
      ),
      "csel x21, x11, x21, cs\n", "csel x22, x12, x22, cs\n", "csel x23, x13, x23, cs\n", "csel x24, x14, x24, cs\n",
      "csel x25, x15, x25, cs\n", "csel x26, x16, x26, cs\n", "csel x27, x17, x27, cs\n", "csel x28, x20, x28, cs\n",
    )
  };
}

/// Runs `$body` with `$x0`, `$x1` and `$x2` in the registers of those names.
/// The low words go to `$out`, and the high words after them for a `wide`
/// result.
macro_rules! kernel {
  (narrow $out:expr; $x0:expr, $x1:expr, $x2:expr; $($stack:ident)?; $($body:expr),+ $(,)?) => {
    kernel!(
      @run $x0, $x1, $x2; $($stack)?; $($body),+;
      lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
      lateout("x15") _, lateout("x16") _, lateout("x17") _, lateout("x20") _,
      lateout("x21") $out[0], lateout("x22") $out[1], lateout("x23") $out[2], lateout("x24") $out[3],
      lateout("x25") $out[4], lateout("x26") $out[5], lateout("x27") $out[6], lateout("x28") $out[7],
    )
  };
  (wide $out:expr; $x0:expr, $x1:expr, $x2:expr; $($stack:ident)?; $($body:expr),+ $(,)?) => {
    kernel!(
      @run $x0, $x1, $x2; $($stack)?; $($body),+;
      lateout("x11") $out[8], lateout("x12") $out[9], lateout("x13") $out[10], lateout("x14") $out[11],
      lateout("x15") $out[12], lateout("x16") $out[13], lateout("x17") $out[14], lateout("x20") $out[15],
      lateout("x21") $out[0], lateout("x22") $out[1], lateout("x23") $out[2], lateout("x24") $out[3],
      lateout("x25") $out[4], lateout("x26") $out[5], lateout("x27") $out[6], lateout("x28") $out[7],
    )
  };
  (@run $x0:expr, $x1:expr, $x2:expr; $($stack:ident)?; $($body:expr),+; $($results:tt)+) => {
    // SAFETY: the pointers are valid for the words the body loads. The body
    // names every register it writes, and stores nothing but a word of its
    // own on the stack, which it leaves as it found it.
    unsafe {
      asm!(
        $($body,)+
        inout("x0") $x0 => _, inout("x1") $x1 => _, inout("x2") $x2 => _,
        lateout("x3") _, lateout("x4") _, lateout("x5") _, lateout("x6") _,
        lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
        $($results)+
        lateout("x30") _,
        options(pure, readonly $(, $stack)?),
      )
    }
  };
}

/// Returns `a + b` modulo `m` in `out`, for terms below `m`.
#[inline]
fn add(out: &mut [u64; 8], a: &[u64; 8], b: &[u64; 8], m: &Modulus) {
  kernel!(
    narrow out; a.as_ptr(), b.as_ptr(), m.as_ptr(); nostack;
    load!("x0" + "0"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"),
    load!("x1" + "0"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"),
    load!("x2" + "0"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    // Two terms below a modulus under `2^510` leave no carry.
    chain!(
      "adds" "adcs"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28";
      "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"
    ),
    finish!(),
  );
}

/// Returns `a - b` modulo `m` in `out`, for terms below `m`.
#[inline]
fn sub(out: &mut [u64; 8], a: &[u64; 8], b: &[u64; 8], m: &Modulus) {
  kernel!(
    narrow out; a.as_ptr(), b.as_ptr(), m.as_ptr(); nostack;
    load!("x0" + "0"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"),
    load!("x1" + "0"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"),
    load!("x2" + "0"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    chain!(
      "subs" "sbcs"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28";
      "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"
    ),
    // All ones for a borrow.
    "csetm x30, cc",
    add_masked_modulus!(),
  );
}

/// Returns `a + b` modulo `2^512` in `out`.
#[inline]
fn sum(out: &mut [u64; 8], a: &[u64; 8], b: &[u64; 8]) {
  kernel!(
    narrow out; a.as_ptr(), b.as_ptr(), 0u64; nostack;
    load!("x0" + "0"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"),
    load!("x1" + "0"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    chain!(
      "adds" "adcs"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28";
      "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"
    ),
  );
}

/// Adds `rhs` to `acc` modulo `2^1024`.
#[inline]
fn wide_add(acc: &mut [u64; 16], rhs: &[u64; 16]) {
  kernel!(
    wide acc; acc.as_ptr(), rhs.as_ptr(), 0u64; nostack;
    load!("x0" + "0"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"),
    load!("x0" + "64"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"),
    load!("x1" + "0"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    chain!(
      "adds" "adcs"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28";
      "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"
    ),
    load!("x1" + "64"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    chain!(
      "adcs" "adcs"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20";
      "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"
    ),
  );
}

/// Takes `rhs` from `acc` modulo `2^1024`.
#[inline]
fn wide_sub(acc: &mut [u64; 16], rhs: &[u64; 16]) {
  kernel!(
    wide acc; acc.as_ptr(), rhs.as_ptr(), 0u64; nostack;
    load!("x0" + "0"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"),
    load!("x0" + "64"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"),
    load!("x1" + "0"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    chain!(
      "subs" "sbcs"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28";
      "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"
    ),
    load!("x1" + "64"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    chain!(
      "sbcs" "sbcs"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20";
      "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"
    ),
  );
}

/// Returns the sixteen words of `a * b` in `out`.
///
/// # References
///
/// - Algorithm 14.12, "Handbook of Applied Cryptography" <https://cacr.uwaterloo.ca/hac/about/chap14.pdf>
#[inline(never)]
fn product(out: &mut [u64; 16], a: &[u64; 8], b: &[u64; 8]) {
  kernel!(
    wide out; a.as_ptr(), b.as_ptr(), 0u64; nostack;
    load!("x0" + "0"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    "mov x11, xzr", "mov x12, xzr", "mov x13, xzr", "mov x14, xzr",
    "mov x15, xzr", "mov x16, xzr", "mov x17, xzr", "mov x20, xzr",
    product_row!("0" "x21"), product_row!("8" "x22"), product_row!("16" "x23"), product_row!("24" "x24"),
    product_row!("32" "x25"), product_row!("40" "x26"), product_row!("48" "x27"), product_row!("56" "x28"),
  );
}

/// Returns `wide / 2^512` modulo `m` in `out`, for a number in two's
/// complement within `m * 2^512` of zero.
///
/// The low words and their multiples of `m` sum to `2^512` times a number
/// that is at most `m`. The high words lie from `-m` to under `m`, so the
/// sum is under `2 * m` once a sum below zero takes `m`.
///
/// # References
///
/// - Algorithm 14.32, "Montgomery reduction", "Handbook of Applied Cryptography" <https://cacr.uwaterloo.ca/hac/about/chap14.pdf>
#[inline(never)]
fn reduce(out: &mut [u64; 8], wide: &[u64; 16], m: &Modulus) {
  kernel!(
    narrow out; wide.as_ptr(), 0u64, m.as_ptr(); nostack;
    load!("x0" + "0"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"),
    load!("x0" + "64"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"),
    load!("x2" + "0"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    "ldr x1, [x2, #64]",
    redc_row!("x1" "xzr"), redc_row!("x1" "xzr"), redc_row!("x1" "xzr"), redc_row!("x1" "xzr"),
    redc_row!("x1" "xzr"), redc_row!("x1" "xzr"), redc_row!("x1" "xzr"), redc_row!("x1" "xzr"),
    chain!(
      "adds" "adcs"; "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28";
      "x21" "x22" "x23" "x24" "x25" "x26" "x27" "x28"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"
    ),
    // All ones for high words below zero.
    "asr x30, x20, #63",
    add_masked_modulus!(),
    finish!(),
  );
}

/// Returns `a * b / 2^512` modulo `m` in `out`, for factors below `m`.
///
/// # References
///
/// - Section 5, "The Coarsely Integrated Operand Scanning (CIOS) Method", "Analyzing and Comparing Montgomery Multiplication Algorithms", IEEE Micro 16 (1996) <https://www.microsoft.com/en-us/research/wp-content/uploads/1996/01/j37acmon.pdf>
/// - Note 14.37, "partial justification of Algorithm 14.36", "Handbook of Applied Cryptography" <https://cacr.uwaterloo.ca/hac/about/chap14.pdf>
#[inline(never)]
fn mul(out: &mut [u64; 8], a: &[u64; 8], b: &[u64; 8], m: &Modulus) {
  kernel!(
    narrow out; a.as_ptr(), b.as_ptr(), m.as_ptr(); ;
    // The rows fill every register, so the inverse waits on the stack.
    "ldr x30, [x2, #64]",
    "str x30, [sp, #-16]!",
    load!("x0" + "0"; "x11" "x12" "x13" "x14" "x15" "x16" "x17" "x20"),
    load!("x2" + "0"; "x3" "x4" "x5" "x6" "x7" "x8" "x9" "x10"),
    "mov x21, xzr", "mov x22, xzr", "mov x23, xzr", "mov x24, xzr",
    "mov x25, xzr", "mov x26, xzr", "mov x27, xzr", "mov x28, xzr",
    mul_row!("0"), mul_row!("8"), mul_row!("16"), mul_row!("24"),
    mul_row!("32"), mul_row!("40"), mul_row!("48"), mul_row!("56"),
    "add sp, sp, #16",
    finish!(),
  );
}

#[cfg(all(test, feature = "p509"))]
mod tests {
  use super::*;
  use crate::field::Prime;
  use crate::p509::Params;
  use crate::prelude::*;

  use crypto_bigint::modular::ConstMontyParams;
  use crypto_bigint::{U1024, U512};
  use dash_dev::rng::RngSeeded;
  use rand_core::Rng;
  use rstest::rstest;

  /// The prime of BLS24-509.
  fn p509() -> U512 {
    *<Prime<Params> as ConstMontyParams<8>>::PARAMS.modulus().as_ref()
  }

  /// `2^510 - 1`, the greatest modulus of a kernel. Its inverse is one.
  fn greatest() -> U512 {
    U512::MAX >> 2
  }

  /// `2^509 + 1`, a modulus whose negative inverse is all ones.
  fn sparse() -> U512 {
    (U512::ONE << 509) | U512::ONE
  }

  /// An odd modulus under `2^510` that depends on `seed` alone.
  fn drawn(seed: u64) -> U512 {
    (U512::from_words(draw(&mut RngSeeded(seed))) >> 2) | U512::ONE
  }

  /// The words of `m` as a kernel takes them, with the inverse of its lowest
  /// word by Newton's iteration.
  fn modulus_words(m: &U512) -> [u64; 9] {
    let words = m.to_words();
    let inverse = (0..6).fold(words[0], |inverse, _| {
      inverse.wrapping_mul(2u64.wrapping_sub(words[0].wrapping_mul(inverse)))
    });
    core::array::from_fn(|index| words.get(index).copied().unwrap_or(inverse.wrapping_neg()))
  }

  /// Eight words that carries travel far in, or eight even draws.
  fn draw(rng: &mut RngSeeded) -> [u64; 8] {
    let even = rng.next_u64().is_multiple_of(4);
    core::array::from_fn(|_| match (even, rng.next_u64() % 4) {
      (false, 0) => 0,
      (false, 1) => u64::MAX,
      (false, 2) => rng.next_u64() % 3,
      _ => rng.next_u64(),
    })
  }

  /// Numbers of eight words, with those at the ends of the range and of
  /// each word.
  fn numbers(rng: &mut RngSeeded, count: usize) -> Vec<U512> {
    let mut numbers = vec![
      U512::ZERO,
      U512::ONE,
      U512::MAX,
      U512::MAX.wrapping_sub(&U512::ONE),
      U512::ONE << 511,
      U512::MAX << 64,
      U512::MAX >> 64,
      U512::from_words([u64::MAX, 0, u64::MAX, 0, u64::MAX, 0, u64::MAX, 0]),
      U512::from_words([0, u64::MAX, 0, u64::MAX, 0, u64::MAX, 0, u64::MAX]),
      p509(),
      p509() << 1,
      p509().wrapping_sub(&U512::ONE) << 2,
    ];
    numbers.extend((0..count).map(|_| U512::from_words(draw(rng))));
    numbers
  }

  /// Numbers below `m`, with those at the ends of the range.
  fn below(m: &U512, rng: &mut RngSeeded, count: usize) -> Vec<U512> {
    let (modulus, half) = (m.to_nz().unwrap(), *m >> 1);
    let mut numbers = vec![
      U512::ZERO,
      U512::ONE,
      m.wrapping_sub(&U512::ONE),
      m.wrapping_sub(&U512::from_u8(2)),
      half,
      half.wrapping_add(&U512::ONE),
      U512::MAX.wrapping_shr_vartime(64).rem_vartime(&modulus),
    ];
    // Draws under the bits of the modulus keep their runs of ones and zeros.
    let bits = U512::MAX >> (512 - m.bit_width_vartime());
    numbers.extend((0..count).map(|_| (U512::from_words(draw(rng)) & bits).rem_vartime(&modulus)));
    numbers
  }

  /// The sixteen words of `low + high * 2^512`.
  fn wide_words(low: &U512, high: &U512) -> [u64; 16] {
    core::array::from_fn(|index| {
      low
        .to_words()
        .into_iter()
        .chain(high.to_words())
        .nth(index)
        .unwrap_or(0)
    })
  }

  /// Asserts that `out` is the number below `m` that `wide / 2^512` is
  /// modulo `m`, for a `wide` in two's complement that is at least
  /// `-m * 2^512`.
  fn assert_montgomery(out: &[u64; 8], wide: &[u64; 16], m: &U512) {
    let (modulus, out) = (m.to_nz().unwrap(), U512::from_words(*out));
    assert!(out < *m, "{wide:x?}");
    let mut number = U1024::from_words(*wide);
    if wide[15] >> 63 == 1 {
      number = number.wrapping_add(&U1024::from_words(wide_words(&U512::ZERO, m)));
    }
    let shifted = U1024::from_words(wide_words(&U512::ZERO, &out));
    assert_eq!(shifted.rem_vartime(&modulus), number.rem_vartime(&modulus), "{wide:x?}");
  }

  /// The sums, the differences and the Montgomery products of numbers below a
  /// modulus are those of the integers.
  #[rstest]
  fn modular_arithmetic_is_of_the_integers(
    #[values(p509(), greatest(), sparse(), U512::from_u8(3), drawn(1), drawn(2), drawn(3))] m: U512,
  ) {
    let (modulus, words) = (m.to_nz().unwrap(), modulus_words(&m));
    let numbers = below(&m, &mut RngSeeded(m.to_words()[0]), 57);
    for a in &numbers {
      for b in &numbers {
        let mut out = [0; 8];
        add(&mut out, a.as_words(), b.as_words(), &words);
        assert_eq!(U512::from_words(out), a.add_mod(b, &modulus), "{a} + {b}");
        sub(&mut out, a.as_words(), b.as_words(), &words);
        assert_eq!(U512::from_words(out), a.sub_mod(b, &modulus), "{a} - {b}");
        mul(&mut out, a.as_words(), b.as_words(), &words);
        let (low, high) = a.widening_mul(b);
        assert_montgomery(&out, &wide_words(&low, &high), &m);
      }
      let mut out = [0; 8];
      mul(&mut out, a.as_words(), a.as_words(), &words);
      let (low, high) = a.widening_mul(a);
      assert_montgomery(&out, &wide_words(&low, &high), &m);
    }
  }

  /// The reduction of a number in two's complement is its quotient by the
  /// Montgomery radix, out to the modulus times the radix on either side.
  #[rstest]
  fn reduction_is_of_the_integers(
    #[values(p509(), greatest(), sparse(), U512::from_u8(3), drawn(1), drawn(2), drawn(3))] m: U512,
  ) {
    let (words, rng) = (modulus_words(&m), &mut RngSeeded(m.to_words()[7]));
    let assert_reduces = |wide: &[u64; 16]| {
      let mut out = [0; 8];
      reduce(&mut out, wide, &words);
      assert_montgomery(&out, wide, &m);
    };
    // The low words `m` leave the most that the multiples of `m` carry.
    let mut lows = numbers(rng, 28);
    lows.extend([m, m.wrapping_sub(&U512::ONE), m.wrapping_add(&U512::ONE)]);
    for high in below(&m, rng, 25) {
      for low in &lows {
        assert_reduces(&wide_words(low, &high));
        // The high words from `-m` to `-1`.
        assert_reduces(&wide_words(low, &high.not()));
      }
    }
    // Sums of squares of `m - 1` of either sign, to the bound of the seam.
    let most = m.wrapping_sub(&U512::ONE);
    let (low, high) = most.widening_mul(&most);
    let square = U1024::from_words(wide_words(&low, &high));
    let terms = U512::MAX
      .wrapping_div_vartime(&m.to_nz().unwrap())
      .min(U512::from_u8(12));
    let (mut above, mut under) = (U1024::ZERO, U1024::ZERO);
    for _ in 0..terms.to_words()[0] {
      (above, under) = (above.wrapping_add(&square), under.wrapping_sub(&square));
      assert_reduces(&above.to_words());
      assert_reduces(&under.to_words());
    }
  }

  /// The sums, the differences and the products of whole numbers are those
  /// of the integers.
  #[test]
  fn plain_arithmetic_is_of_the_integers() {
    let numbers = numbers(&mut RngSeeded(4), 52);
    for (index, a) in numbers.iter().enumerate() {
      for b in &numbers {
        let mut out = [0; 8];
        sum(&mut out, a.as_words(), b.as_words());
        assert_eq!(U512::from_words(out), a.wrapping_add(b), "{a} + {b}");
        let mut out = [0; 16];
        product(&mut out, a.as_words(), b.as_words());
        let (low, high) = a.widening_mul(b);
        assert_eq!(out, wide_words(&low, &high), "{a} * {b}");
        // The product and a pair of the numbers make two numbers of
        // sixteen words.
        let wide = wide_words(b, &numbers[(index + 1) % numbers.len()]);
        let (left, right) = (U1024::from_words(out), U1024::from_words(wide));
        let mut sum = out;
        wide_add(&mut sum, &wide);
        assert_eq!(U1024::from_words(sum), left.wrapping_add(&right), "{left} + {right}");
        let mut difference = out;
        wide_sub(&mut difference, &wide);
        assert_eq!(
          U1024::from_words(difference),
          left.wrapping_sub(&right),
          "{left} - {right}"
        );
        // The difference from the sum gives the first term back.
        wide_sub(&mut sum, &wide);
        assert_eq!(sum, out, "{left} + {right} - {right}");
        let mut difference = wide;
        wide_sub(&mut difference, &out);
        assert_eq!(
          U1024::from_words(difference),
          right.wrapping_sub(&left),
          "{right} - {left}"
        );
      }
    }
  }
}
