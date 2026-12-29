//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Arithmetic of a prime field of eight words for x86-64 with MULX and ADX.

use super::kernel::Kernel;

use core::arch::{asm, naked_asm};
use core::mem::MaybeUninit;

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

/// Expands `$first` for the lowest word of the number in `rax` and `r8` to
/// `r14`, and `$rest` for the seven above, each with its word at `$at`.
macro_rules! words {
  ($first:literal $rest:literal $at:literal) => {
    words!($first $rest $at; "rax" "r8" "r9" "r10" "r11" "r12" "r13" "r14")
  };
  (
    $first:literal $rest:literal $at:literal;
    $r0:literal $r1:literal $r2:literal $r3:literal $r4:literal $r5:literal $r6:literal $r7:literal
  ) => {
    concat!(
      $first, " ", $r0, ", [", $at, "]\n", $rest, " ", $r1, ", [", $at, " + 8]\n",
      $rest, " ", $r2, ", [", $at, " + 16]\n", $rest, " ", $r3, ", [", $at, " + 24]\n",
      $rest, " ", $r4, ", [", $at, " + 32]\n", $rest, " ", $r5, ", [", $at, " + 40]\n",
      $rest, " ", $r6, ", [", $at, " + 48]\n", $rest, " ", $r7, ", [", $at, " + 56]\n",
    )
  };
}

/// Stores the number in `rax` and `r8` to `r14` at `$at`.
#[rustfmt::skip]
macro_rules! store {
  ($at:literal) => {
    concat!(
      "mov [", $at, "], rax\n", "mov [", $at, " + 8], r8\n", "mov [", $at, " + 16], r9\n",
      "mov [", $at, " + 24], r10\n", "mov [", $at, " + 32], r11\n", "mov [", $at, " + 40], r12\n",
      "mov [", $at, " + 48], r13\n", "mov [", $at, " + 56], r14\n",
    )
  };
}

/// Adds the modulus at `rsi` to the number where `rcx` is below zero. The
/// number waits in the eight words at `$spare` for the sum to give way to it
/// elsewhere.
macro_rules! add_modulus_if_negative {
  ($spare:literal) => {
    concat!(store!($spare), words!("add" "adc" "rsi"), "test rcx, rcx\n", words!("cmovns" "cmovns" $spare))
  };
}

/// Takes the modulus at `rsi` from the number where that leaves no borrow.
/// The number waits at `$spare` as in `add_modulus_if_negative`.
macro_rules! finish {
  ($spare:literal) => {
    concat!(store!($spare), words!("sub" "sbb" "rsi"), words!("cmovc" "cmovc" $spare))
  };
}

/// Runs `$body` on the number of the words of `$a`, with eight spare words
/// at `rdi`, and leaves the number in `$out`.
///
/// A result leaves in registers. A store of eight words that a wider load
/// follows would hold that load back.
macro_rules! narrow {
  ($out:expr, $a:expr; $($body:expr),+; $($operand:tt)*) => {{
    let mut spare = MaybeUninit::<[u64; 8]>::uninit();
    // SAFETY: the pointers are valid for the words the body reads or writes,
    // and the body leaves the stack alone.
    unsafe {
      asm!(
        $($body,)+
        in("rdi") spare.as_mut_ptr(),
        inout("rax") $a[0] => $out[0], inout("r8") $a[1] => $out[1], inout("r9") $a[2] => $out[2],
        inout("r10") $a[3] => $out[3], inout("r11") $a[4] => $out[4], inout("r12") $a[5] => $out[5],
        inout("r13") $a[6] => $out[6], inout("r14") $a[7] => $out[7],
        $($operand)*
        options(nostack),
      )
    }
  }};
}

/// Returns `a + b` modulo `m` in `out`, for terms below `m`.
#[inline(always)]
fn add(out: &mut [u64; 8], a: &[u64; 8], b: &[u64; 8], m: &Modulus) {
  narrow!(out, a; words!("add" "adc" "rcx"), finish!("rdi"); in("rcx") b.as_ptr(), in("rsi") m.as_ptr(),);
}

/// Returns `a - b` modulo `m` in `out`, for terms below `m`.
#[inline(always)]
fn sub(out: &mut [u64; 8], a: &[u64; 8], b: &[u64; 8], m: &Modulus) {
  narrow!(
    out, a;
    words!("sub" "sbb" "rcx"),
    // The borrow, as the sign of `rcx`.
    "sbb rcx, rcx",
    add_modulus_if_negative!("rdi");
    inout("rcx") b.as_ptr() => _, in("rsi") m.as_ptr(),
  );
}

/// Returns `a + b` modulo `2^512` in `out`.
#[inline(always)]
fn sum(out: &mut [u64; 8], a: &[u64; 8], b: &[u64; 8]) {
  narrow!(out, a; words!("add" "adc" "rcx"); in("rcx") b.as_ptr(),);
}

/// Expands to a function that takes `acc` through `$first` and `$rest` with
/// `rhs`, over the sixteen words of each.
macro_rules! wide {
  ($(#[$doc:meta])* $name:ident $first:literal $rest:literal) => {
    $(#[$doc])*
    #[inline(always)]
    fn $name(acc: &mut [u64; 16], rhs: &[u64; 16]) {
      // SAFETY: the pointers are valid for the words the body reads or
      // writes, and the body leaves the stack alone.
      unsafe {
        asm!(
          words!("mov" "mov" "rdi"), words!($first $rest "rcx"), store!("rdi"),
          words!("mov" "mov" "rdi + 64"), words!($rest $rest "rcx + 64"), store!("rdi + 64"),
          in("rdi") acc.as_mut_ptr(), in("rcx") rhs.as_ptr(),
          out("rax") _, out("r8") _, out("r9") _, out("r10") _,
          out("r11") _, out("r12") _, out("r13") _, out("r14") _,
          options(nostack),
        )
      }
    }
  };
}

wide!(
  /// Adds `rhs` to `acc` modulo `2^1024`.
  wide_add "add" "adc"
);

wide!(
  /// Takes `rhs` from `acc` modulo `2^1024`.
  wide_sub "sub" "sbb"
);

/// Expands `$row` for the eight words of a factor, each by its offset.
macro_rules! rows {
  ($row:ident) => {
    concat!(
      $row!("0"),
      $row!("8"),
      $row!("16"),
      $row!("24"),
      $row!("32"),
      $row!("40"),
      $row!("48"),
      $row!("56"),
    )
  };
}

/// Clears the number in `rax` and `r8` to `r14`.
#[rustfmt::skip]
macro_rules! zero {
  () => {
    concat!(
      "xor eax, eax\n", "xor r8d, r8d\n", "xor r9d, r9d\n", "xor r10d, r10d\n",
      "xor r11d, r11d\n", "xor r12d, r12d\n", "xor r13d, r13d\n", "xor r14d, r14d\n",
    )
  };
}

/// Adds the product of `rdx` and the eight words at `$at` to the number in
/// `rax` and `r8` to `r14`. The lowest word of the sum goes to `r15` and the
/// eight above it become the number. Spends `rbx` and the flags.
///
/// The sum stays below `2^576`, as `(2^512 - 1) * (2^64 - 1) + 2^512 - 1` is.
/// The table leaves the lowest word in the number for a store, and here it
/// stays in a register for the reduction to read.
///
/// # References
///
/// - Table 2, "Instruction sequence for Step 2", "New Instructions Supporting Large Integer Arithmetic on Intel Architecture Processors" <https://raw.githubusercontent.com/wiki/intel/intel-ipsec-mb/doc/ia-large-integer-arithmetic-paper.pdf>
#[rustfmt::skip]
macro_rules! diagonal {
  ($at:literal) => {
    concat!(
      "xor r15d, r15d\n",
      diagonal!($at, "0", "r15" "rax" "r8"), diagonal!($at, "8", "rax" "r8" "r9"),
      diagonal!($at, "16", "r8" "r9" "r10"), diagonal!($at, "24", "r9" "r10" "r11"),
      diagonal!($at, "32", "r10" "r11" "r12"), diagonal!($at, "40", "r11" "r12" "r13"),
      diagonal!($at, "48", "r12" "r13" "r14"),
      "mulx rbx, r13, [", $at, " + 56]\n", "adox r13, r14\n",
      // The highest word takes the carries of both chains.
      "mov r14d, 0\n", "adox r14, rbx\n", "adc r14, 0\n",
    )
  };
  ($at:literal, $offset:literal, $to:literal $word:literal $next:literal) => {
    concat!(
      "mulx rbx, ", $to, ", [", $at, " + ", $offset, "]\n",
      "adox ", $to, ", ", $word, "\n", "adcx ", $next, ", rbx\n",
    )
  };
}

/// Clears `r15` by a multiple of the modulus at `rsi`, which it adds to the
/// nine words in `r15`, `rax` and `r8` to `r14`. The sum must stay below
/// `2^576`. Spends `rdx`, `rbx`, `rbp` and the flags.
#[rustfmt::skip]
macro_rules! cancel {
  () => {
    concat!(
      "mov rdx, r15\n", "imul rdx, [rsi + 64]\n", "xor ebp, ebp\n",
      cancel!("0", "r15" "rax"), cancel!("8", "rax" "r8"), cancel!("16", "r8" "r9"),
      cancel!("24", "r9" "r10"), cancel!("32", "r10" "r11"), cancel!("40", "r11" "r12"),
      cancel!("48", "r12" "r13"), cancel!("56", "r13" "r14"),
      "adc r14, 0\n",
    )
  };
  ($offset:literal, $word:literal $next:literal) => {
    concat!(
      "mulx rbx, rbp, [rsi + ", $offset, "]\n",
      "adcx ", $word, ", rbp\n", "adox ", $next, ", rbx\n",
    )
  };
}

/// Expands to a naked function that runs `$body` with its third pointer in
/// `rcx`, and restores the registers its calling convention protects but for
/// `rbp`, which is up to the body.
///
/// The number leaves in registers a function may change. The words of `r12`,
/// `r13` and `r14` go to `rcx`, `rdx` and `rdi`.
macro_rules! naked {
  ($(#[$doc:meta])* fn $name:ident($a:ty, $b:ty, $c:ty); $($body:expr),+ $(,)?) => {
    $(#[$doc])*
    #[unsafe(naked)]
    unsafe extern "sysv64" fn $name(_: $a, _: $b, _: $c) {
      naked_asm!(
        "push rbx", "push r12", "push r13", "push r14", "push r15", "mov rcx, rdx",
        $($body,)+
        "mov rcx, r12", "mov rdx, r13", "mov rdi, r14",
        "pop r15", "pop r14", "pop r13", "pop r12", "pop rbx", "ret",
      )
    }
  };
}

/// Calls the function `$body` of [`naked`] and leaves the number in `$out`.
macro_rules! call {
  ($body:ident($a:expr, $b:expr, $c:expr), $out:expr) => {
    // SAFETY: the pointers are valid for the words the body reads or writes.
    // The operands name every register its calling convention lets it change
    // that it does change.
    unsafe {
      asm!(
        "call {}", sym $body,
        inout("rdi") $a => $out[7], inout("rsi") $b => _, inout("rdx") $c => $out[6],
        out("rax") $out[0], out("r8") $out[1], out("r9") $out[2], out("r10") $out[3],
        out("r11") $out[4], out("rcx") $out[5],
      )
    }
  };
}

/// Adds the product of `rcx` and the word at `$at` of `rdi` to the number,
/// and moves the lowest word to `$at` of `rsi`.
#[rustfmt::skip]
macro_rules! product_row {
  ($at:literal) => {
    concat!("mov rdx, [rdi + ", $at, "]\n", diagonal!("rcx"), "mov [rsi + ", $at, "], r15\n")
  };
}

naked!(
  /// Leaves at `rsi` the sixteen words of the product of the numbers at `rcx`
  /// and `rdi`, for [`product`] to call.
  fn product_body(*const u64, *mut u64, *const u64);
  zero!(),
  rows!(product_row),
  store!("rsi + 64"),
);

/// Returns the sixteen words of `a * b` in `out`.
#[inline(always)]
fn product(out: &mut [u64; 16], a: &[u64; 8], b: &[u64; 8]) {
  call!(product_body(b.as_ptr(), out.as_mut_ptr(), a.as_ptr()), [0u64; 8]);
}

/// Adds the multiple of the modulus at `rsi` that clears the lowest word of
/// the number, and drops that word.
macro_rules! reduce_row {
  ($at:literal) => {
    concat!("mov rdx, rax\n", "imul rdx, [rsi + 64]\n", diagonal!("rsi"))
  };
}

naked!(
  /// Returns the reduction by the modulus at `rsi` of the number with its low
  /// half at `rcx` and its high half at `rdi`, for [`reduce`] to call.
  fn reduce_body(*const u64, *const u64, *const u64);
  "sub rsp, 64",
  // The rows take the low half to at most the modulus. The high half then
  // brings the number to at least `-m` and below `2 * m`.
  words!("mov" "mov" "rcx"),
  rows!(reduce_row),
  words!("add" "adc" "rdi"),
  "mov rcx, r14",
  add_modulus_if_negative!("rsp"),
  finish!("rsp"),
  "add rsp, 64",
);

/// Returns `wide / 2^512` modulo `m` in `out`, for a number in two's
/// complement within `m * 2^512` of zero.
///
/// # References
///
/// - Algorithm 14.32, "Montgomery reduction", "Handbook of Applied Cryptography" <https://cacr.uwaterloo.ca/hac/about/chap14.pdf>
#[inline(always)]
fn reduce(out: &mut [u64; 8], wide: &[u64; 16], m: &Modulus) {
  let (low, high) = wide.split_at(8);
  call!(reduce_body(high.as_ptr(), m.as_ptr(), low.as_ptr()), out);
}

/// Adds the product of `rcx` and the word at `$at` of `rdi` to the number,
/// then divides it by `2^64` modulo the modulus at `rsi`.
///
/// A number below `2 * m` stays so, as `2 * m + 2 * (2^64 - 1) * m` is
/// `2^64 * 2 * m`. That sum is below `2^575` and fits nine words.
macro_rules! mul_row {
  ($at:literal) => {
    concat!("mov rdx, [rdi + ", $at, "]\n", diagonal!("rcx"), cancel!())
  };
}

naked!(
  /// Returns the Montgomery product of the numbers at `rcx` and `rdi` by the
  /// modulus at `rsi`, for [`mul`] to call.
  fn mul_body(*const u64, *const u64, *const u64);
  "push rbp",
  "sub rsp, 64",
  zero!(),
  rows!(mul_row),
  finish!("rsp"),
  "add rsp, 64",
  "pop rbp",
);

/// Returns `a * b / 2^512` modulo `m` in `out`, for factors below `m`.
///
/// # References
///
/// - Algorithm 14.36, "Montgomery multiplication", "Handbook of Applied Cryptography" <https://cacr.uwaterloo.ca/hac/about/chap14.pdf>
#[inline(always)]
fn mul(out: &mut [u64; 8], a: &[u64; 8], b: &[u64; 8], m: &Modulus) {
  call!(mul_body(b.as_ptr(), m.as_ptr(), a.as_ptr()), out);
}

#[cfg(test)]
mod tests {
  use super::*;

  use rstest::rstest;

  /// A naked function restores the registers its calling convention protects,
  /// of which `rbx` and `rbp` are closed to the operands of `asm!`.
  #[rstest]
  #[case::product(product_body as *const ())]
  #[case::reduce(reduce_body as *const ())]
  #[case::mul(mul_body as *const ())]
  fn protected_registers_are_restored(#[case] body: *const ()) {
    let (terms, mut out) = ([1u64; 16], [0u64; 16]);
    let (mut r12, mut r13, mut r14, mut r15) = (12u64, 13u64, 14u64, 15u64);
    // SAFETY: the pointers are valid for the words a body reads or writes,
    // and the operands name every register it may change.
    unsafe {
      asm!(
        "call rax",
        inout("rax") body => _, inout("rdi") terms.as_ptr() => _, inout("rsi") out.as_mut_ptr() => _,
        inout("rdx") terms.as_ptr() => _, out("rcx") _, out("r8") _, out("r9") _, out("r10") _, out("r11") _,
        inout("r12") r12, inout("r13") r13, inout("r14") r14, inout("r15") r15,
      );
    }
    assert_eq!([r12, r13, r14, r15], [12, 13, 14, 15]);
  }
}
