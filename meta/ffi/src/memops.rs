//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Borrows and writes through raw pointers.

use crate::error::FfiInvalidInput;

use core::{mem, ptr, slice};

/// Borrows one value for writing.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `src` is null.
///
/// # Safety
///
/// Unless null, `src` points to a writable, aligned `T` that nothing else
/// borrows for `'a`.
pub unsafe fn one_mut<'a, T>(src: *mut T) -> Result<&'a mut T, FfiInvalidInput> {
  // SAFETY: the caller's guarantee for a non-null `src`.
  unsafe { src.as_mut() }.ok_or(FfiInvalidInput)
}

/// Borrows `n` values laid end to end.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `src` is null for a nonzero `n`, or when `n`
/// values span more than `isize::MAX` bytes.
///
/// # Safety
///
/// Unless `n` is zero or `src` is null, `src` points to `n` readable, aligned
/// values of `T`.
pub unsafe fn many<'a, T>(src: *const T, n: usize) -> Result<&'a [T], FfiInvalidInput> {
  if n == 0 {
    return Ok(&[]);
  }
  if src.is_null()
    || n
      .checked_mul(mem::size_of::<T>())
      .is_none_or(|len| len > isize::MAX as usize)
  {
    return Err(FfiInvalidInput);
  }
  // SAFETY: the caller passes `n` readable, aligned values.
  Ok(unsafe { slice::from_raw_parts(src, n) })
}

/// Writes a clone of `value` to the caller's slot, then drops `value`.
///
/// # Errors
///
/// Returns `FfiInvalidInput` when `dst` is null.
///
/// # Safety
///
/// Unless null, `dst` points to a writable, aligned `T`. The clone overwrites
/// its earlier contents without dropping them.
pub unsafe fn emit<T: Clone>(dst: *mut T, value: T) -> Result<(), FfiInvalidInput> {
  if dst.is_null() {
    return Err(FfiInvalidInput);
  }
  // SAFETY: the caller passes a writable, aligned `T`.
  unsafe { ptr::write(dst, value.clone()) };
  // The slot owns its clone, so dropping `value` frees nothing the slot holds.
  // A value that wipes itself on drop, such as a secret key, wipes this copy.
  drop(value);
  Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::{emit, many, one_mut};
  use crate::error::FfiInvalidInput;

  use core::ptr;

  #[test]
  fn null_inputs_are_refused_unless_empty() {
    // SAFETY: a null pointer is never read, and a zero count reads nothing.
    unsafe {
      assert_eq!(one_mut::<u32>(ptr::null_mut()), Err(FfiInvalidInput));
      assert_eq!(many::<u32>(ptr::null(), 1), Err(FfiInvalidInput));
      assert_eq!(many::<u32>(ptr::null(), 0), Ok(&[][..]));
    }
  }

  #[test]
  fn counts_past_isize_are_refused() {
    let item = [0u64];
    // SAFETY: the count is refused before anything is read.
    let result = unsafe { many(item.as_ptr(), isize::MAX as usize / 8 + 1) };
    assert_eq!(result, Err(FfiInvalidInput));
  }

  #[test]
  fn emit_writes_through_and_refuses_null() {
    let mut slot = 0u32;
    // SAFETY: `slot` is a writable, aligned `u32`, and a null slot is refused
    // before any write.
    unsafe {
      emit(&raw mut slot, 7u32).unwrap();
      assert_eq!(emit(ptr::null_mut::<u32>(), 7u32), Err(FfiInvalidInput));
    }
    assert_eq!(slot, 7);
  }
}
