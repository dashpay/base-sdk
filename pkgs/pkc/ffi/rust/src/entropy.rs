//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Probe of the operating system's random source.

use crate::prelude::*;
use crate::status::{code, Status};

use dash_ffi_meta::memops::emit_all;
use dash_pkc::rng::RngOs;
use rand_core::TryRng;
use zeroize::Zeroizing;

#[no_mangle]
pub extern "C" fn dashpkc_check_entropy() -> i32 {
  let mut probe = [0u8; 32];
  code(RngOs.try_fill_bytes(&mut probe).map_err(|_| Status::EntropyUnavailable))
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_fill_entropy(out: *mut u8, len: usize) -> i32 {
  // SAFETY: the caller's guarantee that `out` holds `len` writable bytes.
  code(unsafe { fill(out, len, &mut RngOs) })
}

/// Fills `len` bytes at `out` from `rng`. They are drawn apart from the
/// output, since a source that fails may have written some of them.
///
/// # Errors
///
/// Returns `FfiInvalidInput` before any draw when `out` is null for a nonzero
/// `len` or no allocation holds `len` bytes, or `EntropyUnavailable` when
/// `rng` fails.
///
/// # Safety
///
/// Unless `len` is zero or `out` is null, `out` points to `len` writable
/// bytes.
unsafe fn fill(out: *mut u8, len: usize, rng: &mut impl TryRng) -> Result<(), Status> {
  if out.is_null() && len != 0 {
    return Err(Status::FfiInvalidInput);
  }
  let mut bytes = Zeroizing::new(Vec::new());
  bytes.try_reserve_exact(len).map_err(|_| Status::FfiInvalidInput)?;
  bytes.resize(len, 0);
  rng.try_fill_bytes(&mut bytes).map_err(|_| Status::EntropyUnavailable)?;
  // SAFETY: the caller's guarantee for `out`.
  unsafe { emit_all(out, &bytes) }
}

#[cfg(test)]
mod tests {
  use super::*;

  use dash_dev::rng::{RngFailAfter, RngXkcd221};

  #[test]
  fn the_source_of_the_host_draws() {
    assert_eq!(dashpkc_check_entropy(), 0);
    let mut bytes = [0u8; 32];
    // SAFETY: `bytes` holds 32 writable bytes.
    assert_eq!(unsafe { dashpkc_fill_entropy(bytes.as_mut_ptr(), bytes.len()) }, 0);
    assert_ne!(bytes, [0u8; 32]);
  }

  #[test]
  fn a_malformed_output_is_refused() {
    let invalid = Status::FfiInvalidInput as i32;
    // SAFETY: each call is refused before it writes.
    assert_eq!(unsafe { dashpkc_fill_entropy(core::ptr::null_mut(), 32) }, invalid);
    let mut byte = 0u8;
    // SAFETY: as above.
    assert_eq!(unsafe { dashpkc_fill_entropy(&raw mut byte, usize::MAX) }, invalid);
    // SAFETY: an empty output takes no writes.
    assert_eq!(unsafe { dashpkc_fill_entropy(core::ptr::null_mut(), 0) }, 0);
  }

  #[test]
  fn a_failed_draw_leaves_the_output_and_follows_its_checks() {
    let mut rng = RngFailAfter::new(0, RngXkcd221);
    let mut bytes = [7u8; 4];
    // SAFETY: `bytes` holds four writable bytes.
    let failed = unsafe { fill(bytes.as_mut_ptr(), bytes.len(), &mut rng) };
    assert_eq!((failed, bytes), (Err(Status::EntropyUnavailable), [7; 4]));
    // SAFETY: a null output is refused before it is written.
    let refused = unsafe { fill(core::ptr::null_mut(), 32, &mut rng) };
    assert_eq!(refused, Err(Status::FfiInvalidInput));
  }
}
