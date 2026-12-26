//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Probe of the operating system's random source.

use crate::status::{code, Status};

use core::mem::MaybeUninit;

#[no_mangle]
pub extern "C" fn dashpkc_check_entropy() -> i32 {
  let mut probe = [0u8; 32];
  code(getrandom::fill(&mut probe).map_err(|_| Status::EntropyUnavailable))
}

#[no_mangle]
pub unsafe extern "C" fn dashpkc_fill_entropy(out: *mut u8, len: usize) -> i32 {
  if len == 0 {
    return code(Ok(()));
  }
  // The draw writes in place, so the output is refused before it starts.
  if out.is_null() || isize::try_from(len).is_err() {
    return code(Err(Status::FfiInvalidInput));
  }
  // SAFETY: the caller's guarantee that `out` holds `len` writable bytes.
  let bytes = unsafe { core::slice::from_raw_parts_mut(out.cast::<MaybeUninit<u8>>(), len) };
  code(
    getrandom::fill_uninit(bytes)
      .map(|_| ())
      .map_err(|_| Status::EntropyUnavailable),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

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
}
