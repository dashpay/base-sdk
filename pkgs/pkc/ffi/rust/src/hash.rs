//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SHA-256 of bytes, for keys of caches the bindings keep.

use crate::status::code;

use dash_ffi_meta::memops::{emit, many};
use dash_ffi_meta::FfiInvalidInput;
use sha2::{Digest, Sha256};

#[no_mangle]
pub unsafe extern "C" fn dashpkc_sha256(data: *const u8, len: usize, out: *mut u8) -> i32 {
  // SAFETY: the caller's guarantees for `data` and `out`.
  let result = unsafe {
    many(data, len).and_then(|data| emit::<[u8; 32], FfiInvalidInput>(out.cast(), Sha256::digest(data).into()))
  };
  code(result.map_err(Into::into))
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The digest of "abc" in FIPS 180-2, appendix B.1.
  #[test]
  fn abc_hashes_as_published() {
    let mut out = [0u8; 32];
    // SAFETY: three readable bytes and 32 writable ones.
    assert_eq!(unsafe { dashpkc_sha256(b"abc".as_ptr(), 3, out.as_mut_ptr()) }, 0);
    assert_eq!(out[..4], [0xba, 0x78, 0x16, 0xbf]);
  }
}
