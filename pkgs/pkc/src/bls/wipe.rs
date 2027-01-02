//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Stack wiping around secret products.

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;

use core::ptr::fn_addr_eq;

/// Overwrites the stack below the frame that it drops in.
#[derive(Clone, Debug, Eq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
struct StackWipe(fn());

impl PartialEq for StackWipe {
  fn eq(&self, other: &Self) -> bool {
    fn_addr_eq(self.0, other.0)
  }
}

impl Drop for StackWipe {
  fn drop(&mut self) {
    (self.0)();
  }
}

/// Runs a secret operation in a frame below the caller's, then overwrites the
/// stack it used with `wipe_stack`, which the curve of the operation sizes.
///
/// The result goes to the caller as `operation` returns it. A copy of it in
/// this frame would lie above the stack that is overwritten.
pub(crate) fn wiped<T>(wipe_stack: fn(), operation: impl FnOnce() -> T) -> T {
  let _wipe = StackWipe(wipe_stack);
  in_own_frame(operation)
}

/// Runs `operation` in a frame of its own.
#[inline(never)]
fn in_own_frame<T>(operation: impl FnOnce() -> T) -> T {
  operation()
}
