//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Allocator that finds copies of a value in the memory that a test frees.

use core::cell::Cell;
use core::{ptr, slice};
use std::alloc::{GlobalAlloc, Layout, System};
use std::thread_local;

thread_local! {
  /// Bytes to look for in the blocks that this thread frees.
  static WANTED: Cell<Option<*const [u8]>> = const { Cell::new(None) };

  /// Number of blocks freed with the bytes in them.
  static FOUND: Cell<usize> = const { Cell::new(0) };
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Inspector;

#[global_allocator]
static ALLOCATOR: Inspector = Inspector;

// SAFETY: the allocator of the system serves every request.
unsafe impl GlobalAlloc for Inspector {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    // SAFETY: the caller's guarantee for `layout`. A zeroed block can be read
    // whole when it is freed.
    unsafe { System.alloc_zeroed(layout) }
  }

  unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
    if let Some(wanted) = WANTED.get() {
      // SAFETY: `freed_copies` keeps the value alive while it is wanted, and
      // the block holds `layout.size()` bytes until it is freed below.
      let (wanted, freed) = unsafe { (&*wanted, slice::from_raw_parts(block, layout.size())) };
      if freed.windows(wanted.len()).any(|part| part == wanted) {
        FOUND.set(FOUND.get() + 1);
      }
    }
    // SAFETY: the caller's guarantees for `block` and `layout`.
    unsafe { System.dealloc(block, layout) }
  }
}

/// Counts the blocks that `operation` frees with a copy of `value` in them.
pub(crate) fn freed_copies<T>(value: &T, operation: impl FnOnce()) -> usize {
  FOUND.set(0);
  WANTED.set(Some(ptr::slice_from_raw_parts(
    ptr::from_ref(value).cast(),
    size_of::<T>(),
  )));
  operation();
  WANTED.set(None);
  FOUND.get()
}
