//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Montgomery arithmetic of the prime fields.

#[cfg(all(
  target_arch = "aarch64",
  target_pointer_width = "64",
  not(any(cpubits = "32", miri, feature = "portable"))
))]
#[expect(unsafe_code, reason = "assembly")]
mod aarch64;
mod kernel;
mod portable;
mod wide;
#[cfg(all(
  target_arch = "x86_64",
  target_pointer_width = "64",
  not(any(cpubits = "32", miri, feature = "portable"))
))]
#[expect(unsafe_code, reason = "assembly")]
mod x86_64v3;

pub(crate) use self::kernel::{add, double, mul, neg, reduce, square, sub, wide_product};
pub(crate) use self::portable::{pow_vartime, sum_of_products};
pub(crate) use self::wide::{wide_terms, Wide};
