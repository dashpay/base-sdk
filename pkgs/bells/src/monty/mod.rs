//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Montgomery arithmetic of the prime fields.

mod portable;
mod wide;

pub(crate) use self::portable::{
  add, double, mul, neg, pow_vartime, reduce, square, sub, sum_of_products, wide_product,
};
pub(crate) use self::wide::{wide_terms, Wide};
