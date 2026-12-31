//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to cryptographic primitives for the Dash Base SDK.

#![no_std]

extern crate alloc;
extern crate std;

#[cfg(any(feature = "bls12", feature = "bls24"))]
mod bls;
#[cfg(feature = "bls12")]
mod bls12;
#[cfg(feature = "bls24")]
mod bls24;
#[expect(unsafe_code, reason = "C ABI")]
mod entropy;
#[expect(unsafe_code, reason = "C ABI")]
mod hash;
mod prelude;
mod status;
#[cfg(all(test, feature = "bls12"))]
#[expect(unsafe_code, reason = "test code that reads freed memory")]
mod tests;
