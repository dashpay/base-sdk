//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to cryptographic primitives for the Dash Base SDK.

#![no_std]

extern crate alloc;
extern crate std;

mod bls;
mod bls12;
mod bls24;
#[expect(unsafe_code, reason = "C ABI")]
mod entropy;
#[expect(unsafe_code, reason = "C ABI")]
mod hash;
mod prelude;
mod status;
