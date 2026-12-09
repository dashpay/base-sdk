//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to the Proof of Work hash primitive for the Dash Base SDK.

#![no_std]

extern crate std;

mod assertions;
mod error;
#[expect(unsafe_code, reason = "C ABI")]
mod exports;
#[expect(unsafe_code, reason = "pointer manipulation")]
mod memops;
