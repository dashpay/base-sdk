//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to BLS24-509 signatures.

mod batch;
mod envelope;
#[expect(unsafe_code, reason = "C ABI")]
mod exports;
mod handle;
mod secret;
mod self_test;
mod shared;
