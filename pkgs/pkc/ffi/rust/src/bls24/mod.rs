//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to BLS24-509 signatures.

mod envelope;
#[expect(unsafe_code, reason = "C ABI")]
mod exports;
mod public;
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[expect(unsafe_code, reason = "C ABI")]
mod random;
mod secret;
mod shared;
mod signature;
