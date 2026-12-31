//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Re-exports for no_std compatibility.

#[cfg(feature = "bls24")]
pub(crate) use alloc::boxed::Box;
pub(crate) use alloc::vec::Vec;
