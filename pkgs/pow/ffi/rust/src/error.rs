//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Status codes the FFI interface returns.

/// A failed call, numbered as its `dashpkc_status` enumerator.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error)]
#[error("the c caller broke the ffi contract")]
pub struct FfiInvalidInput;
