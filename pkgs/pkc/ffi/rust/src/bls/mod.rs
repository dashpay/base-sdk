//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! C bindings to the shared BLS definitions.

pub(crate) mod id;
#[cfg(feature = "bls12")]
pub(crate) mod scheme;
