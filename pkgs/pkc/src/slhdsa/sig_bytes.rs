//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA signature byte bag.

use dash_types::make_bytes;

/// Raw SLH-DSA-SHA2-192s signature length.
pub const SLHDSA_SIG_LEN: usize = 16224;

make_bytes! {
  /// SLH-DSA-SHA2-192s signature bytes.
  SlhDsaSigBytes, SLHDSA_SIG_LEN, fwd, nocodec
}
