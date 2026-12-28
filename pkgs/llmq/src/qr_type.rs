//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Number of a quorum type.

use dash_num::hash_impl;
use dash_params::LlmqType;
use dash_types::{make_num, type_cvrt, Numeric};

make_num! {
  /// Number that a set of quorums goes by on the wire.
  QrType, u8, 1
}

hash_impl!(QrType);

type_cvrt!(From<LlmqType> for QrType, |llmq_type| {
  Self::new(llmq_type.to_base())
});

type_cvrt!(From<QrType> for LlmqType, |qr_type| {
  Self::new(qr_type.get())
});
