//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Curves that quorums sign over.

use dash_types::type_id::Unencodable;

/// Encoding of keys and signatures on the wire.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Unencodable)]
pub enum QrEncoding {
  /// Encoding of commitments before version 3.
  Legacy,
  /// Encoding of commitments from version 3 on.
  Current,
}
