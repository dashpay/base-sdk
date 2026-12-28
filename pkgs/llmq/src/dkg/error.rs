//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Faults of sessions and their messages.

use dash_types::type_id::Unencodable;

/// Failure to run a session or to take a message.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum DkgError {
  /// The quorum type or encoding has no session of this kind.
  #[error("quorum has no session of this kind")]
  Unsupported,
  /// The quorum has too few members or too many.
  #[error("member count {count} is out of range")]
  BadMemberCount {
    /// Count of members.
    count: usize,
  },
  /// The key of a member does not decode.
  #[error("bad member key")]
  BadMemberKey,
}
