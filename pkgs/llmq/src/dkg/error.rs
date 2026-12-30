//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Faults of sessions and their messages.

use super::DkgPhase;

use dash_pkc::bls::BlsError;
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
  /// The message comes from outside of the quorum, or counts a member that the
  /// quorum lacks.
  #[error("not a member of the quorum")]
  NotMember,
  /// The message names another quorum.
  #[error("message of another quorum")]
  OtherQuorum,
  /// The step or message belongs to another phase.
  #[error("out of place in phase {phase:?}")]
  WrongPhase {
    /// Phase of the session.
    phase: DkgPhase,
  },
  /// The payload is too long, does not decode or has bytes left over.
  #[error("malformed payload")]
  Malformed,
  /// The sender already sent two distinct messages of this kind.
  #[error("too many messages of one kind")]
  TooMany,
  /// A list or bitset of the message has the wrong size.
  #[error("bad size {size}")]
  BadSize {
    /// Size found.
    size: u64,
  },
  /// The verification vector holds a bad or repeated key.
  #[error("bad verification vector")]
  BadVvec,
  /// The justification names an absent or repeated member, or a bad scalar.
  #[error("bad reveal")]
  BadReveal,
  /// Fewer members are valid than the quorum needs.
  #[error("too few valid members, {count}")]
  TooFewMembers {
    /// Count of valid members.
    count: u64,
  },
  /// The commitment differs from what its contributions make, or was refused
  /// before.
  #[error("commitment does not match the contributions")]
  BadCommitment,
  /// A signature does not verify.
  #[error("bad signature")]
  BadSig,
  /// An operation on keys failed.
  #[error("key operation failed")]
  Bls(#[from] BlsError),
}
