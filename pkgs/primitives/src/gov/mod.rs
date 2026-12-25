//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Governance object and vote types.

#[cfg(feature = "serde")]
pub(crate) mod amount;
mod object;
mod vote;

pub use object::{GovData, GovObject, GovObjectType, Proposal, ProposalInvalid, Trigger};
pub use vote::{GovVote, GovVoteBls, GovVoteEcdsa, GovVoteEcdsaSer, GovVoteInvalid, VoteOutcome, VoteSignal};
