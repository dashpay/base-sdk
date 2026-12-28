//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Clock of a session.

use dash_params::LlmqParams;
use dash_types::type_id::Unencodable;

/// Stage of a session, each lasting `dkg_phase_blocks` blocks.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Unencodable)]
pub enum DkgPhase {
  /// Members are known and connect to each other.
  Initialize,
  /// Members deal their contributions.
  Contribute,
  /// Members vote on absent members and complain about bad shares.
  Complain,
  /// Members reveal the shares they face complaints about.
  Justify,
  /// Members commit to the valid members and the quorum key.
  Commit,
  /// Commitments are combined into the one that is mined.
  Finalize,
  /// The session is over.
  Idle,
}

impl DkgPhase {
  /// The phase at `height` of the session at `index`, zero for quorums that do
  /// not rotate.
  ///
  /// Returns `None` below the height of the first session at `index`, or when
  /// a length in `params` is zero.
  pub fn at(params: &LlmqParams, height: u32, index: u16) -> Option<Self> {
    let place = height
      .checked_sub(u32::from(index))?
      .checked_rem(u32::from(params.dkg_interval))?;
    Some(match place.checked_div(u32::from(params.dkg_phase_blocks))? {
      0 => Self::Initialize,
      1 => Self::Contribute,
      2 => Self::Complain,
      3 => Self::Justify,
      4 => Self::Commit,
      5 => Self::Finalize,
      _ => Self::Idle,
    })
  }

  /// The phase that follows.
  #[cfg(feature = "bls")]
  pub(crate) fn next(self) -> Self {
    match self {
      Self::Initialize => Self::Contribute,
      Self::Contribute => Self::Complain,
      Self::Complain => Self::Justify,
      Self::Justify => Self::Commit,
      Self::Commit => Self::Finalize,
      Self::Finalize | Self::Idle => Self::Idle,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::tests::PLAIN;

  use rstest::rstest;

  /// Commitments are mined from the height that finalizing starts at, and a
  /// rotated quorum runs its index in blocks later.
  #[rstest]
  #[case::first(240, 0, Some(DkgPhase::Initialize))]
  #[case::second_block(241, 0, Some(DkgPhase::Initialize))]
  #[case::mining_opens(250, 0, Some(DkgPhase::Finalize))]
  #[case::over(252, 0, Some(DkgPhase::Idle))]
  #[case::later_index(250, 3, Some(DkgPhase::Justify))]
  #[case::before_the_first(2, 3, None)]
  fn phases_follow_the_height(#[case] height: u32, #[case] index: u16, #[case] phase: Option<DkgPhase>) {
    assert_eq!(DkgPhase::at(&PLAIN, height, index), phase);
  }

  #[rstest]
  #[case::no_interval(LlmqParams { dkg_interval: 0, ..PLAIN })]
  #[case::no_phase(LlmqParams { dkg_phase_blocks: 0, ..PLAIN })]
  fn zero_lengths_have_no_phase(#[case] params: LlmqParams) {
    assert_eq!(DkgPhase::at(&params, 240, 0), None);
  }
}
