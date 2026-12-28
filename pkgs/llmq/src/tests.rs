//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Fixtures shared by the unit tests.

use dash_params::LlmqParams;

/// Three members, two of which make a commitment or a signature.
pub(crate) const PLAIN: LlmqParams = LlmqParams {
  use_rotation: false,
  size: 3,
  min_size: 2,
  threshold: 2,
  dkg_interval: 24,
  dkg_phase_blocks: 2,
  dkg_mining_window_start: 10,
  dkg_mining_window_end: 18,
  dkg_bad_votes_threshold: 2,
  signing_active_quorum_count: 2,
  keep_old_connections: 3,
  keep_old_keys: 4,
  recovery_members: 3,
};

/// Twelve members, seven of which make a commitment and six a signature.
pub(crate) const SESSION: LlmqParams = LlmqParams {
  size: 12,
  min_size: 7,
  threshold: 6,
  dkg_bad_votes_threshold: 7,
  ..PLAIN
};

/// Four members, all of which make a commitment and three a signature, in two
/// quorums that rotate.
pub(crate) const ROTATED: LlmqParams = LlmqParams {
  use_rotation: true,
  size: 4,
  min_size: 4,
  threshold: 3,
  dkg_mining_window_start: 12,
  dkg_mining_window_end: 20,
  ..PLAIN
};
