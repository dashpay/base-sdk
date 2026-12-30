//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Quorum rules against quorums of public chains.

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;

use dash_dev::{QuorumCapture, SessionCapture};
use dash_llmq::{QrBase, QrMember};
use dash_types::Checkable;
use rstest::rstest;

use std::path::PathBuf;

/// The rules select the members that the node selects, and the commitments
/// that the chain carries verify under their keys.
fn check_quorums(capture: &QuorumCapture) {
  let members = common::members(capture);
  let params = capture.llmq_type.params().unwrap();
  for quorum in &capture.quorums {
    let height = quorum.base.height;
    let members = &members[(height - capture.cycles[0].base.height) as usize];
    let selected: Vec<_> = members.iter().map(QrMember::id).collect();
    assert_eq!(selected, quorum.members, "members of the quorum at {height}");
    assert_eq!(quorum.payload.check(), None);
    assert!(params.is_mining_height(quorum.mined_height));
    let commitment = quorum.commitment();
    let base = QrBase::new(
      capture.llmq_type.into(),
      height,
      quorum.base.hash,
      commitment.encoding(),
    );
    assert_eq!(commitment.verify(&params, &base, members), Ok(()), "quorum at {height}");
  }
}

#[rstest]
fn quorums_match_the_chain(#[files("corpus/quorums_*.bin")] path: PathBuf) {
  check_quorums(&common::open::<QuorumCapture>(&path));
}

#[rstest]
fn quorums_of_sessions_match_the_chain(
  #[files("corpus/kept_*.bin")]
  #[files("corpus/session_*.bin")]
  path: PathBuf,
) {
  check_quorums(&common::open::<SessionCapture>(&path).quorum);
}
