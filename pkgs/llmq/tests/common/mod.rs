//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! What the tests on captures of public chains share.

use dash_dev::{open_capture, Capture, CapturedCycle, QuorumCapture};
use dash_llmq::{rotated_members, select_members, QrCycle, QrMember, QrModifier, QrQuarter, QrRemoved, QrWalk};
use dash_params::{ConsensusParams, LlmqType};
use dash_pkc::bls::Bls12;

use std::fs;
use std::path::Path;

/// Opens the capture in `path`, which JSON must turn into the same bytes.
pub fn open<T: Capture>(path: &Path) -> T {
  let capture: T = open_capture(path);
  let copy = T::from_json(&capture.to_json().unwrap()).unwrap();
  assert!(copy.to_cbor().unwrap() == fs::read(path).unwrap(), "bytes differ");
  capture
}

/// The seed that `cycle` ranks masternodes with.
fn modifier(llmq_type: LlmqType, cycle: &CapturedCycle) -> QrModifier {
  match &cycle.chain_lock_sig {
    Some(sig) => QrModifier::from_sig(llmq_type.into(), cycle.seed.height, sig),
    None => QrModifier::from_block(llmq_type.into(), &cycle.seed.hash),
  }
}

/// The masternodes that quorums of `llmq_type` draw from in `cycle`. Once v19
/// is active after the base block, only Evo masternodes serve the Platform.
fn candidates(consensus: &ConsensusParams, llmq_type: LlmqType, cycle: &CapturedCycle) -> Vec<QrMember<Bls12>> {
  let is_evo_only = llmq_type == consensus.llmq_type_platform && cycle.base.height + 1 >= consensus.v19_height.to_u32();
  let entries = cycle.masternodes.iter().filter(|entry| entry.is_evo || !is_evo_only);
  entries.map(QrMember::from).collect()
}

/// The members of each quorum of the latest cycle, by index.
pub fn members(capture: &QuorumCapture) -> Vec<Vec<QrMember<Bls12>>> {
  let consensus = capture.consensus().unwrap();
  let llmq_type = capture.llmq_type;
  let params = llmq_type.params().unwrap();
  let latest = &capture.cycles[0];
  if !params.use_rotation {
    let list = candidates(consensus, llmq_type, latest);
    return vec![select_members(&params, &list, &modifier(llmq_type, latest))];
  }
  let lists: Vec<_> = capture
    .cycles
    .iter()
    .map(|cycle| candidates(consensus, llmq_type, cycle))
    .collect();
  let states: Vec<_> = (lists.iter().zip(&capture.cycles))
    .map(|(list, cycle)| QrCycle::new(list, modifier(llmq_type, cycle)))
    .collect();
  let past: Vec<QrQuarter<Bls12>> = (states.iter().zip(&capture.cycles).skip(1))
    .map(|(state, cycle)| state.quarter(&params, cycle.snapshot.as_ref().unwrap()).unwrap())
    .collect();
  let is_legacy = consensus.legacy_rotation_cycles.contains(&latest.base.hash.into());
  let walk = if is_legacy { QrWalk::Legacy } else { QrWalk::Current };
  let removed = if consensus.drops_removed_members(latest.base.height) {
    QrRemoved::Dropped
  } else {
    QrRemoved::Kept
  };
  let (drawn, snapshot) = states[0]
    .build_quarter(&params, walk, removed, [&past[0], &past[1], &past[2]])
    .unwrap();
  assert_eq!(snapshot, latest.snapshot, "snapshot of the cycle");
  rotated_members([&past[2], &past[1], &past[0], &drawn])
}
