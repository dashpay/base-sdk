//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Mining rules against quorums of public chains.

#![expect(clippy::panic, clippy::unwrap_used, reason = "test code")]

use dash_dev::{open_capture, vec_from_hex, CapturedQuorum, Corpus, QuorumCapture};
use dash_llmq::QrHash;
use dash_params::{LlmqType, Network};
use dash_primitives::{check_commitments, due_quorums, QcTx, QrChain, QrMiningInvalid};
use dash_types::codec::BaseCodec;
use dash_types::Numeric;
use rstest::rstest;
use serde::Deserialize;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// The blocks that quorums of one cycle start at, and the quorums mined so far.
struct Mined<'a> {
  quorums: &'a [CapturedQuorum],
  count: usize,
}

impl QrChain for Mined<'_> {
  fn block_hash(&self, height: u32) -> Option<QrHash> {
    let quorum = self.quorums.iter().find(|quorum| quorum.base.height == height);
    quorum.map(|quorum| quorum.base.hash)
  }

  fn is_mined(&self, _: LlmqType, hash: &QrHash) -> bool {
    let mined = &self.quorums[..self.count];
    mined.iter().any(|quorum| quorum.base.hash == *hash)
  }

  fn has_signalled_type(&self, _: u32) -> bool {
    false
  }
}

/// Each quorum was due where the chain mined it, under the encoding that its
/// commitment has, and is due no more once it is mined.
#[rstest]
fn quorums_were_due_when_mined(#[files("../llmq/corpus/quorums_*.bin")] path: PathBuf) {
  let capture: QuorumCapture = open_capture(&path);
  let consensus = capture.consensus().unwrap();
  let params = consensus.llmq(capture.llmq_type).unwrap();

  for (count, quorum) in capture.quorums.iter().enumerate() {
    let due = |count| {
      let quorums = &capture.quorums[..];
      let bases = due_quorums(
        consensus,
        capture.llmq_type,
        quorum.mined_height,
        &Mined { quorums, count },
      );
      bases.into_iter().find(|base| base.quorum_hash() == quorum.base.hash)
    };
    let base = due(count).unwrap_or_else(|| panic!("the quorum at {} is not due", quorum.base.height));
    assert_eq!(base.height(), quorum.base.height);
    assert_eq!(base.encoding(), quorum.commitment().encoding());
    assert_eq!(quorum.commitment().check_base(&params, &base), Ok(()));
    assert_eq!(due(count + 1), None);
  }
}

/// The chain as the blocks of the corpus extend it.
#[derive(Deserialize)]
struct Extended {
  bases: BTreeMap<u32, QrHash>,
  blocks: BTreeMap<u32, Block>,
  /// Height of the block that is judged.
  #[serde(default)]
  height: u32,
}

/// What a block carries, and what the blocks before it did.
#[derive(Deserialize)]
struct Block {
  mined: BTreeSet<(u8, QrHash)>,
  payloads: Vec<String>,
}

impl QrChain for Extended {
  fn block_hash(&self, height: u32) -> Option<QrHash> {
    self.bases.get(&height).copied()
  }

  fn is_mined(&self, llmq_type: LlmqType, hash: &QrHash) -> bool {
    self.blocks[&self.height].mined.contains(&(llmq_type.to_base(), *hash))
  }

  fn has_signalled_type(&self, _: u32) -> bool {
    false
  }
}

/// A block carries a commitment for every quorum that is due, null for each
/// session that failed, and none can be left out.
#[rstest]
#[case::first(1_367_178, 34, 13)]
#[case::only_null(1_367_179, 19, 0)]
fn blocks_carry_what_is_due(#[case] height: u32, #[case] carried: usize, #[case] formed: usize) {
  let mut chain: Extended = Corpus::open(env!("CARGO_MANIFEST_DIR"), "quorum_mining").root();
  chain.height = height;
  let consensus = Network::Testnet3.consensus();
  let payloads = chain.blocks[&height].payloads.iter();
  let payloads: Vec<_> = payloads
    .map(|raw| QcTx::decode(&mut &vec_from_hex(raw)[..]).unwrap())
    .collect();
  assert_eq!(payloads.len(), carried);
  assert_eq!(
    check_commitments(consensus, height, &payloads, &chain).unwrap().len(),
    formed
  );
  for left_out in 0..carried {
    let mut fewer = payloads.clone();
    let llmq_type = fewer.remove(left_out).commitment().llmq_type().into();
    assert_eq!(
      check_commitments(consensus, height, &fewer, &chain),
      Err(QrMiningInvalid::Missing { llmq_type })
    );
  }
}
