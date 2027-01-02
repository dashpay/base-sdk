//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Mined blocks that the tests of the state share.

use crate::prelude::*;
use crate::{Block, SpecialPayload};

use bitcoin_units::BlockHeight;
use dash_dev::{vec_from_hex, Corpus};
use dash_types::codec::BaseCodec;

/// The mainnet blocks of the corpus after genesis, by height.
pub(super) fn mainnet_blocks() -> BTreeMap<u32, Block> {
  #[derive(::serde::Deserialize)]
  struct Raw {
    raw: String,
  }
  let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "blocks");
  corpus
    .rows::<Raw>("blocks")
    .into_values()
    .map(|row| Block::decode(&mut &vec_from_hex(&row.raw)[..]).unwrap())
    .map(|block| (height_of(&block).to_u32(), block))
    .filter(|&(height, _)| height > 782_206 && height != 1_578_005)
    .collect()
}

/// The height in the coinbase payload. Before DIP0003, the height is read from
/// three bytes at the start of the coinbase input.
fn height_of(block: &Block) -> BlockHeight {
  if let Some(Ok(SpecialPayload::CoinbaseCommitment(commitment))) = block.transactions()[0].decode_payload() {
    return commitment.height();
  }
  let script = block.transactions()[0].inputs()[0].script_sig().as_bytes();
  BlockHeight::from_u32(u32::from_le_bytes([script[1], script[2], script[3], 0]))
}
