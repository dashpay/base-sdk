//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Quorum data read from the nodes of a public chain.

use crate::prelude::*;

use bitcoin_hashes::sha256;
use dash_llmq::{QrCommitment, QrEncoding, QrHash, QrMember, QrSnapshot};
use dash_num::Hash256;
use dash_params::{ConsensusParams, LlmqType, Network};
use dash_pkc::bls::{Bls12, BlsPkBytes, BlsSigBytes};
use dash_primitives::QcTx;
use dash_types::codec::BaseCodec;
use dash_types::Numeric;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Data of a public chain that a corpus file holds in CBOR.
pub trait Capture: DeserializeOwned + PartialEq + Serialize {
  /// Whether the parts of the capture belong together.
  fn is_sound(&self) -> bool;

  /// Reads a capture from JSON, which must hold nothing else.
  ///
  /// # Errors
  ///
  /// Returns what is wrong with the text, or that parts do not belong together.
  fn from_json(json: &[u8]) -> Result<Self, String> {
    let value: Value = serde_json::from_slice(json).map_err(|e| format!("{e}"))?;
    let capture = sound(Self::deserialize(&value).map_err(|e| format!("{e}"))?)?;
    if serde_json::to_value(&capture).map_err(|e| format!("{e}"))? == value {
      Ok(capture)
    } else {
      Err("the text has parts that a capture does not hold".into())
    }
  }

  /// Reads a capture from CBOR that takes all of `cbor`.
  ///
  /// # Errors
  ///
  /// Returns what is wrong with the bytes, or that parts do not belong
  /// together.
  fn from_cbor(mut cbor: &[u8]) -> Result<Self, String> {
    let capture = ciborium::from_reader(&mut cbor).map_err(|e| format!("{e}"))?;
    if cbor.is_empty() {
      sound(capture)
    } else {
      Err(format!("{} bytes past the capture", cbor.len()))
    }
  }

  /// Writes the capture as JSON.
  ///
  /// # Errors
  ///
  /// Returns why the capture does not serialize, or that it reads back as
  /// another one.
  fn to_json(&self) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(self).map_err(|e| format!("{e}"))?;
    self.check_copy(&Self::from_json(&json)?)?;
    Ok(json)
  }

  /// Writes the capture as CBOR.
  ///
  /// # Errors
  ///
  /// Returns why the capture does not serialize, or that it reads back as
  /// another one.
  fn to_cbor(&self) -> Result<Vec<u8>, String> {
    let mut cbor = Vec::new();
    ciborium::into_writer(self, &mut cbor).map_err(|e| format!("{e}"))?;
    self.check_copy(&Self::from_cbor(&cbor)?)?;
    Ok(cbor)
  }

  /// Checks that `copy` is this capture.
  ///
  /// # Errors
  ///
  /// Returns that it is another one.
  fn check_copy(&self, copy: &Self) -> Result<(), String> {
    if self == copy {
      Ok(())
    } else {
      Err("the capture reads back as another one".into())
    }
  }
}

/// Returns `capture` if its parts belong together.
fn sound<T: Capture>(capture: T) -> Result<T, String> {
  if capture.is_sound() {
    Ok(capture)
  } else {
    Err("parts of the capture do not belong together".into())
  }
}

/// Height and hash of a block.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedBlock {
  /// Height of the block.
  pub height: u32,
  /// Hash of the block.
  pub hash: QrHash,
}

/// What quorum rules read of a masternode list entry.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CapturedMasternode {
  /// Hash of the registration transaction.
  pub pro_tx_hash: Hash256,
  /// Hash of the block that confirmed the registration, null until then.
  pub confirmed_hash: Hash256,
  /// Operator public key.
  pub pub_key_operator: BlsPkBytes,
  /// Whether the key has the encoding from before v19.
  pub is_legacy: bool,
  /// Whether the masternode is free of a proof of service ban.
  pub is_valid: bool,
  /// Whether the masternode is an Evo masternode.
  pub is_evo: bool,
}

impl From<&CapturedMasternode> for QrMember<Bls12> {
  fn from(entry: &CapturedMasternode) -> Self {
    let encoding = if entry.is_legacy {
      QrEncoding::Legacy
    } else {
      QrEncoding::Current
    };
    Self::new(
      entry.pro_tx_hash,
      (!entry.confirmed_hash.is_null()).then(|| {
        let confirmed = [*entry.pro_tx_hash.as_bytes(), *entry.confirmed_hash.as_bytes()].concat();
        Hash256::from_lendian(sha256::Hash::hash(&confirmed).to_byte_array())
      }),
      entry.pub_key_operator,
      encoding,
      entry.is_valid,
    )
  }
}

/// State that one cycle of a quorum type draws members from.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CapturedCycle {
  /// First base block of the cycle.
  pub base: CapturedBlock,
  /// Block that the seed comes from.
  pub seed: CapturedBlock,
  /// ChainLock signature that the coinbase of the seed block carries, from v20
  /// on.
  pub chain_lock_sig: Option<BlsSigBytes>,
  /// Masternode list that members are drawn from.
  pub masternodes: Vec<CapturedMasternode>,
  /// Snapshot of the cycle, for types that rotate.
  pub snapshot: Option<QrSnapshot>,
}

/// A quorum as the chain and the node describe it.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CapturedQuorum {
  /// Base block of the quorum.
  pub base: CapturedBlock,
  /// Height of the block with the commitment.
  pub mined_height: u32,
  /// Registrations of the members, in the order of the node.
  pub members: Vec<Hash256>,
  /// Bytes of the payload in the block.
  #[serde(with = "dash_types::serialize::hex")]
  pub raw: Vec<u8>,
  /// The payload as the node describes it.
  pub payload: QcTx,
}

impl CapturedQuorum {
  /// The commitment that the payload carries.
  pub fn commitment(&self) -> &QrCommitment<Bls12> {
    self.payload.commitment()
  }

  /// Whether the payload that the node describes is the one in the block.
  pub fn is_sound(&self) -> bool {
    let mut wire = Vec::new();
    self.payload.encode(&mut wire);
    wire == self.raw
      && self.commitment().quorum_hash() == self.base.hash
      && self.payload.height().to_u32() == self.mined_height
  }
}

/// The quorums of one cycle, with the cycles that their members come from.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct QuorumCapture {
  /// Name of the chain, as nodes report it.
  pub chain: String,
  /// Quorum type.
  pub llmq_type: LlmqType,
  /// Cycles from the latest to the oldest, one for types that do not rotate.
  pub cycles: Vec<CapturedCycle>,
  /// Quorums of the latest cycle.
  pub quorums: Vec<CapturedQuorum>,
}

impl QuorumCapture {
  /// The rules of the public chain that the capture is from.
  pub fn consensus(&self) -> Option<&'static ConsensusParams> {
    let networks = [Network::Main, Network::Testnet3].into_iter();
    let mut named = networks.filter(|network| network.chain().network_id == self.chain);
    named.next().map(|network| network.consensus())
  }
}

impl Capture for QuorumCapture {
  fn is_sound(&self) -> bool {
    let (Some(params), Some(latest)) = (self.llmq_type.params(), self.cycles.first()) else {
      return false;
    };
    // A rotated quorum takes a quarter of its members from each of four cycles.
    let (cycles, places) = if params.use_rotation {
      (4, params.signing_active_quorum_count)
    } else {
      (1, 1)
    };
    let bases: BTreeSet<_> = self.quorums.iter().map(|quorum| quorum.base.height).collect();
    self.consensus().is_some()
      && self.cycles.len() == cycles
      && !self.quorums.is_empty()
      && bases.len() == self.quorums.len()
      && self.quorums.iter().all(|quorum| {
        let place = quorum.base.height.checked_sub(latest.base.height);
        quorum.is_sound()
          && place.is_some_and(|place| place < places.into())
          && quorum.commitment().llmq_type() == self.llmq_type.into()
      })
  }
}

/// Message that names its quorum, by the name that it has on the network.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CapturedCommand {
  /// Contribution to a session.
  QContrib,
  /// Complaint of a session.
  QComplaint,
  /// Justification of a session.
  QJustify,
  /// Premature commitment of a session.
  QPCommit,
  /// Recovered signature of the quorum.
  QSigRec,
  /// Answer to a request for the data of the quorum.
  QData,
}

/// A message about one quorum, as a node received it.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CapturedMessage {
  /// Kind of the message.
  pub command: CapturedCommand,
  /// Bytes of the payload.
  #[serde(with = "dash_types::serialize::hex")]
  pub payload: Vec<u8>,
}

/// The messages of one session, with the quorum that came of it.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SessionCapture {
  /// The cycle of the quorum, which holds that quorum alone.
  pub quorum: QuorumCapture,
  /// Messages by the phase that sends them, then by arrival.
  pub messages: Vec<CapturedMessage>,
}

impl SessionCapture {
  /// Payloads of the messages that `command` names, by arrival.
  pub fn payloads(&self, command: CapturedCommand) -> impl Iterator<Item = &[u8]> {
    let messages = self.messages.iter().filter(move |message| message.command == command);
    messages.map(|message| &message.payload[..])
  }
}

impl Capture for SessionCapture {
  fn is_sound(&self) -> bool {
    let [quorum] = &self.quorum.quorums[..] else {
      return false;
    };
    // Payloads start with the type and the base block of their quorum.
    let mut prefix = Vec::new();
    self.quorum.llmq_type.encode(&mut prefix);
    quorum.base.hash.encode(&mut prefix);
    self.quorum.is_sound() && self.messages.iter().all(|message| message.payload.starts_with(&prefix))
  }
}

/// Opens the capture in the CBOR file `path`.
///
/// # Panics
///
/// Panics if the file cannot be read or does not hold a sound `T`.
pub fn open_capture<T: Capture>(path: &Path) -> T {
  let cbor = fs::read(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
  T::from_cbor(&cbor).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::Corpus;

  use rstest::{fixture, rstest};

  /// A quorum of mainnet, without the masternodes that it draws from.
  #[fixture]
  fn capture() -> QuorumCapture {
    let primitives = concat!(env!("CARGO_MANIFEST_DIR"), "/../../pkgs/primitives");
    let payloads = Corpus::open(primitives, "qctx").entries::<QcTx>("qctx", |_, _, _| {});
    let payload = payloads.into_values().next().unwrap();
    let base = CapturedBlock {
      height: 2_453_160,
      hash: payload.commitment().quorum_hash(),
    };
    let mut raw = Vec::new();
    payload.encode(&mut raw);
    QuorumCapture {
      chain: "main".into(),
      llmq_type: payload.commitment().llmq_type().into(),
      cycles: Vec::from([CapturedCycle {
        base,
        seed: base,
        chain_lock_sig: None,
        masternodes: Vec::new(),
        snapshot: None,
      }]),
      quorums: Vec::from([CapturedQuorum {
        base,
        mined_height: payload.height().to_u32(),
        members: Vec::from([Hash256::from_lendian([7; 32])]),
        raw,
        payload,
      }]),
    }
  }

  #[rstest]
  fn conversion_gives_the_same_bytes_both_ways(capture: QuorumCapture) {
    let (json, cbor) = (capture.to_json().unwrap(), capture.to_cbor().unwrap());
    assert_eq!(QuorumCapture::from_json(&json).unwrap().to_cbor().unwrap(), cbor);
    assert_eq!(QuorumCapture::from_cbor(&cbor).unwrap().to_json().unwrap(), json);
  }

  #[rstest]
  #[case::other_bytes(|capture: &mut QuorumCapture| capture.quorums[0].raw[0] ^= 1)]
  #[case::other_height(|capture: &mut QuorumCapture| capture.quorums[0].mined_height += 1)]
  #[case::other_base(|capture: &mut QuorumCapture| capture.quorums[0].base.hash = QrHash::ZERO)]
  #[case::other_cycle(|capture: &mut QuorumCapture| capture.quorums[0].base.height += 1)]
  #[case::other_type(|capture: &mut QuorumCapture| capture.llmq_type = LlmqType::Llmq50_60)]
  #[case::two_cycles(|capture: &mut QuorumCapture| capture.cycles.push(capture.cycles[0].clone()))]
  #[case::no_quorum(|capture: &mut QuorumCapture| capture.quorums.clear())]
  #[case::repeated_quorum(|capture: &mut QuorumCapture| capture.quorums.push(capture.quorums[0].clone()))]
  #[case::other_chain(|capture: &mut QuorumCapture| capture.chain = "mian".into())]
  fn unsound_captures_are_refused(mut capture: QuorumCapture, #[case] edit: fn(&mut QuorumCapture)) {
    edit(&mut capture);
    let json = serde_json::to_vec(&capture).unwrap();
    let mut cbor = Vec::new();
    ciborium::into_writer(&capture, &mut cbor).unwrap();
    assert!(QuorumCapture::from_json(&json).is_err());
    assert!(QuorumCapture::from_cbor(&cbor).is_err());
    assert!(capture.to_json().is_err());
    assert!(capture.to_cbor().is_err());
  }

  /// Keys that no type of the capture has are refused at any depth.
  #[rstest]
  #[case::capture("")]
  #[case::block("/cycles/0/base")]
  #[case::commitment("/quorums/0/payload/commitment")]
  fn unknown_keys_are_refused(capture: QuorumCapture, #[case] at: &str) {
    let mut value: Value = serde_json::from_slice(&capture.to_json().unwrap()).unwrap();
    value.pointer_mut(at).unwrap()["other"] = 1.into();
    assert!(QuorumCapture::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
  }

  #[rstest]
  fn bytes_past_the_capture_are_refused(capture: QuorumCapture) {
    let mut cbor = capture.to_cbor().unwrap();
    cbor.push(0);
    assert!(QuorumCapture::from_cbor(&cbor).is_err());
  }

  #[rstest]
  fn sessions_hold_messages_of_their_quorum(capture: QuorumCapture) {
    let mut payload = Vec::new();
    capture.llmq_type.encode(&mut payload);
    capture.quorums[0].base.hash.encode(&mut payload);
    let message = CapturedMessage {
      command: CapturedCommand::QComplaint,
      payload,
    };
    let mut session = SessionCapture {
      quorum: capture,
      messages: Vec::from([message]),
    };
    let cbor = session.to_cbor().unwrap();
    let json = SessionCapture::from_cbor(&cbor).unwrap().to_json().unwrap();
    assert_eq!(SessionCapture::from_json(&json).unwrap().to_cbor().unwrap(), cbor);

    session.messages[0].payload[1] ^= 1;
    assert!(session.to_cbor().is_err());
    session.messages.clear();
    session.quorum.quorums.push(session.quorum.quorums[0].clone());
    assert!(session.to_cbor().is_err());
  }
}
