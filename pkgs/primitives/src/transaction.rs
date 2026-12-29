//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Dash transaction with version/type packing and optional extra payload for
//! special transactions.

use crate::block::MAX_LEGACY_BLOCK_SIZE;
use crate::payload::{AssetLock, AssetUnlock, CbTxInvalid};
use crate::prelude::*;
use crate::rules::TxContext;
use crate::sptx::{InputsHash, PayloadError, PayloadInvalid, SpecialPayload, TxType};
use crate::{codec_type, hash_impl};

use bitcoin_hashes::sha256d;
use bitcoin_primitives::script::{ScriptPubKeyBuf, ScriptSigBuf};
use bitcoin_units::SignedAmount;
use dash_llmq::QrHash;
use dash_num::make_hash;
use dash_params::BuriedDeployment;
use dash_pkc::bls::BlsSigBytes;
use dash_script::is_shared_collateral_script;
use dash_types::codec::{self, BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{impl_new, impl_type, Checkable, CompactSize, Hashable, Numeric};
use getset::{CopyGetters, Getters};

use core::fmt;

/// Maximum extra payload size in bytes.
pub const MAX_TX_EXTRA_PAYLOAD: usize = 10_000;

/// Maximum size of a transaction in bytes once DIP0001 is active.
pub const MAX_DIP0001_TX_SIZE: usize = 100_000;

/// Maximum coinbase script size in bytes.
pub const MAX_COINBASE_SCRIPT_SIZE: usize = 100;

/// Size of the quorum signing info that ends an asset unlock payload, made
/// of the requested height, quorum hash and quorum signature.
const ASSET_UNLOCK_QUORUM_INFO_SIZE: usize = size_of::<u32>() + size_of::<QrHash>() + size_of::<BlsSigBytes>();

/// Size of an asset unlock payload.
const ASSET_UNLOCK_PAYLOAD_SIZE: usize =
  size_of::<u8>() + size_of::<u64>() + size_of::<u32>() + ASSET_UNLOCK_QUORUM_INFO_SIZE;

make_hash! {
  /// SHA256d hash of a serialized transaction.
  TxHash, 32
}

hash_impl!(TxHash);

codec_type! {
/// A reference to a previous transaction output.
#[derive(Debug, Clone, Copy, CopyGetters, PartialEq, Eq, Hash, PartialOrd, Ord, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct OutPoint {
  /// Transaction hash of the referenced output.
  #[cfg_attr(feature = "serde", serde(rename = "hash"))]
  #[getset(get_copy = "pub")]
  txid: TxHash,
  /// Index of the referenced output within the transaction.
  #[getset(get_copy = "pub")]
  index: u32,
}
}

impl OutPoint {
  /// Returns `true` for the null outpoint (all-zero hash, index `u32::MAX`).
  pub fn is_null(&self) -> bool {
    self.txid.is_null() && self.index == u32::MAX
  }
}

impl fmt::Display for OutPoint {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}:{}", self.txid, self.index)
  }
}

codec_type! {
/// A transaction input.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct TxIn {
  /// The outpoint being spent.
  #[getset(get_copy = "pub")]
  prevout: OutPoint,
  /// Unlocking script.
  #[getset(get = "pub")]
  script_sig: ScriptSigBuf,
  /// Sequence number.
  #[getset(get_copy = "pub")]
  sequence: u32,
}
}

impl fmt::Display for TxIn {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "TxIn {{ prevout: {}, seq: {} }}", self.prevout, self.sequence,)
  }
}

impl_new! {
/// A transaction output.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct TxOut {
  /// Output value in duffs.
  #[cfg_attr(feature = "serde", serde(with = "bitcoin_units::amount::serde::as_sat"))]
  #[getset(get_copy = "pub")]
  value: SignedAmount,
  /// Locking script.
  #[cfg_attr(feature = "serde", serde(rename = "scriptPubKey"))]
  #[getset(get = "pub")]
  script_pubkey: ScriptPubKeyBuf,
}
}

impl_type!(TxOut);

impl BaseCodec for TxOut {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let raw = i64::decode(data)?;
    let value = SignedAmount::from_sat(raw).map_err(|_| DecodeError::InvalidValue {
      expected: vec![SignedAmount::MAX.to_sat().cast_unsigned()],
      actual: raw.cast_unsigned(),
    })?;
    Ok(Self {
      value,
      script_pubkey: ScriptPubKeyBuf::decode(data)?,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.value.to_sat().encode(buf);
    self.script_pubkey.encode(buf);
  }
}

hash_impl!(TxOut);

impl fmt::Display for TxOut {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "TxOut {{ value: {} }}", self.value.to_sat())
  }
}

/// Transaction validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Unencodable)]
pub enum TxInvalid {
  /// `bad-txns-vin-empty`
  #[error("bad-txns-vin-empty")]
  EmptyInputs,
  /// `bad-txns-vout-empty`
  #[error("bad-txns-vout-empty")]
  EmptyOutputs,
  /// `bad-txns-oversize`
  #[error("bad-txns-oversize: {size} bytes")]
  Oversize { size: usize },
  /// `bad-txns-payload-oversize`
  #[error("bad-txns-payload-oversize: {size} bytes")]
  PayloadOversize { size: usize },
  /// `bad-txns-vout-negative`
  #[error("bad-txns-vout-negative: output {index} value {value}")]
  OutputNegative { index: usize, value: i64 },
  /// `bad-txns-txouttotal-toolarge`
  #[error("bad-txns-txouttotal-toolarge: {total}")]
  OutputTotalTooLarge { total: i64 },
  /// `bad-txns-inputs-duplicate`
  #[error("bad-txns-inputs-duplicate: {outpoint}")]
  DuplicateInputs { outpoint: OutPoint },
  /// `bad-cb-length`
  #[error("bad-cb-length: {len}")]
  BadCoinbaseScriptLength { len: usize },
  /// `bad-txns-prevout-null`
  #[error("bad-txns-prevout-null: input {index}")]
  NullPrevout { index: usize },
  /// `bad-txns-payload-not-allowed`
  #[error("bad-txns-payload-not-allowed")]
  PayloadNotAllowed,
  /// `bad-txns-type`
  #[error("bad-txns-type: {tx_type}")]
  BadType { tx_type: TxType },
  /// `bad-txns-cb-type` or `bad-cb-type`
  #[error("bad-txns-cb-type: {tx_type}")]
  BadCoinbaseType { tx_type: TxType },
  /// `bad-txns-version`
  #[error("bad-txns-version: {version}")]
  BadVersion { version: i16 },
  /// `bad-tx-type-dip3-inactive`
  #[error("bad-tx-type-dip3-inactive")]
  SpecialTxInactive,
  /// `bad-shared-collateral-create`
  #[error("bad-shared-collateral-create: output {index}")]
  SharedCollateralCreate { index: usize },
  /// `bad-txns-payload-decode`
  #[error("bad-txns-payload-decode: {0}")]
  PayloadDecode(PayloadError),
  /// `bad-txns-payload-check`
  #[error("bad-txns-payload-check: {0}")]
  PayloadCheck(PayloadInvalid),
}

impl_new! {
/// A Dash transaction.
///
/// The wire format packs `version` (i16) and `tx_type` (u16) into a single
/// `i32`: `raw = (tx_type << 16) | (version & 0xffff)`.
///
/// Special transactions (type != Spend, version >= 3) carry an `extra_payload`
/// decoded separately by payload-specific decoders.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct Transaction {
  /// Transaction version (lower 16 bits of the wire i32).
  #[getset(get_copy = "pub")]
  version: i16,
  /// Transaction type (upper 16 bits of the wire i32).
  #[getset(get_copy = "pub")]
  tx_type: TxType,
  /// Transaction inputs.
  #[getset(get = "pub")]
  inputs: Vec<TxIn>,
  /// Transaction outputs.
  #[getset(get = "pub")]
  outputs: Vec<TxOut>,
  /// Lock time.
  #[getset(get_copy = "pub")]
  lock_time: u32,
  /// Extra payload for special transactions.
  #[cfg_attr(feature = "serde", serde(with = "dash_types::serialize::hex"))]
  #[getset(get = "pub")]
  extra_payload: Vec<u8>,
}
}

impl_type!(Transaction);

impl BaseCodec for Transaction {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let raw = i32::decode(data)?;
    let version = raw as i16;
    let tx_type = TxType::from_base(((raw >> 16) & 0xffff) as u16);

    Ok(Self {
      version,
      tx_type,
      inputs: Vec::decode(data)?,
      outputs: Vec::decode(data)?,
      lock_time: u32::decode(data)?,
      extra_payload: if version >= 3 && tx_type != TxType::Spend {
        let len = CompactSize::decode_len(data, crate::codec::MAX_SPTX_PAYLOAD_SIZE)?;
        codec::read_bytes(data, len)?.to_vec()
      } else {
        Vec::new()
      },
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.raw_version().encode(buf);
    self.inputs.encode(buf);
    self.outputs.encode(buf);
    self.lock_time.encode(buf);
    if self.has_extra_payload() {
      self.extra_payload.encode(buf);
    }
  }
}

impl Checkable for Transaction {
  type Error = TxInvalid;

  /// Checks the rules that hold at any height. [`Transaction::check_at`]
  /// covers the rules that depend on the block.
  fn check(&self) -> Option<Self::Error> {
    let allows_empty_vin = matches!(
      self.tx_type,
      TxType::QuorumCommitment | TxType::MnhfSignal | TxType::AssetUnlock
    );
    let allows_empty_vout = matches!(self.tx_type, TxType::QuorumCommitment | TxType::MnhfSignal);

    if !allows_empty_vin && self.inputs.is_empty() {
      return Some(TxInvalid::EmptyInputs);
    }
    if !allows_empty_vout && self.outputs.is_empty() {
      return Some(TxInvalid::EmptyOutputs);
    }

    let size = codec::encoded_size(self);
    if size > MAX_LEGACY_BLOCK_SIZE {
      return Some(TxInvalid::Oversize { size });
    }

    if !self.has_extra_payload() && !self.extra_payload.is_empty() {
      return Some(TxInvalid::PayloadNotAllowed);
    }
    if self.extra_payload.len() > MAX_TX_EXTRA_PAYLOAD {
      return Some(TxInvalid::PayloadOversize {
        size: self.extra_payload.len(),
      });
    }

    let mut total = SignedAmount::ZERO;
    for (i, output) in self.outputs.iter().enumerate() {
      let value = output.value;
      if value.is_negative() {
        return Some(TxInvalid::OutputNegative {
          index: i,
          value: value.to_sat(),
        });
      }
      total = match total.checked_add(value) {
        Some(sum) => sum,
        None => {
          return Some(TxInvalid::OutputTotalTooLarge {
            total: total.to_sat() + value.to_sat(),
          })
        }
      };
    }

    // Duplicate inputs (CVE-2018-17144).
    if self.inputs.len() > 1 {
      let mut seen = BTreeSet::new();
      for input in &self.inputs {
        if !seen.insert(&input.prevout) {
          return Some(TxInvalid::DuplicateInputs {
            outpoint: input.prevout,
          });
        }
      }
    }

    if self.is_coinbase() {
      let min_cb_size = if self.tx_type == TxType::CoinbaseCommitment {
        1
      } else {
        2
      };
      let cb_len = self.inputs[0].script_sig.len();
      if cb_len < min_cb_size || cb_len > MAX_COINBASE_SCRIPT_SIZE {
        return Some(TxInvalid::BadCoinbaseScriptLength { len: cb_len });
      }
    } else {
      for (i, input) in self.inputs.iter().enumerate() {
        if input.prevout.is_null() {
          return Some(TxInvalid::NullPrevout { index: i });
        }
      }
    }

    if let Some(e) = self.check_carrier() {
      return Some(TxInvalid::PayloadCheck(e));
    }
    if let Some(result) = self.decode_payload() {
      match result {
        Ok(ref payload) if payload.is_unknown() => {
          return Some(TxInvalid::PayloadCheck(PayloadInvalid::UnknownType(self.tx_type)));
        }
        Ok(payload) => {
          if let Some(e) = payload.check().or_else(|| payload.check_carrier(self)) {
            return Some(TxInvalid::PayloadCheck(e));
          }
          if payload.needs_v24() {
            return self.check_shared_collateral(Some(&payload));
          }
        }
        Err(e) => return Some(TxInvalid::PayloadDecode(e)),
      }
    }

    None
  }
}

impl Hashable for Transaction {
  type Hash = TxHash;

  /// Returns the txid. An asset unlock with a stable txid is hashed with its
  /// quorum signing info zeroed; see [`Transaction::has_stable_txid`].
  fn hash(&self) -> TxHash {
    let mut buf = Vec::new();
    self.encode(&mut buf);
    if self.has_stable_txid() {
      let start = buf.len() - ASSET_UNLOCK_QUORUM_INFO_SIZE;
      buf[start..].fill(0);
    }
    TxHash::from_lendian(sha256d::Hash::hash(&buf).to_byte_array())
  }
}

impl Transaction {
  /// Returns the packed i32 version field as on the wire.
  pub fn raw_version(&self) -> i32 {
    let v = (self.version as u16) as i32;
    let t = (self.tx_type.to_base() as i32) << 16;
    v | t
  }

  /// Returns the hash of the whole serialization. It differs from the txid
  /// only for an asset unlock with a stable txid.
  pub fn instance_hash(&self) -> TxHash {
    let mut buf = Vec::new();
    self.encode(&mut buf);
    TxHash::from_lendian(sha256d::Hash::hash(&buf).to_byte_array())
  }

  /// Returns the hash over the outpoints that the inputs spend, which provider
  /// payloads commit to.
  pub fn inputs_hash(&self) -> InputsHash {
    let mut buf = Vec::new();
    for input in &self.inputs {
      input.prevout.encode(&mut buf);
    }
    InputsHash::from_lendian(sha256d::Hash::hash(&buf).to_byte_array())
  }

  /// Returns `true` for an asset unlock whose payload has the size of a valid
  /// one and a version of at least 2.
  ///
  /// Its txid leaves out the quorum signing info, so re-signing it keeps the
  /// txid. Only the payload size and first byte are read, before any
  /// validation.
  pub fn has_stable_txid(&self) -> bool {
    self.has_extra_payload()
      && self.tx_type == TxType::AssetUnlock
      && self.extra_payload.len() == ASSET_UNLOCK_PAYLOAD_SIZE
      && self.extra_payload[0] >= 2
  }

  /// Checks the rules that depend on the block. A valid transaction passes
  /// [`Checkable::check`] too.
  ///
  /// Rules that need earlier blocks, unspent outputs or registered masternodes
  /// are left unchecked.
  ///
  /// [`ProUpRegTx::check_owner_at`](crate::ProUpRegTx::check_owner_at) covers
  /// the voting key.
  pub fn check_at(&self, ctx: &TxContext) -> Option<TxInvalid> {
    let tx_type = self.tx_type;
    let has_special = ctx.is_active(BuriedDeployment::Dip0003);
    if has_special {
      if self.version < 3 && tx_type != TxType::Spend {
        return Some(TxInvalid::BadType { tx_type });
      }
      if self.is_coinbase() && tx_type != TxType::CoinbaseCommitment {
        return Some(TxInvalid::BadCoinbaseType { tx_type });
      }
      if self.version < 0 {
        return Some(TxInvalid::BadVersion { version: self.version });
      }
    }
    if ctx.is_active(BuriedDeployment::Dip0001) {
      let size = codec::encoded_size(self);
      if size > MAX_DIP0001_TX_SIZE {
        return Some(TxInvalid::Oversize { size });
      }
    }
    if !has_special && self.has_extra_payload() {
      return Some(TxInvalid::SpecialTxInactive);
    }

    let payload = self.decode_payload().transpose();
    let has_v24 = ctx.is_active(BuriedDeployment::V24);
    if has_v24 {
      let payload = payload.as_ref().ok().and_then(Option::as_ref);
      if let Some(e) = self.check_shared_collateral(payload) {
        return Some(e);
      }
    }
    let payload = match payload {
      Ok(payload) => payload?,
      Err(e) => return Some(TxInvalid::PayloadDecode(e)),
    };
    if let Some(e) = payload.check_at(ctx) {
      return Some(TxInvalid::PayloadCheck(e));
    }
    // The types for shared masternodes have no masternode to act on before v24.
    (!has_v24 && payload.needs_v24()).then_some(TxInvalid::PayloadNotAllowed)
  }

  /// Checks that no output pays the shared collateral script, except the
  /// collateral of a shared registration in `payload`.
  fn check_shared_collateral(&self, payload: Option<&SpecialPayload>) -> Option<TxInvalid> {
    let collateral = match payload {
      Some(SpecialPayload::ProviderRegister(protx)) if !protx.shares().is_empty() => protx.internal_collateral(),
      _ => None,
    };
    let pays_template = |output: &TxOut| is_shared_collateral_script(output.script_pubkey.as_bytes());
    let mut outputs = self.outputs.iter().enumerate();
    outputs
      .find(|&(index, output)| Some(index) != collateral && pays_template(output))
      .map(|(index, _)| TxInvalid::SharedCollateralCreate { index })
  }

  /// Returns true when this transaction carries an extra payload.
  fn has_extra_payload(&self) -> bool {
    self.version >= 3 && self.tx_type != TxType::Spend
  }

  /// Decodes the special transaction payload, if present.
  ///
  /// Returns `None` for spend/coinbase transactions that carry no extra
  /// payload.
  ///
  /// # Errors
  ///
  /// Returns `PayloadError` if the payload bytes cannot be decoded for the
  /// declared transaction type.
  pub fn decode_payload(&self) -> Option<Result<crate::sptx::SpecialPayload, crate::sptx::PayloadError>> {
    if !self.has_extra_payload() {
      return None;
    }
    let mut cursor = &self.extra_payload[..];
    let result = crate::sptx::SpecialPayload::decode(self.tx_type, &mut cursor);
    Some(result.and_then(|payload| {
      if !cursor.is_empty() {
        return Err(crate::sptx::PayloadError::new(
          self.tx_type,
          format!("trailing bytes: {} remaining", cursor.len()),
        ));
      }
      Ok(payload)
    }))
  }

  /// Checks what the special type asks of the inputs and outputs, before the
  /// payload is read.
  fn check_carrier(&self) -> Option<PayloadInvalid> {
    if !self.has_extra_payload() {
      return None;
    }
    match self.tx_type {
      TxType::CoinbaseCommitment if !self.is_coinbase() => Some(PayloadInvalid::CbTx(CbTxInvalid::NotCoinbase)),
      TxType::AssetLock => AssetLock::locked_amount(self).err().map(PayloadInvalid::AssetLock),
      TxType::AssetUnlock => AssetUnlock::check_carrier(self).map(PayloadInvalid::AssetUnlock),
      _ => None,
    }
  }

  /// Returns `true` when the only input spends the null outpoint.
  pub(crate) fn is_coinbase(&self) -> bool {
    self.inputs.len() == 1 && self.inputs[0].prevout.is_null()
  }
}

impl fmt::Display for Transaction {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "Transaction {{ v{}, {}, {} in, {} out }}",
      self.version,
      self.tx_type,
      self.inputs.len(),
      self.outputs.len(),
    )
  }
}

#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
pub(crate) mod tests {
  use super::*;
  use crate::payload::AssetUnlockInvalid;
  use crate::provider::{ProTxVersion, DISSOLUTION, SHARED_REGISTRATION};
  use crate::sptx::ProTxInvalid;

  use bitcoin_units::BlockHeight;
  use dash_dev::{assert_json_rt, assert_serde_rt, check_sptx_raw, check_tx, vec_from_hex, Corpus, Value};
  use dash_params::Network;
  use dash_script::SHARED_COLLATERAL_SCRIPT;
  use rstest::rstest;
  use serde::Deserialize;

  #[rstest]
  #[case("spend")]
  #[case("coinbase")]
  #[case("data")]
  fn corpus_tx(#[case] section: &str) {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), section);
    let items = corpus.entries::<Transaction>(section, check_tx);
    assert_serde_rt(section, &items);
  }

  #[derive(Deserialize)]
  struct CheckVector {
    #[serde(rename = "type")]
    tx_type: u16,
    inputs: Vec<u8>,
    script_sig: usize,
    values: Vec<i64>,
    pad: usize,
    payload: usize,
    size: usize,
    reason: String,
  }

  impl CheckVector {
    fn build(&self) -> Transaction {
      let inputs = self.inputs.iter().enumerate().map(|(i, &seed)| TxIn {
        prevout: OutPoint {
          txid: TxHash::from_lendian([seed; 32]),
          index: if seed == 0 { u32::MAX } else { 0 },
        },
        script_sig: ScriptSigBuf::from_bytes(vec![0; if i == 0 { self.script_sig } else { 0 }]),
        sequence: u32::MAX,
      });
      let outputs = self.values.iter().enumerate().map(|(i, &value)| TxOut {
        value: SignedAmount::from_sat(value).unwrap(),
        script_pubkey: ScriptPubKeyBuf::from_bytes(vec![0; if i == 0 { self.pad } else { 0 }]),
      });
      Transaction {
        version: 3,
        tx_type: TxType::from_base(self.tx_type),
        inputs: inputs.collect(),
        outputs: outputs.collect(),
        lock_time: 0,
        extra_payload: vec![0; self.payload],
      }
    }
  }

  /// Payload checks run after every check the vectors cover, so payload
  /// errors count as a pass.
  pub(crate) fn reason(result: Option<TxInvalid>) -> String {
    match result {
      None | Some(TxInvalid::PayloadDecode(_) | TxInvalid::PayloadCheck(_)) => String::new(),
      Some(error) => error.to_string().split(':').next().unwrap_or_default().into(),
    }
  }

  #[rstest]
  fn check_matches_vectors() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "tx_check");
    for (i, v) in corpus.vectors::<CheckVector>("check").into_iter().enumerate() {
      let tx = v.build();
      let mut buf = Vec::new();
      tx.encode(&mut buf);
      assert_eq!(buf.len(), v.size, "vector {i}");
      assert_eq!(reason(tx.check()), v.reason, "vector {i}");
    }
  }

  #[rstest]
  #[case::negative(&[-1], 0)]
  #[case::after_valid(&[1, -1], 1)]
  #[case::total_in_range(&[SignedAmount::MAX.to_sat(), -1], 1)]
  fn check_negative_output(#[case] values: &[i64], #[case] index: usize) {
    let input = TxIn::new(
      OutPoint::new(TxHash::from_lendian([1; 32]), 0),
      ScriptSigBuf::new(),
      u32::MAX,
    );
    let outputs = values
      .iter()
      .map(|&value| TxOut::new(SignedAmount::from_sat(value).unwrap(), ScriptPubKeyBuf::new()))
      .collect();
    let tx = Transaction::new(3, TxType::Spend, vec![input], outputs, 0, Vec::new());
    let value = values[index];
    assert_eq!(tx.check(), Some(TxInvalid::OutputNegative { index, value }));
  }

  #[rstest]
  #[case::lowest(-SignedAmount::MAX.to_sat(), true)]
  #[case::highest(SignedAmount::MAX.to_sat(), true)]
  #[case::below_range(-SignedAmount::MAX.to_sat() - 1, false)]
  #[case::above_range(SignedAmount::MAX.to_sat() + 1, false)]
  #[case::i64_min(i64::MIN, false)]
  #[case::i64_max(i64::MAX, false)]
  fn decode_output_value(#[case] value: i64, #[case] decodes: bool) {
    let mut raw = value.to_le_bytes().to_vec();
    raw.push(0);
    assert_eq!(TxOut::decode(&mut &raw[..]).is_ok(), decodes);
  }

  /// A mainnet asset unlock with a version 1 payload.
  const MAINNET_UNLOCK: &str = "65fc488b35abd172726238a16cc71ef11eecb034ce05991e9a3e5ba4fd85094f";

  /// A regtest asset unlock with a version 2 payload, as txid and raw bytes,
  /// from the reference implementation's functional test
  /// feature_asset_locks.py line 1115 at v24.0.0-rc.4.
  /// `dash-cli -regtest decoderawtransaction <raw>` decodes it.
  const REGTEST_UNLOCK: (&str, &str) = ("0f9db35643e5ebca413fe5be12144185adb7236f051dbcb872162c14cea2523a", "03000900000190cff40500000000232102472c66bc4fd71f30167ac9b8888944ca749dcb0a130329ab95380be0a43c25b0ac000000009102210300000000000070110100c80300002a3631100ae30009d1bf863e5db641069985121ad4ab37dfda0800a65cc1116088250d04fb32aef4219a552f35627d46a9f448a742564cb9e7c4b107325e1f875f64a0c90d517b137cb44d359e401dce015a077ec33ba4c078e4b74f252181943daa2cc30eb90b693e3aee521016f22ddecc52b0e4c79781b76c8def1c66db46");

  /// The transactions of a corpus section, by txid.
  fn carriers(section: &str) -> alloc::collections::BTreeMap<String, Transaction> {
    let mut txs = alloc::collections::BTreeMap::new();
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), section);
    corpus.entries::<Value>(section, |raw, _, label| {
      txs.insert(label.into(), Transaction::decode(&mut &raw[..]).unwrap());
    });
    txs
  }

  /// The asset unlock `txid` of the corpus.
  fn unlock(txid: &str) -> Transaction {
    carriers("assetunlock").remove(txid).unwrap()
  }

  #[rstest]
  #[case::most_outputs(0, 32, None)]
  #[case::too_many_outputs(0, 33, Some(AssetUnlockInvalid::TooManyOutputs { count: 33 }))]
  #[case::an_input(1, 1, Some(AssetUnlockInvalid::HaveInput))]
  fn asset_unlock_spends_nothing(
    #[case] inputs: usize,
    #[case] outputs: usize,
    #[case] expected: Option<AssetUnlockInvalid>,
  ) {
    let mut tx = unlock(MAINNET_UNLOCK);
    let prevout = OutPoint::new(TxHash::from_lendian([1; 32]), 0);
    tx.inputs = vec![TxIn::new(prevout, ScriptSigBuf::new(), u32::MAX); inputs];
    tx.outputs = vec![tx.outputs[0].clone(); outputs];
    let expected = expected.map(|e| TxInvalid::PayloadCheck(PayloadInvalid::AssetUnlock(e)));
    assert_eq!(tx.check(), expected);
  }

  #[rstest]
  fn coinbase_commitment_needs_a_coinbase() {
    let (_, mut tx) = carriers("cbtx").pop_first().unwrap();
    assert_eq!(tx.check(), None);
    tx.inputs[0].prevout = OutPoint::new(TxHash::from_lendian([1; 32]), 0);
    let expected = TxInvalid::PayloadCheck(PayloadInvalid::CbTx(CbTxInvalid::NotCoinbase));
    assert_eq!(tx.check(), Some(expected));
  }

  #[rstest]
  #[case::register("proregtx")]
  #[case::update_service("proupservtx")]
  #[case::update_registrar("proupregtx")]
  #[case::update_revoke("prouprevtx")]
  fn provider_payload_commits_to_the_inputs(#[case] section: &str) {
    let mut txs = carriers(section);
    txs.retain(|_, tx| tx.check().is_none());
    let (_, mut tx) = txs.pop_first().unwrap();
    tx.inputs[0].prevout.index ^= 1;
    let expected = TxInvalid::PayloadCheck(PayloadInvalid::ProTx(ProTxInvalid::BadInputsHash));
    assert_eq!(tx.check(), Some(expected));
  }

  /// The regtest shared registration, whose collateral is output 1.
  ///
  /// It creates one shared collateral. A signature for it would be the last
  /// field of the payload.
  #[rstest]
  #[case::unchanged(|_: &mut Transaction| {}, None)]
  #[case::second_collateral(
    |tx: &mut Transaction| tx.outputs.push(tx.outputs[1].clone()),
    Some(TxInvalid::SharedCollateralCreate { index: 2 })
  )]
  #[case::other_script(
    |tx: &mut Transaction| tx.outputs[1].script_pubkey = ScriptPubKeyBuf::new(),
    Some(TxInvalid::PayloadCheck(PayloadInvalid::ProTx(ProTxInvalid::BadSharedCollateralScript)))
  )]
  #[case::collateral_signature(
    |tx: &mut Transaction| {
      tx.extra_payload.pop();
      tx.extra_payload.push(65);
      tx.extra_payload.extend([1; 65]);
    },
    Some(TxInvalid::PayloadCheck(PayloadInvalid::ProTx(ProTxInvalid::UnneededCollateralSig)))
  )]
  fn shared_registration_is_checked(#[case] edit: fn(&mut Transaction), #[case] expected: Option<TxInvalid>) {
    let raw = vec_from_hex(SHARED_REGISTRATION.1);
    let mut tx = Transaction::decode(&mut &raw[..]).unwrap();
    // The service moves from a local address to a public one.
    let local = tx.extra_payload.windows(4).position(|w| w == [127, 0, 0, 1]).unwrap();
    tx.extra_payload[local..local + 4].fill(1);
    edit(&mut tx);
    assert_eq!(tx.check(), expected);
  }

  /// A template output is refused beside a payload that needs v24. Other
  /// payloads can predate it.
  #[rstest]
  #[case::coinbase_version_4("cbtx", "ab22dcb7082a94cbf8c11091dc3f4ac3aea5aee150177137791da2b33108bacc", true)]
  #[case::asset_unlock("assetunlock", MAINNET_UNLOCK, false)]
  fn stray_collateral_needs_v24(#[case] section: &str, #[case] txid: &str, #[case] is_refused: bool) {
    let mut tx = carriers(section).remove(txid).unwrap();
    assert_eq!(tx.check(), None);
    if section == "assetunlock" {
      // Version 2 needs no v24 either.
      tx.extra_payload[0] = 2;
    }
    let index = tx.outputs.len();
    let script = ScriptPubKeyBuf::from_bytes(SHARED_COLLATERAL_SCRIPT.to_vec());
    tx.outputs.push(TxOut::new(SignedAmount::ZERO, script));
    let expected = is_refused.then_some(TxInvalid::SharedCollateralCreate { index });
    assert_eq!(tx.check(), expected);
  }

  /// Edits the outputs of an asset lock. `burn` is the index of the output that
  /// locks the amount.
  #[rstest]
  #[case::unchanged(|_: &mut Vec<TxOut>, _: usize| {}, None)]
  #[case::extra_byte(
    |outputs: &mut Vec<TxOut>, burn: usize| outputs[burn].script_pubkey = ScriptPubKeyBuf::from_bytes(vec![0x6A, 0, 0]),
    Some("bad-assetlocktx-non-empty-return")
  )]
  #[case::bare_return(
    |outputs: &mut Vec<TxOut>, burn: usize| outputs[burn].script_pubkey = ScriptPubKeyBuf::from_bytes(vec![0x6A]),
    Some("bad-assetlocktx-non-empty-return")
  )]
  #[case::no_value(
    |outputs: &mut Vec<TxOut>, burn: usize| outputs[burn].value = SignedAmount::ZERO,
    Some("bad-assetlocktx-opreturn-outofrange")
  )]
  #[case::two(
    |outputs: &mut Vec<TxOut>, burn: usize| outputs.push(outputs[burn].clone()),
    Some("bad-assetlocktx-multiple-return")
  )]
  #[case::none(
    |outputs: &mut Vec<TxOut>, burn: usize| outputs[burn].script_pubkey = ScriptPubKeyBuf::new(),
    Some("bad-assetlocktx-no-return")
  )]
  #[case::one_duff_short(
    |outputs: &mut Vec<TxOut>, burn: usize| {
      outputs[burn].value = SignedAmount::from_sat(outputs[burn].value.to_sat() - 1).unwrap();
    },
    Some("bad-assetlocktx-creditamount")
  )]
  #[case::one_duff_over(
    |outputs: &mut Vec<TxOut>, burn: usize| {
      outputs[burn].value = SignedAmount::from_sat(outputs[burn].value.to_sat() + 1).unwrap();
    },
    Some("bad-assetlocktx-creditamount")
  )]
  fn asset_lock_burns_what_it_credits(#[case] edit: fn(&mut Vec<TxOut>, usize), #[case] expected: Option<&str>) {
    let (_, mut tx) = carriers("assetlock").pop_first().unwrap();
    let is_burn = |out: &TxOut| out.script_pubkey.as_bytes() == [0x6A, 0];
    let burn = tx.outputs.iter().position(is_burn).unwrap();
    edit(&mut tx.outputs, burn);
    let error = tx.check().map(|e| e.to_string());
    let found = error.as_deref().map(|e| e.split(": ").nth(1).unwrap_or(e));
    assert_eq!(found, expected);
  }

  #[rstest]
  #[case::v1(|_: &mut Transaction| {}, false)]
  #[case::v2(|tx: &mut Transaction| tx.extra_payload[0] = 2, true)]
  #[case::v3(|tx: &mut Transaction| tx.extra_payload[0] = 3, true)]
  #[case::v2_short(
    |tx: &mut Transaction| {
      tx.extra_payload[0] = 2;
      tx.extra_payload.pop();
    },
    false
  )]
  #[case::v2_long(
    |tx: &mut Transaction| {
      tx.extra_payload[0] = 2;
      tx.extra_payload.push(0);
    },
    false
  )]
  #[case::v2_asset_lock(
    |tx: &mut Transaction| {
      tx.extra_payload[0] = 2;
      tx.tx_type = TxType::AssetLock;
    },
    false
  )]
  #[case::v2_tx_version_2(
    |tx: &mut Transaction| {
      tx.extra_payload[0] = 2;
      tx.version = 2;
    },
    false
  )]
  fn stable_txid(#[case] edit: fn(&mut Transaction), #[case] stable: bool) {
    let mut tx = unlock(MAINNET_UNLOCK);
    edit(&mut tx);
    assert_eq!(tx.has_stable_txid(), stable);
    assert_eq!(tx.hash() != tx.instance_hash(), stable);
  }

  /// A stable txid leaves out the requested height, quorum hash and quorum
  /// signature.
  #[rstest]
  #[case::v1_signature(1, 144, false)]
  #[case::v2_index(2, 1, false)]
  #[case::v2_fee(2, 12, false)]
  #[case::v2_requested_height(2, 13, true)]
  #[case::v2_signature(2, 144, true)]
  fn stable_txid_leaves_out_quorum_info(#[case] version: u8, #[case] at: usize, #[case] kept: bool) {
    let mut tx = unlock(MAINNET_UNLOCK);
    tx.extra_payload[0] = version;
    let mut other = tx.clone();
    other.extra_payload[at] ^= 1;
    assert_eq!(other.hash() == tx.hash(), kept);
    assert_ne!(other.instance_hash(), tx.instance_hash());
  }

  #[rstest]
  fn regtest_unlock() {
    let (txid, raw) = REGTEST_UNLOCK;
    assert_json_rt(&check_sptx_raw::<crate::AssetUnlock>(&vec_from_hex(raw), txid));
  }

  /// The instance hash that the reference reports for the regtest unlock.
  #[rstest]
  fn instance_hash_matches_reference() {
    let expected = TxHash::from_hex("4661437eee9c8b84d6c966f396c93993f56a58140f916d3249a805859a07efb6").unwrap();
    let tx = Transaction::decode(&mut &vec_from_hex(REGTEST_UNLOCK.1)[..]).unwrap();
    assert_eq!(tx.instance_hash(), expected);
  }

  /// The mainnet block at `height`.
  fn mainnet(height: u32) -> TxContext {
    TxContext::new(Network::Main, BlockHeight::from_u32(height))
  }

  /// A transaction with one input, a coinbase if `is_coinbase`.
  fn typed(version: i16, tx_type: TxType, is_coinbase: bool) -> Transaction {
    let prevout = if is_coinbase {
      OutPoint::new(TxHash::default(), u32::MAX)
    } else {
      OutPoint::new(TxHash::from_lendian([1; 32]), 0)
    };
    let input = TxIn::new(prevout, ScriptSigBuf::new(), u32::MAX);
    Transaction::new(version, tx_type, vec![input], Vec::new(), 0, Vec::new())
  }

  /// DIP0003 ties the type to the version, from its first block on.
  #[rstest]
  #[case::typed_version_2(2, TxType::AssetLock, false, Some(TxInvalid::BadType { tx_type: TxType::AssetLock }))]
  #[case::spend_version_2(2, TxType::Spend, false, None)]
  #[case::spend_version_3(3, TxType::Spend, false, None)]
  #[case::coinbase_version_2(2, TxType::Spend, true, Some(TxInvalid::BadCoinbaseType { tx_type: TxType::Spend }))]
  #[case::coinbase_version_3(3, TxType::Spend, true, Some(TxInvalid::BadCoinbaseType { tx_type: TxType::Spend }))]
  #[case::negative_version(-1, TxType::Spend, false, Some(TxInvalid::BadVersion { version: -1 }))]
  fn dip3_ties_type_to_version(
    #[case] version: i16,
    #[case] tx_type: TxType,
    #[case] is_coinbase: bool,
    #[case] expected: Option<TxInvalid>,
  ) {
    let tx = typed(version, tx_type, is_coinbase);
    assert_eq!(tx.check_at(&mainnet(1_028_160)), expected);
    assert_eq!(tx.check_at(&mainnet(1_028_159)), None);
  }

  #[rstest]
  fn special_types_wait_for_dip3() {
    let (_, tx) = carriers("assetlock").pop_first().unwrap();
    assert_eq!(tx.check_at(&mainnet(1_028_159)), Some(TxInvalid::SpecialTxInactive));
    assert_eq!(tx.check_at(&mainnet(1_028_160)), None);
  }

  /// The testnet coinbase at the v24 activation height.
  #[rstest]
  #[case::own_block(1_578_000, None)]
  #[case::next_block(1_578_001, Some(CbTxInvalid::BadHeight { height: BlockHeight::from_u32(1_578_000) }))]
  fn coinbase_commitment_is_checked(#[case] height: u32, #[case] expected: Option<CbTxInvalid>) {
    let tx = carriers("cbtx").remove("ab22dcb7082a94cbf8c11091dc3f4ac3aea5aee150177137791da2b33108bacc");
    let ctx = TxContext::new(Network::Testnet3, BlockHeight::from_u32(height));
    let expected = expected.map(|e| TxInvalid::PayloadCheck(PayloadInvalid::CbTx(e)));
    assert_eq!(tx.unwrap().check_at(&ctx), expected);
  }

  /// Payloads that name a height are checked against the block.
  #[rstest]
  #[case::quorum_commitment("qctx", "bad-qc-height")]
  #[case::asset_unlock("assetunlock", "bad-assetunlock-too-late")]
  fn stated_heights_are_checked(#[case] section: &str, #[case] reason: &str) {
    let (_, tx) = carriers(section).pop_first().unwrap();
    let error = tx.check_at(&mainnet(5_000_000)).map(|e| e.to_string());
    assert!(error.as_deref().is_some_and(|e| e.contains(reason)), "{error:?}");
  }

  #[rstest]
  #[case::before(782_207, 100_001, None)]
  #[case::at_the_limit(782_208, 100_000, None)]
  #[case::past_the_limit(782_208, 100_001, Some(TxInvalid::Oversize { size: 100_001 }))]
  fn dip1_limits_size(#[case] height: u32, #[case] size: usize, #[case] expected: Option<TxInvalid>) {
    let mut tx = typed(1, TxType::Spend, false);
    // The length prefix of this script is four bytes longer than the prefix of
    // an empty script.
    let script = vec![0; size - codec::encoded_size(&tx) - 4];
    tx.inputs[0].script_sig = ScriptSigBuf::from_bytes(script);
    assert_eq!(tx.check_at(&mainnet(height)), expected);
  }

  /// A special transaction that is both too early and too large is refused for
  /// its size.
  #[rstest]
  fn size_comes_before_the_type() {
    let mut tx = typed(3, TxType::AssetLock, false);
    assert_eq!(tx.check_at(&mainnet(900_000)), Some(TxInvalid::SpecialTxInactive));
    tx.inputs[0].script_sig = ScriptSigBuf::from_bytes(vec![0; MAX_DIP0001_TX_SIZE]);
    let error = tx.check_at(&mainnet(900_000));
    assert!(matches!(error, Some(TxInvalid::Oversize { .. })), "{error:?}");
  }

  /// Real transactions pass at the mainnet height before v24, or at the
  /// testnet height from which it is active.
  #[rstest]
  #[case::register("proregtx")]
  #[case::update_registrar("proupregtx")]
  #[case::update_revoke("prouprevtx")]
  #[case::asset_lock("assetlock")]
  #[case::spend("spend")]
  fn mined_transactions_pass(#[case] section: &str) {
    for (txid, tx) in carriers(section) {
      let version = match tx.decode_payload() {
        Some(Ok(SpecialPayload::ProviderRegister(p))) => Some(p.version()),
        _ => None,
      };
      let (network, height) = if version == Some(ProTxVersion::CoreV24) {
        (Network::Testnet3, 1_578_000)
      } else {
        (Network::Main, 2_588_543)
      };
      let ctx = TxContext::new(network, BlockHeight::from_u32(height));
      assert_eq!(tx.check_at(&ctx), None, "{txid}");
    }
  }

  fn template_output() -> TxOut {
    let script = ScriptPubKeyBuf::from_bytes(SHARED_COLLATERAL_SCRIPT.to_vec());
    TxOut::new(SignedAmount::ZERO, script)
  }

  /// A shared registration creates its own collateral and no other. The
  /// collateral of the vector is output 1.
  #[rstest]
  fn shared_registration_creates_its_collateral() {
    let raw = vec_from_hex(SHARED_REGISTRATION.1);
    let mut tx = Transaction::decode(&mut &raw[..]).unwrap();
    let ctx = TxContext::new(Network::Regtest, BlockHeight::from_u32(600));
    assert_eq!(tx.outputs[1].script_pubkey.as_bytes(), SHARED_COLLATERAL_SCRIPT);
    assert_eq!(tx.check_at(&ctx), None);
    tx.outputs.push(template_output());
    assert_eq!(tx.check_at(&ctx), Some(TxInvalid::SharedCollateralCreate { index: 2 }));
  }

  /// No other transaction creates a shared collateral from v24.
  #[rstest]
  #[case::spend("spend")]
  #[case::unshared_registration("proregtx")]
  #[case::asset_lock("assetlock")]
  fn other_transactions_create_no_shared_collateral(#[case] section: &str) {
    let (_, mut tx) = carriers(section).pop_first().unwrap();
    tx.outputs.insert(0, template_output());
    let expected = Some(TxInvalid::SharedCollateralCreate { index: 0 });
    assert_eq!(tx.check_at(&mainnet(2_588_544)), expected);
    assert_ne!(tx.check_at(&mainnet(2_588_543)), expected);
  }

  /// The types for shared masternodes wait for v24. The dissolution is from
  /// regtest, line 1072 of feature_masternode_shares.py at v24.0.0-rc.4.
  #[rstest]
  fn shared_types_wait_for_v24() {
    let tx = Transaction::decode(&mut &vec_from_hex(DISSOLUTION.1)[..]).unwrap();
    assert_eq!(tx.check_at(&mainnet(2_588_543)), Some(TxInvalid::PayloadNotAllowed));
    assert_eq!(tx.check_at(&mainnet(2_588_544)), None);
  }
}
