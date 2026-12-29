//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Governance objects and proposal payloads.

use crate::prelude::*;
use crate::transaction::{OutPoint, TxOut};
use crate::{codec_base, hash_impl, TxHash};

use bitcoin_hashes::sha256d;
use bitcoin_units::Amount;
use dash_num::Hash256;
use dash_params::AddrParams;
use dash_script::Recipient;
use dash_types::codec::BaseCodec;
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{enum_map, impl_new, impl_num, Checkable, Hashable, Numeric};
use getset::{CopyGetters, Getters};
use hex_conservative::DisplayHex;

/// Maximum allowed name length for governance proposals.
const MAX_PROPOSAL_NAME_LEN: usize = 40;

/// Maximum length of an amount in a trigger.
const MAX_AMOUNT_LEN: usize = 20;

/// Minimum URL length for governance proposals.
const MIN_URL_LEN: usize = 4;

/// Allowed characters in governance proposal names.
const PROPOSAL_NAME_CHARS: &[u8] = b"-_abcdefghijklmnopqrstuvwxyz0123456789";

enum_map! {
  /// Governance object type codes.
  #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, TypeId)]
  pub enum GovObjectType, i32, Unknown {
    /// Budget proposal.
    Proposal = 1 => "proposal",
    /// Superblock trigger.
    Trigger = 2 => "trigger",
  }
}

impl_num!(GovObjectType, i32);

hash_impl!(GovObjectType);

/// The `type` in the JSON of a payload, always `CODE`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Unencodable)]
struct JsonType<const CODE: i32>;

#[cfg(feature = "serde")]
impl<const CODE: i32> ::serde::Serialize for JsonType<CODE> {
  fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_i32(CODE)
  }
}

#[cfg(feature = "serde")]
impl<'de, const CODE: i32> ::serde::Deserialize<'de> for JsonType<CODE> {
  fn deserialize<D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let code = <i32 as ::serde::Deserialize>::deserialize(deserializer)?;
    if code != CODE {
      return Err(::serde::de::Error::custom(format!(
        "payload type is {code}, not {CODE}"
      )));
    }
    Ok(Self)
  }
}

/// A governance proposal payload (type 1 JSON).
///
/// ```json
/// {
///   "type": 1,
///   "name": "proposal-name",
///   "url": "https://example.com/proposal",
///   "payment_address": "XaddressHere",
///   "payment_amount": 10.5,
///   "start_epoch": 1700000000,
///   "end_epoch": 1703000000
/// }
/// ```
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, Unencodable)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct Proposal {
  #[cfg_attr(feature = "serde", serde(rename = "type"))]
  object_type: JsonType<1>,
  /// Short name (max 40 chars, lowercase alphanum + `-_`).
  #[getset(get = "pub")]
  name: String,
  /// Proposal URL.
  #[getset(get = "pub")]
  url: String,
  /// Dash address receiving payment.
  #[getset(get = "pub")]
  payment_address: String,
  /// Payment amount, a number of coins in JSON. One with a part of a duff,
  /// which the network never pays, does not deserialize.
  #[cfg_attr(feature = "serde", serde(with = "crate::serialize::amount"))]
  #[getset(get_copy = "pub")]
  payment_amount: Amount,
  /// Unix timestamp when payments begin.
  #[getset(get_copy = "pub")]
  start_epoch: i64,
  /// Unix timestamp when payments end.
  #[getset(get_copy = "pub")]
  end_epoch: i64,
}

impl Proposal {
  /// The most bytes the JSON of a proposal takes.
  pub const MAX_DATA_SIZE: usize = 512;

  /// Constructs from the field values.
  pub fn new(
    name: String,
    url: String,
    payment_address: String,
    payment_amount: Amount,
    start_epoch: i64,
    end_epoch: i64,
  ) -> Self {
    Self {
      object_type: JsonType,
      name,
      url,
      payment_address,
      payment_amount,
      start_epoch,
      end_epoch,
    }
  }

  /// The type of governance object that carries the payload.
  pub const fn object_type(&self) -> GovObjectType {
    GovObjectType::Proposal
  }

  /// Checks that the payment address is one of the network `params` are for.
  pub fn check_address(&self, params: &AddrParams) -> Option<ProposalInvalid> {
    Recipient::from_address(&self.payment_address, params)
      .is_err()
      .then_some(ProposalInvalid::BadAddress)
  }
}

/// A superblock trigger payload (type 2 JSON).
///
/// ```json
/// {
///   "type": 2,
///   "event_block_height": 123456,
///   "payment_addresses": "addr1|addr2",
///   "payment_amounts": "10.5|20.0",
///   "proposal_hashes": "hash1|hash2"
/// }
/// ```
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, Unencodable)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub struct Trigger {
  #[cfg_attr(feature = "serde", serde(rename = "type"))]
  object_type: JsonType<2>,
  /// Block height at which payments occur.
  #[getset(get_copy = "pub")]
  event_block_height: i32,
  /// Pipe-delimited payment addresses.
  #[getset(get = "pub")]
  payment_addresses: String,
  /// Pipe-delimited payment amounts.
  #[getset(get = "pub")]
  payment_amounts: String,
  /// Pipe-delimited proposal hashes.
  #[getset(get = "pub")]
  proposal_hashes: String,
}

impl Trigger {
  /// The most bytes the JSON of a trigger takes.
  pub const MAX_DATA_SIZE: usize = 512 * 1024;

  /// Constructs from the field values.
  pub fn new(
    event_block_height: i32,
    payment_addresses: String,
    payment_amounts: String,
    proposal_hashes: String,
  ) -> Self {
    Self {
      object_type: JsonType,
      event_block_height,
      payment_addresses,
      payment_amounts,
      proposal_hashes,
    }
  }

  /// The type of governance object that carries the payload.
  pub const fn object_type(&self) -> GovObjectType {
    GovObjectType::Trigger
  }

  /// Reads the payments that the trigger schedules, to addresses of the
  /// network `params` are for.
  ///
  /// Whether the event height is that of a superblock, and whether its budget
  /// covers the payments, is left to the caller. Space around an address is
  /// skipped, as the reader of base58 does it.
  ///
  /// # References
  ///
  /// - Base58 tests of the reference implementation <https://github.com/dashpay/dash/blob/1d82ae86/src/test/base58_tests.cpp#L72-L74>
  ///
  /// # Errors
  ///
  /// Returns [`TriggerInvalid`] when the lists differ in length or an entry of
  /// one does not read.
  pub fn payments(&self, params: &AddrParams) -> Result<Vec<SuperblockPayment>, TriggerInvalid> {
    let lists = [&self.payment_addresses, &self.payment_amounts, &self.proposal_hashes];
    let [addresses, amounts, hashes] = lists.map(|list| list.split('|'));
    let count = addresses.clone().count();
    if amounts.clone().count() != count || hashes.clone().count() != count {
      return Err(TriggerInvalid::CountMismatch);
    }
    let entries = addresses.zip(amounts).zip(hashes).enumerate();
    entries
      .map(|(index, ((address, amount), hash))| {
        // The base58 reader of the network skips the space around it.
        let address = address.trim_matches([' ', '\t', '\n', '\r', '\x0B', '\x0C']);
        let recipient = Recipient::from_address(address, params).map_err(|_| TriggerInvalid::BadAddress { index })?;
        let amount = parse_coins(amount).ok_or(TriggerInvalid::BadAmount { index })?;
        let hash = Some(hash)
          .filter(|hash| hash.len() == 2 * Hash256::LEN && hash.bytes().all(|b| b.is_ascii_hexdigit()))
          .and_then(|hash| Hash256::from_hex(hash).ok())
          .ok_or(TriggerInvalid::BadProposalHash { index })?;
        Ok(SuperblockPayment::new(recipient, amount, hash))
      })
      .collect()
  }
}

/// Reads a decimal number of coins, `None` unless it is a plain one that
/// counts whole duffs within the money range.
fn parse_coins(text: &str) -> Option<Amount> {
  let is_number = |digits: &str| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
  let (whole, fraction) = match text.split_once('.') {
    Some((whole, fraction)) if is_number(fraction) => (whole, fraction.trim_end_matches('0')),
    Some(_) => return None,
    None => (text, ""),
  };
  let has_leading_zero = whole.len() > 1 && whole.starts_with('0');
  if text.len() > MAX_AMOUNT_LEN || !is_number(whole) || has_leading_zero || fraction.len() > 8 {
    return None;
  }
  let sat = format!("{whole}{fraction:0<8}").parse().ok()?;
  Amount::from_sat(sat).ok()
}

/// Governance trigger validation failure.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum TriggerInvalid {
  /// The JSON is too large.
  #[error("data exceeds {} bytes: {size}", Trigger::MAX_DATA_SIZE)]
  DataTooLarge { size: usize },
  /// The lists differ in length.
  #[error("mismatched addresses, amounts and proposal hashes")]
  CountMismatch,
  /// An address is not a P2PKH or P2SH address of the network.
  #[error("payment {index} has an invalid address")]
  BadAddress { index: usize },
  /// An amount does not read as coins.
  #[error("payment {index} has an invalid amount")]
  BadAmount { index: usize },
  /// A proposal hash is not 64 hex digits.
  #[error("payment {index} has an invalid proposal hash")]
  BadProposalHash { index: usize },
}

impl_new! {
/// A payment of a superblock.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, Unencodable)]
pub struct SuperblockPayment {
  /// The key hash or script hash paid.
  #[getset(get = "pub")]
  recipient: Recipient,
  /// Payment amount.
  #[getset(get_copy = "pub")]
  amount: Amount,
  /// Hash of the proposal that the payment is for.
  #[getset(get_copy = "pub")]
  proposal_hash: Hash256,
}
}

impl SuperblockPayment {
  /// The coinbase output that makes the payment.
  pub fn to_output(&self) -> TxOut {
    TxOut::new(self.amount.to_signed(), self.recipient.to_script())
  }
}

/// Decoded governance object data payload.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Unencodable)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub enum GovData {
  /// Budget proposal.
  Proposal(Proposal),
  /// Superblock trigger.
  Trigger(Trigger),
  /// Opaque data for unknown types.
  Unknown(Vec<u8>),
}

impl_new! {
/// Governance object.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct GovObject {
  /// Parent object hash (zero for root).
  #[getset(get_copy = "pub")]
  hash_parent: TxHash,
  /// Object revision.
  #[getset(get_copy = "pub")]
  revision: i32,
  /// Creation timestamp.
  #[getset(get_copy = "pub")]
  time: i64,
  /// Collateral transaction hash.
  #[getset(get_copy = "pub")]
  collateral_hash: TxHash,
  /// Raw data bytes (JSON when decoded as string).
  #[cfg_attr(feature = "serde", serde(with = "dash_types::serialize::hex"))]
  #[getset(get = "pub")]
  data: Vec<u8>,
  /// Object type code.
  #[getset(get_copy = "pub")]
  object_type: GovObjectType,
  /// Signing masternode outpoint.
  #[getset(get_copy = "pub")]
  masternode_outpoint: OutPoint,
  /// BLS or ECDSA signature.
  #[cfg_attr(feature = "serde", serde(with = "dash_types::serialize::hex"))]
  #[getset(get = "pub")]
  sig: Vec<u8>,
}
}

codec_base!(GovObject, dash_types::MAX_SER_SIZE, {
  hash_parent,
  revision,
  time,
  collateral_hash,
  data,
  object_type,
  masternode_outpoint,
  sig: Self::MAX_SIGNATURE_SIZE,
});

impl Hashable for GovObject {
  type Hash = Hash256;

  /// Computes the canonical governance object hash.
  ///
  /// The hash input differs from the wire format: `collateral_hash` and
  /// `object_type` are excluded, and `data` is hex-encoded as ASCII bytes
  /// before hashing.
  fn hash(&self) -> Hash256 {
    let data_hex = self.data.to_lower_hex_string();

    let mut buf = Vec::new();
    self.hash_parent.encode(&mut buf);
    self.revision.encode(&mut buf);
    self.time.encode(&mut buf);
    // data hex is serialized as a string (CompactSize + bytes)
    data_hex.encode(&mut buf);
    // outpoint + dummy padding for legacy hash compat
    self.masternode_outpoint.txid().encode(&mut buf);
    self.masternode_outpoint.index().encode(&mut buf);
    0u8.encode(&mut buf);
    0xFFFF_FFFFu32.encode(&mut buf);
    self.sig.encode(&mut buf);

    Hash256::from_lendian(sha256d::Hash::hash(&buf).to_byte_array())
  }
}

impl GovObject {
  /// The most signature bytes a governance object carries.
  pub const MAX_SIGNATURE_SIZE: usize = 96;

  /// Checks the size of the data, which a proposal must meet before its JSON
  /// is read.
  pub fn check_proposal_size(&self) -> Option<ProposalInvalid> {
    let size = self.data.len();
    (size > Proposal::MAX_DATA_SIZE).then_some(ProposalInvalid::DataTooLarge { size })
  }

  /// Checks the size of the data, which a trigger must meet before its JSON
  /// is read.
  pub fn check_trigger_size(&self) -> Option<TriggerInvalid> {
    let size = self.data.len();
    (size > Trigger::MAX_DATA_SIZE).then_some(TriggerInvalid::DataTooLarge { size })
  }

  /// Returns the data as a UTF-8 string, if valid.
  pub fn data_as_string(&self) -> Option<&str> {
    core::str::from_utf8(&self.data).ok()
  }

  /// Returns the data as a hex string.
  pub fn data_as_hex(&self) -> String {
    self.data.to_lower_hex_string()
  }
}

/// Governance proposal validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Unencodable)]
pub enum ProposalInvalid {
  /// The JSON is too large.
  #[error("data exceeds {} bytes: {size}", Proposal::MAX_DATA_SIZE)]
  DataTooLarge { size: usize },
  /// Name is empty.
  #[error("invalid name: empty")]
  NameEmpty,
  /// Name exceeds maximum length.
  #[error("invalid name: {len} chars exceeds {}", MAX_PROPOSAL_NAME_LEN)]
  NameTooLong { len: usize },
  /// Name contains invalid characters.
  #[error("invalid name: disallowed characters")]
  NameInvalidChars,
  /// `end_epoch` is not after `start_epoch`.
  #[error("invalid start:end range")]
  BadEpochRange,
  /// Payment amount is not positive.
  #[error("invalid payment amount")]
  BadPaymentAmount,
  /// URL is too short.
  #[error("url too short: {len} chars")]
  UrlTooShort { len: usize },
  /// URL contains whitespace.
  #[error("url has whitespace")]
  UrlWhitespace,
  /// URL has one kind of square bracket without the other in its network
  /// location.
  #[error("url invalid")]
  BadUrl,
  /// Payment address is not a P2PKH or P2SH address of the network.
  #[error("payment address is invalid")]
  BadAddress,
}

impl Checkable for Proposal {
  type Error = ProposalInvalid;

  /// Checks the rules that need no network. [`Proposal::check_address`] has
  /// the one for the payment address, and [`GovObject::check_proposal_size`]
  /// that for the size of the JSON.
  fn check(&self) -> Option<Self::Error> {
    if self.name.is_empty() {
      return Some(ProposalInvalid::NameEmpty);
    }
    if self.name.len() > MAX_PROPOSAL_NAME_LEN {
      return Some(ProposalInvalid::NameTooLong { len: self.name.len() });
    }
    if !self
      .name
      .bytes()
      .all(|b| PROPOSAL_NAME_CHARS.contains(&b.to_ascii_lowercase()))
    {
      return Some(ProposalInvalid::NameInvalidChars);
    }

    if self.end_epoch <= self.start_epoch {
      return Some(ProposalInvalid::BadEpochRange);
    }

    if self.payment_amount == Amount::ZERO {
      return Some(ProposalInvalid::BadPaymentAmount);
    }

    if self.url.bytes().any(|b| b.is_ascii_whitespace() || b == b'\x0B') {
      return Some(ProposalInvalid::UrlWhitespace);
    }
    if self.url.len() < MIN_URL_LEN {
      return Some(ProposalInvalid::UrlTooShort { len: self.url.len() });
    }
    if !has_paired_brackets(&self.url) {
      return Some(ProposalInvalid::BadUrl);
    }

    None
  }
}

/// Whether the network location of `url`, from `//` to the path, query or
/// fragment, holds both square brackets or neither.
fn has_paired_brackets(url: &str) -> bool {
  let rest = url.split_once(':').map_or(url, |(_, rest)| rest);
  let Some(location) = rest.strip_prefix("//") else {
    return true;
  };
  let location = location.split(['/', '?', '#']).next().unwrap_or_default();
  location.contains('[') == location.contains(']')
}

#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;

  use dash_dev::{assert_serde_rt, from_json, from_json_slice, json_rejects, to_json, Corpus, Value};
  use dash_params::Network;
  use rstest::rstest;
  use serde::{Deserialize, Serialize};

  /// A proposal's JSON with `value` in place of the one of `key`.
  fn proposal_json(key: &str, value: &str) -> String {
    let fields = [
      ("type", "1"),
      ("name", "\"p\""),
      ("url", "\"https://dash.org\""),
      ("payment_address", "\"7mUyau75ATy1c6LoZeG3D57jKBkR4iHJkE\""),
      ("payment_amount", "1"),
      ("start_epoch", "1"),
      ("end_epoch", "2"),
    ];
    let fields = fields.map(|(k, v)| format!("\"{k}\":{}", if k == key { value } else { v }));
    format!("{{{}}}", fields.join(","))
  }

  #[rstest]
  #[case::trigger("2")]
  #[case::float("1.0")]
  #[case::string("\"1\"")]
  fn type_must_be_the_integer_of_a_proposal(#[case] json: &str) {
    assert!(json_rejects::<Proposal>(&proposal_json("type", json)));
  }

  #[rstest]
  #[case::whole("200", 20_000_000_000)]
  #[case::whole_float("2.0", 200_000_000)]
  #[case::fraction("10.5", 1_050_000_000)]
  #[case::least_plain_decimal("0.00001", 1000)]
  #[case::all_digits("20999999.99999999", 2_099_999_999_999_999)]
  #[case::most("21000000", 2_100_000_000_000_000)]
  fn payment_amount_is_in_coins(#[case] json: &str, #[case] sat: u64) {
    let proposal: Proposal = from_json(&proposal_json("payment_amount", json));
    assert_eq!(proposal.payment_amount.to_sat(), sat);
    let written = to_json(&proposal);
    let decimal = json.trim_end_matches(".0");
    assert!(written.contains(&format!("\"payment_amount\":{decimal},")), "{written}");
    assert_eq!(from_json::<Proposal>(&written), proposal);
  }

  /// JSON writers give 999 duffs an exponent, which the network does not read.
  #[rstest]
  #[should_panic(expected = "too small for a plain decimal")]
  fn tiny_payment_amount_is_not_written() {
    let proposal: Proposal = from_json(&proposal_json("payment_amount", "0.00000999"));
    assert_eq!(proposal.payment_amount.to_sat(), 999);
    to_json(&proposal);
  }

  #[derive(Deserialize)]
  struct AmountVector {
    amount: String,
    duffs: Option<u64>,
  }

  #[rstest]
  fn corpus_payment_amounts() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "payment_amounts");
    for v in corpus.vectors::<AmountVector>("payment_amounts") {
      assert_eq!(parse_coins(&v.amount).map(Amount::to_sat), v.duffs, "{:?}", v.amount);
    }
  }

  const ADDRESS: &str = "XgNfgrEB9n6uCY9Pi1hb2foimxPdtiZ4Z2";
  const HASH: &str = "ff8c330ccb601fae24b5ef13ad65ece78e954e377d73276b378ed839bbcc4042";

  #[rstest]
  fn payments_ignores_space_around_addresses() {
    let padded = format!(" {ADDRESS}|\u{b}{ADDRESS}\n");
    let trigger = Trigger::new(1, padded, "1|0".into(), [HASH; 2].join("|"));
    let recipient = Recipient::from_address(ADDRESS, Network::Main.addr()).unwrap();
    let hash = Hash256::from_hex(HASH).unwrap();
    let payments =
      [Amount::ONE_BTC, Amount::ZERO].map(|amount| SuperblockPayment::new(recipient.clone(), amount, hash));
    assert_eq!(trigger.payments(Network::Main.addr()), Ok(payments.to_vec()));
  }

  #[rstest]
  fn payment_is_an_output_to_its_recipient() {
    let recipient = Recipient::from_address(ADDRESS, Network::Main.addr()).unwrap();
    let output = SuperblockPayment::new(recipient.clone(), Amount::ONE_BTC, Hash256::default()).to_output();
    assert_eq!(output.value().to_sat(), 100_000_000);
    assert_eq!(Recipient::from_script(output.script_pubkey()), Some(recipient));
  }

  #[rstest]
  #[case::fewer_amounts([ADDRESS, ADDRESS], "1", [HASH, HASH], TriggerInvalid::CountMismatch)]
  #[case::empty_address([ADDRESS, ""], "1|1", [HASH, HASH], TriggerInvalid::BadAddress { index: 1 })]
  #[case::empty_amount([ADDRESS, ADDRESS], "|1", [HASH, HASH], TriggerInvalid::BadAmount { index: 0 })]
  #[case::short_hash([ADDRESS, ADDRESS], "1|1", [HASH, &HASH[2..]], TriggerInvalid::BadProposalHash { index: 1 })]
  #[case::prefixed_hash(
    [ADDRESS, ADDRESS],
    "1|1",
    [HASH, "0x8c330ccb601fae24b5ef13ad65ece78e954e377d73276b378ed839bbcc4042"],
    TriggerInvalid::BadProposalHash { index: 1 }
  )]
  fn payments_refuses(
    #[case] addresses: [&str; 2],
    #[case] amounts: &str,
    #[case] hashes: [&str; 2],
    #[case] expected: TriggerInvalid,
  ) {
    let trigger = Trigger::new(1, addresses.join("|"), amounts.into(), hashes.join("|"));
    assert_eq!(trigger.payments(Network::Main.addr()), Err(expected));
  }

  /// An unsigned object of `kind` with `size` bytes of data.
  fn sized_object(kind: GovObjectType, size: usize) -> GovObject {
    let (null, outpoint) = (TxHash::default(), OutPoint::new(TxHash::default(), u32::MAX));
    GovObject::new(null, 1, 0, null, vec![b' '; size], kind, outpoint, Vec::new())
  }

  #[rstest]
  #[case::at_the_limit(512, None)]
  #[case::past_the_limit(513, Some(ProposalInvalid::DataTooLarge { size: 513 }))]
  fn proposal_size_is_limited(#[case] size: usize, #[case] expected: Option<ProposalInvalid>) {
    assert_eq!(
      sized_object(GovObjectType::Proposal, size).check_proposal_size(),
      expected
    );
  }

  #[rstest]
  #[case::at_the_limit(524_288, None)]
  #[case::past_the_limit(524_289, Some(TriggerInvalid::DataTooLarge { size: 524_289 }))]
  fn trigger_size_is_limited(#[case] size: usize, #[case] expected: Option<TriggerInvalid>) {
    assert_eq!(
      sized_object(GovObjectType::Trigger, size).check_trigger_size(),
      expected
    );
  }

  #[rstest]
  #[case::p2sh("7mUyau75ATy1c6LoZeG3D57jKBkR4iHJkE", Network::Main, None)]
  #[case::p2pkh("XgNfgrEB9n6uCY9Pi1hb2foimxPdtiZ4Z2", Network::Main, None)]
  #[case::other_network(
    "XgNfgrEB9n6uCY9Pi1hb2foimxPdtiZ4Z2",
    Network::Testnet3,
    Some(ProposalInvalid::BadAddress)
  )]
  #[case::trailing_space(
    "XgNfgrEB9n6uCY9Pi1hb2foimxPdtiZ4Z2 ",
    Network::Main,
    Some(ProposalInvalid::BadAddress)
  )]
  #[case::empty("", Network::Main, Some(ProposalInvalid::BadAddress))]
  fn address_is_of_the_network(
    #[case] address: &str,
    #[case] network: Network,
    #[case] expected: Option<ProposalInvalid>,
  ) {
    let proposal: Proposal = from_json(&proposal_json("payment_address", &to_json(&address)));
    assert_eq!(proposal.check_address(network.addr()), expected);
  }

  #[rstest]
  #[case::plain("https://dash.org/p?a[=1", None)]
  #[case::paired("http://[::1]:80/path", None)]
  #[case::paired_in_reverse("http://][", None)]
  #[case::no_location("mailto:[a", None)]
  #[case::open_only("http://[::1/path", Some(ProposalInvalid::BadUrl))]
  #[case::colon_ends_the_scheme("//::1]", None)]
  #[case::close_after_scheme("http://::1]?q", Some(ProposalInvalid::BadUrl))]
  #[case::short("a.b", Some(ProposalInvalid::UrlTooShort { len: 3 }))]
  #[case::short_with_space("a b", Some(ProposalInvalid::UrlWhitespace))]
  #[case::vertical_tab("https://dash.org/\u{b}", Some(ProposalInvalid::UrlWhitespace))]
  fn url_is_well_formed(#[case] url: &str, #[case] expected: Option<ProposalInvalid>) {
    let proposal: Proposal = from_json(&proposal_json("url", &to_json(&url)));
    assert_eq!(proposal.check(), expected);
  }

  #[rstest]
  #[case::negative("-1")]
  #[case::negative_float("-0.5")]
  #[case::string("\"10.5\"")]
  #[case::above_range("21000001")]
  #[case::overflow("18446744073709551615")]
  #[case::half_a_duff("0.000000005")]
  #[case::duff_and_a_half("0.000000015")]
  #[case::ninth_decimal("0.123456789")]
  fn payment_amount_refuses(#[case] json: &str) {
    assert!(json_rejects::<Proposal>(&proposal_json("payment_amount", json)));
  }

  #[rstest]
  fn corpus_govobj_wire() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "govobj");
    corpus.entries::<Value>("govobj", |raw, _, label| {
      let decoded = GovObject::decode(&mut &raw[..]).unwrap();
      let mut encoded = Vec::new();
      decoded.encode(&mut encoded);
      assert_eq!(encoded, raw, "{label}: encode");
    });
  }

  /// Corpus representation of a governance object.
  ///
  /// Mirrors [`GovObject`] but stores the inner `data` payload as
  /// structured JSON instead of a hex blob.
  #[derive(Debug, PartialEq, Serialize, Deserialize)]
  #[serde(rename_all = "camelCase")]
  struct GovCorpusDetails {
    hash_parent: TxHash,
    revision: i32,
    collateral_hash: TxHash,
    object_type: GovObjectType,
    time: i64,
    masternode_outpoint: OutPoint,
    #[serde(with = "dash_types::serialize::hex")]
    sig: Vec<u8>,
    data: Value,
  }

  impl GovCorpusDetails {
    fn assert_matches(&self, obj: &GovObject, label: &str) {
      assert_eq!(self.hash_parent, obj.hash_parent, "{label}: hash_parent");
      assert_eq!(self.revision, obj.revision, "{label}: revision");
      assert_eq!(self.time, obj.time, "{label}: time");
      assert_eq!(self.collateral_hash, obj.collateral_hash, "{label}: collateral_hash");
      assert_eq!(self.object_type, obj.object_type, "{label}: object_type");
      assert_eq!(
        self.masternode_outpoint, obj.masternode_outpoint,
        "{label}: masternode_outpoint"
      );
      assert_eq!(self.sig, obj.sig, "{label}: sig");

      let wire_data: Value = from_json_slice(&obj.data);
      assert_eq!(self.data, wire_data, "{label}: data");
    }
  }

  #[rstest]
  #[case("proposals")]
  #[case("triggers")]
  fn corpus_govobj(#[case] section: &str) {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), section);
    let items = corpus.entries::<GovCorpusDetails>(section, |raw, details, label| {
      let obj = GovObject::decode(&mut &raw[..]).unwrap();
      details.assert_matches(&obj, label);

      if obj.object_type == GovObjectType::Proposal {
        let proposal: Proposal = from_json_slice(&obj.data);
        let faults = [
          obj.check_proposal_size(),
          proposal.check(),
          proposal.check_address(Network::Main.addr()),
        ];
        assert_eq!(faults, [None, None, None], "{label}");
        assert_eq!(from_json::<Value>(&to_json(&proposal)), details.data, "{label}");
      }
      if obj.object_type == GovObjectType::Trigger {
        let trigger: Trigger = from_json_slice(&obj.data);
        let is_payable = |network: &Network| {
          let Ok(payments) = trigger.payments(network.addr()) else {
            return false;
          };
          let join =
            |text: &dyn Fn(&SuperblockPayment) -> String| payments.iter().map(text).collect::<Vec<_>>().join("|");
          let coin = Amount::ONE_BTC.to_sat();
          assert_eq!(
            join(&|p| p.recipient.to_address(network.addr()).unwrap()),
            trigger.payment_addresses
          );
          assert_eq!(
            join(&|p| format!("{}.{:08}", p.amount.to_sat() / coin, p.amount.to_sat() % coin)),
            trigger.payment_amounts
          );
          assert_eq!(join(&|p| p.proposal_hash.to_string()), trigger.proposal_hashes);
          true
        };
        assert!(
          [Network::Main, Network::Testnet3].iter().any(is_payable),
          "{label}: payments"
        );
        assert_eq!(from_json::<Value>(&to_json(&trigger)), details.data, "{label}");
      }

      let mut encoded = Vec::new();
      obj.encode(&mut encoded);
      assert_eq!(encoded, raw, "{label}: encode");

      let expected_hash = Hash256::from_hex(label).unwrap();
      assert_eq!(obj.hash(), expected_hash, "{label}: hash");
    });
    assert_serde_rt(section, &items);
  }
}
