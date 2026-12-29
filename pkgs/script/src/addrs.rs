//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Output script classification and addressing.

use crate::prelude::*;
use crate::{error::ParseAddressError, opcode::Opcode, PubKeyHash, ScriptHash};

use base58ck::decode_check_to_array;
use bitcoin_primitives::script::{Builder, ScriptPubKey, ScriptPubKeyBuf};
use dash_num::Hash160;
use dash_params::AddrParams;
use dash_pkc::ecdsa::EcdsaPkBytes;
use dash_types::codec::BaseCodec;
use dash_types::{type_cvrt, type_id::Unencodable, Hashable, Numeric};

/// Recipient of a transaction output.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Unencodable)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "type", content = "data"))]
pub enum Recipient {
  /// Pay-to-public-key.
  #[cfg_attr(feature = "serde", serde(rename = "p2pk"))]
  PubKey(EcdsaPkBytes),
  /// Pay-to-public-key-hash.
  #[cfg_attr(feature = "serde", serde(rename = "p2pkh"))]
  PubKeyHash(PubKeyHash),
  /// Pay-to-script-hash.
  #[cfg_attr(feature = "serde", serde(rename = "p2sh"))]
  ScriptHash(ScriptHash),
  /// Provably unspendable `OP_RETURN`.
  #[cfg_attr(feature = "serde", serde(rename = "unspendable"))]
  Unspendable,
}

impl Recipient {
  /// Parse a scriptPubKey. Returns `None` for unrecognized patterns.
  pub fn from_script(script: &ScriptPubKey) -> Option<Self> {
    let bytes = script.as_bytes();
    if script.is_p2pkh() {
      let hash: [u8; Hash160::LEN] = bytes[3..23].try_into().ok()?;
      return Some(Self::PubKeyHash(PubKeyHash::from(hash)));
    }
    if script.is_p2sh() {
      let hash: [u8; Hash160::LEN] = bytes[2..22].try_into().ok()?;
      return Some(Self::ScriptHash(ScriptHash::from(hash)));
    }
    if script.is_op_return() {
      return Some(Self::Unspendable);
    }

    // P2PK: <33 or 65 byte pubkey> OP_CHECKSIG
    match bytes {
      [len, key @ .., op] if usize::from(*len) == key.len() && *op == Opcode::CheckSig.to_base() => {
        EcdsaPkBytes::from_bytes(key).map(Self::PubKey)
      }
      _ => None,
    }
  }

  /// Encode as an address.
  ///
  /// Returns `None` for `Unspendable`, which has no address form.
  pub fn to_address(&self, params: &AddrParams) -> Option<String> {
    match self {
      Self::PubKeyHash(h) => Some(h.to_base58c(params.pubkey_addr)),
      Self::ScriptHash(h) => Some(h.to_base58c(params.script_addr)),
      Self::PubKey(pk) => Some(pk.hash().to_base58c(params.pubkey_addr)),
      Self::Unspendable => None,
    }
  }

  /// Parse an address.
  ///
  /// # Errors
  ///
  /// - [`ParseAddressError::InvalidChar`] if `s` has a character outside the
  ///   alphabet.
  /// - [`ParseAddressError::InvalidChecksum`] if the checksum does not match.
  /// - [`ParseAddressError::InvalidLength`] if the payload has the wrong
  ///   length.
  /// - [`ParseAddressError::UnknownVersion`] if the version is not P2PKH or
  ///   P2SH in `params`.
  pub fn from_address(s: &str, params: &AddrParams) -> Result<Self, ParseAddressError> {
    let [version, hash @ ..] = decode_check_to_array::<{ Hash160::LEN + 1 }>(s).map_err(|e| {
      if let Some(c) = e.invalid_character() {
        ParseAddressError::InvalidChar(c)
      } else if e.incorrect_checksum().is_some() {
        ParseAddressError::InvalidChecksum
      } else {
        ParseAddressError::InvalidLength
      }
    })?;
    if version == params.pubkey_addr {
      Ok(Self::PubKeyHash(PubKeyHash::from(hash)))
    } else if version == params.script_addr {
      Ok(Self::ScriptHash(ScriptHash::from(hash)))
    } else {
      Err(ParseAddressError::UnknownVersion(version))
    }
  }

  /// Encode as a scriptPubKey.
  pub fn to_script(&self) -> ScriptPubKeyBuf {
    let script = match self {
      Self::PubKeyHash(h) => Builder::new()
        .push_opcode(Opcode::Dup.into())
        .push_opcode(Opcode::Hash160.into())
        .push_slice(h.as_bytes())
        .push_opcode(Opcode::EqualVerify.into())
        .push_opcode(Opcode::CheckSig.into()),
      Self::ScriptHash(h) => Builder::new()
        .push_opcode(Opcode::Hash160.into())
        .push_slice(h.as_bytes())
        .push_opcode(Opcode::Equal.into()),
      Self::PubKey(pk) => {
        // The length prefix of an encoded key is also its push opcode.
        let mut key = Vec::new();
        pk.encode(&mut key);
        Builder::from(key).push_opcode(Opcode::CheckSig.into())
      }
      Self::Unspendable => Builder::new().push_opcode(Opcode::Return.into()),
    };
    script.into_script()
  }
}

type_cvrt!(
  enum Recipient {
    PubKey(EcdsaPkBytes),
    PubKeyHash(PubKeyHash),
    ScriptHash(ScriptHash),
  }
);

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;

  use dash_params::Network;
  use hex_conservative::hex;
  use rstest::rstest;

  // The generator point's coordinates shared across P2PK vectors
  macro_rules! gen_x {
    () => {
      "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    };
  }
  macro_rules! gen_y {
    () => {
      "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
    };
  }

  // OP_DUP OP_HASH160, a zero hash160, then OP_EQUALVERIFY OP_CHECKSIG.
  const P2PKH: [u8; 25] = hex!(concat!("76a914", "0000000000000000000000000000000000000000", "88ac"));
  // OP_HASH160, the same zero hash160, then OP_EQUAL.
  const P2SH: [u8; 23] = hex!(concat!("a914", "0000000000000000000000000000000000000000", "87"));
  // The generator is used so the vectors are real keys.
  const P2PK_COMP_EVEN: [u8; 35] = hex!(concat!("21", "02", gen_x!(), "ac"));
  // Same X, 0x03 header: the other root, i.e. the negated generator, Y odd.
  const P2PK_COMP_ODD: [u8; 35] = hex!(concat!("21", "03", gen_x!(), "ac"));
  // The generator again, both coordinates spelled out.
  const P2PK_UNCOMP: [u8; 67] = hex!(concat!("41", "04", gen_x!(), gen_y!(), "ac"));
  // X = 0 has no point on the curve, but the SEC1 framing is well-formed, so
  // a structural classifier still reads it as P2PK.
  const P2PK_X_ZERO: [u8; 35] = hex!(concat!(
    "21",
    "02",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "ac",
  ));
  // The generator's X with a Y that is not its square root: likewise
  // well-formed, just as unspendable.
  const P2PK_BAD_Y: [u8; 67] = hex!(concat!(
    "41",
    "04",
    gen_x!(),
    "0000000000000000000000000000000000000000000000000000000000000001",
    "ac",
  ));

  #[rstest]
  #[case::p2pkh(&P2PKH, Recipient::PubKeyHash(PubKeyHash::from([0; Hash160::LEN])))]
  #[case::p2sh(&P2SH, Recipient::ScriptHash(ScriptHash::from([0; Hash160::LEN])))]
  #[case::p2pkh_nonzero(
    &hex!("76a914010203040506070809101112131415161718192088ac"),
    Recipient::PubKeyHash(PubKeyHash::from(hex!("0102030405060708091011121314151617181920"))),
  )]
  #[case::p2sh_nonzero(
    &hex!("a914aabbccddee00112233445566778899aabbccddee87"),
    Recipient::ScriptHash(ScriptHash::from(hex!("aabbccddee00112233445566778899aabbccddee"))),
  )]
  #[case::op_return_data(&hex!("6a04deadbeef"), Recipient::Unspendable)]
  #[case::op_return_bare(&[Opcode::Return.to_base()], Recipient::Unspendable)]
  fn from_script_matches(#[case] script: &[u8], #[case] expected: Recipient) {
    assert_eq!(Recipient::from_script(ScriptPubKey::from_bytes(script)), Some(expected));
  }

  #[rstest]
  #[case::p2pk_even(&P2PK_COMP_EVEN, &P2PK_COMP_EVEN[1..34])]
  #[case::p2pk_odd(&P2PK_COMP_ODD, &P2PK_COMP_ODD[1..34])]
  #[case::p2pk_uncomp(&P2PK_UNCOMP, &P2PK_UNCOMP[1..66])]
  #[case::p2pk_x_not_on_curve(&P2PK_X_ZERO, &P2PK_X_ZERO[1..34])]
  #[case::p2pk_y_not_a_root(&P2PK_BAD_Y, &P2PK_BAD_Y[1..66])]
  fn from_script_p2pk(#[case] script: &[u8], #[case] key_bytes: &[u8]) {
    assert!(matches!(
      Recipient::from_script(ScriptPubKey::from_bytes(script)),
      Some(Recipient::PubKey(pk)) if pk.as_bytes() == key_bytes
    ));
  }

  #[rstest]
  #[case::empty(&[])]
  #[case::p2pkh_extra_byte(&hex!("76a914000000000000000000000000000000000000000088acac"))]
  #[case::p2pkh_truncated(&hex!("76a9140000000088ac"))]
  #[case::p2pkh_wrong_trailing(&hex!("76a91400000000000000000000000000000000000000001414"))]
  #[case::p2pkh_wrong_leading(&hex!("a91400000000000000000000000000000000000000008888ac6a"))]
  #[case::p2sh_pushdata1(&hex!("a94c14000000000000000000000000000000000000000087"))]
  #[case::p2sh_wrong_leading(&hex!("611400000000000000000000000000000000000000000087"))]
  #[case::p2sh_wrong_trailing(&hex!("a9140000000000000000000000000000000000000000ac"))]
  #[case::p2pk_missing_checksig(&hex!(
    "21020000000000000000000000000000000000000000000000000000000000000000"
  ))]
  #[case::p2pk_wrong_trailing(&hex!(
    "2102000000000000000000000000000000000000000000000000000000000000000088"
  ))]
  #[case::p2pk_too_short(&hex!("210200ac"))]
  #[case::arithmetic(&hex!("59935b87"))]
  #[case::p2sh_pushdata2(&hex!("4d1400000000000000000000000000000000000000000087"))]
  #[case::p2sh_pushdata4(&hex!("4e14000000000000000000000000000000000000000000000087"))]
  fn from_script_rejects(#[case] script: &[u8]) {
    assert!(Recipient::from_script(ScriptPubKey::from_bytes(script)).is_none());
  }

  #[rstest]
  #[case::p2pk(&P2PK_COMP_EVEN, Some("XmN7PQYWKn5MJFna5fRYgP6mxT2F7xpekE"))]
  #[case::p2pkh(&P2PKH, Some("XagqqFetxiDb9wbartKDrXgnqLah6SqX2S"))]
  #[case::p2sh(
    &hex!("a914242424242424242424242424242424242424242487"),
    Some("7VhkNn2LJ9YE35ZGbWkfPjKisrCFT7ovqy"),
  )]
  #[case::op_return(&hex!("6a00"), None)]
  fn to_address_encodes(#[case] script: &[u8], #[case] expected: Option<&str>) {
    let addr =
      Recipient::from_script(ScriptPubKey::from_bytes(script)).and_then(|r| r.to_address(Network::Main.addr()));
    assert_eq!(addr.as_deref(), expected);
  }

  // `Unspendable` is deliberately excluded: it discards the OP_RETURN operand,
  // so it is the one variant that cannot round-trip.
  #[rstest]
  #[case::p2pkh(&P2PKH)]
  #[case::p2sh(&P2SH)]
  #[case::p2pk_even(&P2PK_COMP_EVEN)]
  #[case::p2pk_odd(&P2PK_COMP_ODD)]
  #[case::p2pk_uncomp(&P2PK_UNCOMP)]
  fn to_script_round_trips(#[case] script: &[u8]) {
    let recipient = Recipient::from_script(ScriptPubKey::from_bytes(script)).unwrap();
    assert_eq!(recipient.to_script().as_bytes(), script);
  }

  #[rstest]
  fn unspendable_to_script_drops_operand() {
    let recipient = Recipient::from_script(ScriptPubKey::from_bytes(&hex!("6a04deadbeef"))).unwrap();
    assert_eq!(recipient.to_script().as_bytes(), &[Opcode::Return.to_base()]);
  }

  #[rstest]
  #[case::p2pkh("XdywTHuctyLo75vU4gjnVFeve7erBRcpzP", Recipient::PubKeyHash(PubKeyHash::from([0x24; Hash160::LEN])))]
  #[case::p2sh("7VhkNn2LJ9YE35ZGbWkfPjKisrCFT7ovqy", Recipient::ScriptHash(ScriptHash::from([0x24; Hash160::LEN])))]
  fn from_address_round_trips(#[case] addr: &str, #[case] expected: Recipient) {
    let recipient = Recipient::from_address(addr, Network::Main.addr()).unwrap();
    assert_eq!(recipient, expected);
    assert_eq!(recipient.to_address(Network::Main.addr()).as_deref(), Some(addr));
  }

  #[rstest]
  // The testnet version byte matches no mainnet address type.
  #[case::wrong_version("yPcYUEz4LWzsSpr1dY4BXH5GvQ9DdCV6cv", ParseAddressError::UnknownVersion(140))]
  #[case::bad_checksum("7VhkNn2LJ9YE35ZGbWkfPjKisrCFT7ovqz", ParseAddressError::InvalidChecksum)]
  #[case::not_base58("not an address", ParseAddressError::InvalidChar(b' '))]
  #[case::empty("", ParseAddressError::InvalidLength)]
  #[case::missing_byte("7VhkNn2LJ9YE35ZGbWkfPjKisrCFT7ovq", ParseAddressError::InvalidLength)]
  fn from_address_rejects(#[case] addr: &str, #[case] expected: ParseAddressError) {
    assert_eq!(Recipient::from_address(addr, Network::Main.addr()), Err(expected));
  }
}
