//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Platform addresses of DIP-18.

use crate::prelude::*;
use crate::{error::ParsePlatformAddressError, PubKeyHash, Recipient, ScriptHash};

use bech32::primitives::decode::UncheckedHrpstring;
use bech32::{Bech32, Bech32m, Fe32, Hrp};
use dash_num::Hash160;
use dash_params::AddrParams;
use dash_types::Numeric;

/// Type byte of a P2PKH address.
const P2PKH_TYPE: u8 = 0xb0;

/// Type byte of a P2SH address.
const P2SH_TYPE: u8 = 0x80;

/// Longest string that bech32 allows.
const MAX_LEN: usize = 90;

impl Recipient {
  /// Encode as a Platform address.
  ///
  /// Returns `None` for `PubKey` and `Unspendable`, which have no address form,
  /// and when bech32 does not allow the prefix in `params`.
  pub fn to_platform_address(&self, params: &AddrParams) -> Option<String> {
    let (kind, hash) = match self {
      Self::PubKeyHash(h) => (P2PKH_TYPE, *h.as_bytes()),
      Self::ScriptHash(h) => (P2SH_TYPE, *h.as_bytes()),
      Self::PubKey(_) | Self::Unspendable => return None,
    };
    let mut payload = [kind; 1 + Hash160::LEN];
    payload[1..].copy_from_slice(&hash);
    let hrp = Hrp::parse(params.bech32_hrp).ok()?;
    bech32::encode_lower::<Bech32m>(hrp, &payload).ok()
  }

  /// Parse a Platform address.
  ///
  /// # Errors
  ///
  /// - [`ParsePlatformAddressError::InvalidEncoding`] if `s` is not bech32m.
  /// - [`ParsePlatformAddressError::Bech32Checksum`] if the checksum is a
  ///   bech32 checksum.
  /// - [`ParsePlatformAddressError::UnknownPrefix`] if the prefix differs from
  ///   the prefix in `params`.
  /// - [`ParsePlatformAddressError::InvalidPadding`] if the payload has over
  ///   four or non-zero padding bits.
  /// - [`ParsePlatformAddressError::InvalidLength`] if the payload has the
  ///   wrong length.
  /// - [`ParsePlatformAddressError::UnknownType`] if the type is not P2PKH or
  ///   P2SH.
  pub fn from_platform_address(s: &str, params: &AddrParams) -> Result<Self, ParsePlatformAddressError> {
    if s.len() > MAX_LEN {
      return Err(ParsePlatformAddressError::InvalidEncoding);
    }
    let unchecked = UncheckedHrpstring::new(s).map_err(|_| ParsePlatformAddressError::InvalidEncoding)?;
    if !unchecked.has_valid_checksum::<Bech32m>() {
      return Err(if unchecked.has_valid_checksum::<Bech32>() {
        ParsePlatformAddressError::Bech32Checksum
      } else {
        ParsePlatformAddressError::InvalidEncoding
      });
    }
    let prefix = params.bech32_hrp.chars().map(|c| c.to_ascii_lowercase());
    if !unchecked.hrp().lowercase_char_iter().eq(prefix) {
      return Err(ParsePlatformAddressError::UnknownPrefix);
    }

    let checked = unchecked.remove_checksum::<Bech32m>();
    let payload = regroup_5_to_8(checked.fe32_iter::<core::iter::Empty<u8>>().map(Fe32::to_u8))?;
    let payload = <[u8; 1 + Hash160::LEN]>::try_from(payload).map_err(|_| ParsePlatformAddressError::InvalidLength)?;
    let [kind, hash @ ..] = payload;
    match kind {
      P2PKH_TYPE => Ok(Self::PubKeyHash(PubKeyHash::from(hash))),
      P2SH_TYPE => Ok(Self::ScriptHash(ScriptHash::from(hash))),
      kind => Err(ParsePlatformAddressError::UnknownType(kind)),
    }
  }
}

/// Regroups 5-bit values into bytes, refusing more than 4 leftover bits and
/// non-zero padding.
fn regroup_5_to_8(values: impl Iterator<Item = u8>) -> Result<Vec<u8>, ParsePlatformAddressError> {
  let mut bytes = Vec::new();
  let (mut acc, mut bits) = (0u32, 0u32);
  for value in values {
    acc = ((acc << 5) | u32::from(value)) & 0xfff;
    bits += 5;
    if bits >= 8 {
      bits -= 8;
      bytes.push((acc >> bits) as u8);
    }
  }
  if bits >= 5 || (acc << (8 - bits)) & 0xff != 0 {
    return Err(ParsePlatformAddressError::InvalidPadding);
  }
  Ok(bytes)
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;

  use bech32::{ByteIterExt, Fe32IterExt};
  use bitcoin_primitives::script::ScriptPubKeyBuf;
  use dash_params::Network;
  use hex_conservative::hex;
  use rstest::rstest;

  const HASHES: [[u8; 20]; 4] = [
    hex!("f7da0a2b5cbd4ff6bb2c4d89b67d2f3ffeec0525"),
    hex!("a5ff0046217fd1c7d238e3e146cc5bfd90832a7e"),
    hex!("6d92674fd64472a3dfcfc3ebcfed7382bf699d7b"),
    hex!("43fa183cf3fb6e9e7dc62b692aeb4fc8d8045636"),
  ];

  // DIP-18 vectors of the reference implementation's key_io_tests at
  // v24.1.0-rc.4.
  #[rstest]
  #[case(Network::Main, false, HASHES[0], "dash1krma5z3ttj75la4m93xcndna9ullamq9y5e9n5rs")]
  #[case(Network::Main, false, HASHES[1], "dash1kzjl7qzxy9lar37j8r37z3kvt07epqe20ckxfezw")]
  #[case(Network::Main, false, HASHES[2], "dash1kpkeye606ez89g7lelp7hnldwwpt76va0v3j6x28")]
  #[case(Network::Testnet3, false, HASHES[0], "tdash1krma5z3ttj75la4m93xcndna9ullamq9y5fzq2j7")]
  #[case(Network::Testnet3, false, HASHES[1], "tdash1kzjl7qzxy9lar37j8r37z3kvt07epqe20cxp68nq")]
  #[case(Network::Testnet3, false, HASHES[2], "tdash1kpkeye606ez89g7lelp7hnldwwpt76va0vp4fcmf")]
  #[case(Network::Main, true, HASHES[3], "dash1sppl5xpu70aka8nacc4kj2htflydspzkxch4cad6")]
  #[case(Network::Testnet3, true, HASHES[3], "tdash1sppl5xpu70aka8nacc4kj2htflydspzkxc8jtru5")]
  fn platform_vectors_round_trip(
    #[case] network: Network,
    #[case] is_p2sh: bool,
    #[case] hash: [u8; 20],
    #[case] addr: &str,
  ) {
    let expected = if is_p2sh {
      Recipient::ScriptHash(ScriptHash::from(hash))
    } else {
      Recipient::PubKeyHash(PubKeyHash::from(hash))
    };
    let params = network.addr();
    assert_eq!(Recipient::from_platform_address(addr, params), Ok(expected.clone()));
    assert_eq!(expected.to_platform_address(params).as_deref(), Some(addr));
    // A string of one case decodes in either case.
    let upper = addr.to_uppercase();
    assert_eq!(Recipient::from_platform_address(&upper, params), Ok(expected));
  }

  /// The key is the generator point, which a script can pay without its hash.
  #[rstest]
  #[case::key(&hex!("210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac"))]
  #[case::unspendable(&hex!("6a"))]
  fn other_scripts_have_no_address(#[case] script: &[u8]) {
    let script = ScriptPubKeyBuf::from_bytes(script.to_vec());
    let recipient = Recipient::from_script(&script).unwrap();
    assert_eq!(recipient.to_platform_address(Network::Main.addr()), None);
  }

  /// A prefix can be given in either case. The address has it in lower case.
  #[rstest]
  fn prefix_has_no_case() {
    let params = AddrParams {
      bech32_hrp: "DASH",
      ..*Network::Main.addr()
    };
    let recipient = Recipient::PubKeyHash(PubKeyHash::from(HASHES[0]));
    let addr = recipient.to_platform_address(&params).unwrap();
    assert!(addr.starts_with("dash1"));
    assert_eq!(Recipient::from_platform_address(&addr, &params), Ok(recipient));
  }

  /// Bech32m string of `hrp` over the 5-bit groups of `values`.
  fn bech32m_of_groups(hrp: &str, values: &[u8]) -> String {
    let hrp = Hrp::parse(hrp).unwrap();
    values
      .iter()
      .map(|&value| bech32::Fe32::try_from(value).unwrap())
      .with_checksum::<Bech32m>(&hrp)
      .chars()
      .collect()
  }

  /// 5-bit groups of `bytes`, zero-padded.
  fn groups_of(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().copied().bytes_to_fes().map(bech32::Fe32::to_u8).collect()
  }

  const P2PKH_PAYLOAD: [u8; 21] = hex!("b0f7da0a2b5cbd4ff6bb2c4d89b67d2f3ffeec0525");

  #[rstest]
  #[case::empty(String::new(), ParsePlatformAddressError::InvalidEncoding)]
  #[case::garbage(String::from("not-an-address"), ParsePlatformAddressError::InvalidEncoding)]
  #[case::mixed_case(
    String::from("Dash1krma5z3ttj75la4m93xcndna9ullamq9y5e9n5rs"),
    ParsePlatformAddressError::InvalidEncoding
  )]
  #[case::bad_checksum(
    String::from("dash1krma5z3ttj75la4m93xcndna9ullamq9y5e9n5rq"),
    ParsePlatformAddressError::InvalidEncoding
  )]
  #[case::bech32_checksum(
    bech32::encode_lower::<Bech32>(Hrp::parse("dash").unwrap(), &P2PKH_PAYLOAD).unwrap(),
    ParsePlatformAddressError::Bech32Checksum
  )]
  #[case::other_network(
    String::from("tdash1krma5z3ttj75la4m93xcndna9ullamq9y5fzq2j7"),
    ParsePlatformAddressError::UnknownPrefix
  )]
  #[case::non_zero_padding(
    {
      let mut groups = groups_of(&P2PKH_PAYLOAD);
      *groups.last_mut().unwrap() |= 1;
      bech32m_of_groups("dash", &groups)
    },
    ParsePlatformAddressError::InvalidPadding
  )]
  #[case::five_leftover_bits(bech32m_of_groups("dash", &[0; 33]), ParsePlatformAddressError::InvalidPadding)]
  #[case::seven_leftover_bits(
    {
      let mut groups = groups_of(&P2PKH_PAYLOAD);
      groups.push(0);
      bech32m_of_groups("dash", &groups)
    },
    ParsePlatformAddressError::InvalidPadding
  )]
  #[case::short_hash(
    bech32::encode_lower::<Bech32m>(Hrp::parse("dash").unwrap(), &P2PKH_PAYLOAD[..20]).unwrap(),
    ParsePlatformAddressError::InvalidLength
  )]
  #[case::ninety_chars(
    bech32::encode_lower::<Bech32m>(Hrp::parse("dash").unwrap(), &[0xb0; 49]).unwrap(),
    ParsePlatformAddressError::InvalidLength
  )]
  #[case::ninety_one_chars(
    bech32::encode_lower::<Bech32m>(Hrp::parse("dash").unwrap(), &[0xb0; 50]).unwrap(),
    ParsePlatformAddressError::InvalidEncoding
  )]
  #[case::unknown_type(
    bech32::encode_lower::<Bech32m>(Hrp::parse("dash").unwrap(), &[0; 21]).unwrap(),
    ParsePlatformAddressError::UnknownType(0)
  )]
  fn from_platform_address_rejects(#[case] addr: String, #[case] expected: ParsePlatformAddressError) {
    let parsed = Recipient::from_platform_address(&addr, Network::Main.addr());
    assert_eq!(parsed, Err(expected));
  }
}
