//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Entries of the simplified masternode list.

use crate::{hash_impl, BlockHash, MnType, PlatformNodeId, ServiceV1, TxHash};

use dash_pkc::bls::BlsPkBytes;
use dash_script::PubKeyHash;
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::{impl_new, impl_type, type_id::TypeId, Numeric};
use getset::{CopyGetters, Getters};

use core::fmt;

/// Longest encoding of a [`SimplifiedMnListEntry`].
const MAX_ENTRY_SIZE: usize = 3 * 1024 * 1024;

impl_new! {
/// A single entry in the simplified masternode list.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct SimplifiedMnListEntry {
  /// Entry serialisation version.
  #[getset(get_copy = "pub")]
  version: u16,
  /// Masternode registration transaction hash.
  #[getset(get_copy = "pub")]
  pro_reg_tx_hash: TxHash,
  /// Block hash at confirmation depth.
  #[getset(get_copy = "pub")]
  confirmed_hash: BlockHash,
  /// Network service address.
  #[getset(get = "pub")]
  service: ServiceV1,
  /// BLS operator public key.
  #[getset(get_copy = "pub")]
  operator_key: BlsPkBytes,
  /// Voting key hash (HASH160).
  #[getset(get_copy = "pub")]
  voting_key_id: PubKeyHash,
  /// Whether this masternode is currently valid.
  #[getset(get_copy = "pub")]
  is_valid: bool,
  /// Masternode type (Regular or Evo).
  #[getset(get_copy = "pub")]
  mn_type: MnType,
  /// Platform HTTP port (Evo masternodes only).
  #[cfg_attr(feature = "serde", serde(rename = "platformHTTPPort"))]
  #[getset(get_copy = "pub")]
  platform_http_port: Option<u16>,
  /// Platform node ID (Evo masternodes only).
  #[getset(get_copy = "pub")]
  platform_node_id: Option<PlatformNodeId>,
}
}

impl_type!(SimplifiedMnListEntry, MAX_ENTRY_SIZE);

impl BaseCodec for SimplifiedMnListEntry {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let version = u16::decode(data)?;
    let pro_reg_tx_hash = TxHash::decode(data)?;
    let confirmed_hash = BlockHash::decode(data)?;
    let service = ServiceV1::decode(data)?;
    let operator_key = BlsPkBytes::decode(data)?;
    let voting_key_id = PubKeyHash::decode(data)?;
    let is_valid = bool::decode(data)?;

    // nType is gated by the entry's version
    let mn_type = if version >= 2 {
      MnType::from_base(u16::decode(data)?)
    } else {
      MnType::Regular
    };

    let (platform_http_port, platform_node_id) = if mn_type == MnType::Evo {
      (Some(u16::decode(data)?), Some(PlatformNodeId::decode(data)?))
    } else {
      (None, None)
    };

    Ok(Self {
      version,
      pro_reg_tx_hash,
      confirmed_hash,
      service,
      operator_key,
      voting_key_id,
      is_valid,
      mn_type,
      platform_http_port,
      platform_node_id,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.version.encode(buf);
    self.pro_reg_tx_hash.encode(buf);
    self.confirmed_hash.encode(buf);
    self.service.encode(buf);
    self.operator_key.encode(buf);
    self.voting_key_id.encode(buf);
    self.is_valid.encode(buf);
    // nType and platform fields are gated by the entry's version
    if self.version >= 2 {
      self.mn_type.to_base().encode(buf);
      if self.mn_type == MnType::Evo {
        self.platform_http_port.unwrap_or(0).encode(buf);
        self.platform_node_id.unwrap_or_default().encode(buf);
      }
    }
  }
}

hash_impl!(SimplifiedMnListEntry);

impl fmt::Display for SimplifiedMnListEntry {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}", self.pro_reg_tx_hash)
  }
}
