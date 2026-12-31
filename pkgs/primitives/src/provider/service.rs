//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Network info and platform fields of provider payloads.

use super::{PlatformNodeId, ProTxVersion};
use crate::sptx::{MnType, ProTxInvalid};
use crate::types::{NIError, NIPurpose, NITrait, NetInfo, NetInfoV1, NetInfoV2};

use dash_params::Network;
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::Checkable;

/// Platform node ID, P2P port and HTTP port of a payload.
pub(super) type PlatformFields = (Option<PlatformNodeId>, Option<u16>, Option<u16>);

/// Reads the network info in the layout `version` sets.
pub(super) fn decode_net_info(version: ProTxVersion, data: &mut &[u8]) -> Result<NetInfo, DecodeError> {
  if version >= ProTxVersion::CoreV24 {
    NetInfoV2::decode(data).map(NetInfo::Extended)
  } else {
    NetInfoV1::decode(data).map(NetInfo::Legacy)
  }
}

/// Writes the network info, or nothing when its layout is not the one
/// `version` sets, which [`check_net_info_version`] refuses.
pub(super) fn encode_net_info(version: ProTxVersion, net_info: &NetInfo, buf: &mut impl EncodeBuf) {
  match net_info {
    NetInfo::Extended(ext) if version >= ProTxVersion::CoreV24 => ext.encode(buf),
    NetInfo::Legacy(svc) if version < ProTxVersion::CoreV24 => svc.encode(buf),
    _ => {}
  }
}

/// Checks that the network info is in the layout `version` sets.
pub(super) fn check_net_info_version(version: ProTxVersion, net_info: &NetInfo) -> Option<ProTxInvalid> {
  let is_extended = matches!(net_info, NetInfo::Extended(_));
  (is_extended != (version >= ProTxVersion::CoreV24)).then_some(ProTxInvalid::NetInfoVersionMismatch)
}

/// Checks the network info itself, and that an extended one has the entries
/// that `mn_type` needs and no others.
pub(super) fn check_net_info(mn_type: MnType, net_info: &NetInfo) -> Option<ProTxInvalid> {
  if let Some(error) = net_info.check() {
    return Some(ProTxInvalid::NetInfoInvalid { error });
  }
  let NetInfo::Extended(ext) = net_info else {
    return None;
  };
  if !ext.has_entries(NIPurpose::CoreP2p) {
    return Some(ProTxInvalid::NetInfoEmpty);
  }
  let has_p2p = ext.has_entries(NIPurpose::PlatformP2p);
  let has_https = ext.has_entries(NIPurpose::PlatformHttps);
  match mn_type {
    MnType::Regular if has_p2p || has_https => Some(ProTxInvalid::NetInfoInvalid {
      error: NIError::Malformed,
    }),
    MnType::Evo if !has_p2p || !has_https => Some(ProTxInvalid::NetInfoEmpty),
    _ => None,
  }
}

/// Reads the platform fields, which only an Evo payload carries. Its ports are
/// part of the network info from version 3.
pub(super) fn decode_platform_fields(
  version: ProTxVersion,
  mn_type: MnType,
  data: &mut &[u8],
) -> Result<PlatformFields, DecodeError> {
  if mn_type != MnType::Evo {
    return Ok((None, None, None));
  }
  let node_id = PlatformNodeId::decode(data)?;
  if version >= ProTxVersion::CoreV24 {
    return Ok((Some(node_id), None, None));
  }
  Ok((Some(node_id), Some(u16::decode(data)?), Some(u16::decode(data)?)))
}

/// Writes the platform fields that `version` and `mn_type` carry.
pub(super) fn encode_platform_fields(
  version: ProTxVersion,
  mn_type: MnType,
  (node_id, p2p_port, http_port): PlatformFields,
  buf: &mut impl EncodeBuf,
) {
  if mn_type != MnType::Evo {
    return;
  }
  node_id.unwrap_or_default().encode(buf);
  if version < ProTxVersion::CoreV24 {
    p2p_port.unwrap_or(0).encode(buf);
    http_port.unwrap_or(0).encode(buf);
  }
}

/// Checks that only the platform fields `version` and `mn_type` carry are set,
/// that an Evo node's platform node ID is not null and that its ports differ
/// from the mainnet Core port, each other and the Core port of `net_info`.
pub(super) fn check_platform_fields(
  version: ProTxVersion,
  mn_type: MnType,
  (node_id, p2p_port, http_port): PlatformFields,
  net_info: &NetInfo,
) -> Option<ProTxInvalid> {
  if mn_type == MnType::Evo && node_id.is_some_and(|id| id.is_null()) {
    return Some(ProTxInvalid::NullPlatformNodeId);
  }
  let has_node_id = mn_type == MnType::Evo;
  let has_ports = has_node_id && version < ProTxVersion::CoreV24;
  let is_carried =
    node_id.is_some() == has_node_id && p2p_port.is_some() == has_ports && http_port.is_some() == has_ports;
  if !is_carried {
    return Some(ProTxInvalid::BadPlatformFields);
  }

  let (p2p, http) = p2p_port.zip(http_port)?;
  let mainnet_port = Network::Main.chain().default_port;
  if p2p == mainnet_port {
    return Some(ProTxInvalid::BadPlatformP2pPort { port: p2p });
  }
  if http == mainnet_port {
    return Some(ProTxInvalid::BadPlatformHttpPort { port: http });
  }
  let core = net_info.primary().map_or(0, |service| service.port());
  (p2p == http || p2p == core || http == core).then_some(ProTxInvalid::DuplicatePlatformPorts)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::prelude::*;
  use crate::types::{AddrV1, AddrV2, NIEntry, ServiceV1, ServiceV2};

  use rstest::rstest;

  const CORE: NIPurpose = NIPurpose::CoreP2p;
  const P2P: NIPurpose = NIPurpose::PlatformP2p;
  const HTTPS: NIPurpose = NIPurpose::PlatformHttps;

  const MALFORMED: ProTxInvalid = ProTxInvalid::NetInfoInvalid {
    error: NIError::Malformed,
  };

  /// An extended network info with one service for each of `purposes`.
  fn extended(purposes: &[NIPurpose]) -> NetInfo {
    let groups = purposes.iter().zip(20_000..).map(|(purpose, port)| {
      let service = ServiceV2::new(AddrV2::Ipv4([1, 1, 1, 1]), port);
      (*purpose, vec![NIEntry::Service(service)])
    });
    NetInfo::Extended(NetInfoV2::new(1, groups.collect()))
  }

  /// Every node needs a core entry. An Evo node also needs both platform
  /// entries, and a regular one has neither.
  #[rstest]
  #[case::regular(MnType::Regular, &[CORE], None)]
  #[case::regular_with_p2p(MnType::Regular, &[CORE, P2P], Some(MALFORMED))]
  #[case::regular_with_https(MnType::Regular, &[CORE, HTTPS], Some(MALFORMED))]
  #[case::evo(MnType::Evo, &[CORE, P2P, HTTPS], None)]
  #[case::evo_without_core(MnType::Evo, &[P2P, HTTPS], Some(ProTxInvalid::NetInfoEmpty))]
  #[case::evo_without_p2p(MnType::Evo, &[CORE, HTTPS], Some(ProTxInvalid::NetInfoEmpty))]
  #[case::evo_without_https(MnType::Evo, &[CORE, P2P], Some(ProTxInvalid::NetInfoEmpty))]
  fn entries_follow_the_node_type(
    #[case] mn_type: MnType,
    #[case] purposes: &[NIPurpose],
    #[case] expected: Option<ProTxInvalid>,
  ) {
    assert_eq!(check_net_info(mn_type, &extended(purposes)), expected);
  }

  #[rstest]
  #[case::distinct(26_656, 443, None)]
  #[case::p2p_mainnet_core(9_999, 443, Some(ProTxInvalid::BadPlatformP2pPort { port: 9_999 }))]
  #[case::http_mainnet_core(26_656, 9_999, Some(ProTxInvalid::BadPlatformHttpPort { port: 9_999 }))]
  #[case::equal(443, 443, Some(ProTxInvalid::DuplicatePlatformPorts))]
  #[case::p2p_is_core(19_999, 443, Some(ProTxInvalid::DuplicatePlatformPorts))]
  #[case::http_is_core(26_656, 19_999, Some(ProTxInvalid::DuplicatePlatformPorts))]
  fn platform_ports_are_distinct(#[case] p2p: u16, #[case] http: u16, #[case] expected: Option<ProTxInvalid>) {
    let service = ServiceV1::new(AddrV1::from([1, 1, 1, 1]), 19_999);
    let net_info = NetInfo::Legacy(NetInfoV1::new(service));
    let fields = (Some(PlatformNodeId::from([1; 20])), Some(p2p), Some(http));
    let found = check_platform_fields(ProTxVersion::BasicBls, MnType::Evo, fields, &net_info);
    assert_eq!(found, expected);
  }
}
