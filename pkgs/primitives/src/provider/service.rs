//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Network info and platform fields of provider payloads.

use super::{PlatformNodeId, ProTxVersion};
use crate::rules::TxContext;
use crate::sptx::{MnType, ProTxInvalid};
use crate::types::{NIEntry, NIError, NIPurpose, NITrait, NetAddr, NetInfo, NetInfoV1, NetInfoV2};

use dash_params::{BuriedDeployment, Network};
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

/// Checks the rules on set network info and platform ports that depend on the
/// block.
pub(super) fn check_network_fields_at(
  net_info: &NetInfo,
  (_, p2p_port, http_port): PlatformFields,
  ctx: &TxContext,
) -> Option<ProTxInvalid> {
  if !net_info.is_empty() {
    if let Some(port) = bad_primary_port(net_info, ctx.network()) {
      return Some(ProTxInvalid::NetInfoInvalid {
        error: NIError::BadPort { port },
      });
    }
    if !ctx.is_active(BuriedDeployment::Ipv4Optional) {
      if let Some(e) = check_ipv4_primaries(net_info) {
        return Some(e);
      }
    }
  }
  if ctx.network() != Network::Main {
    return None;
  }
  let chain = Network::Main.chain();
  match (p2p_port, http_port) {
    (Some(port), _) if port != chain.default_platform_p2p_port => Some(ProTxInvalid::BadPlatformP2pPort { port }),
    (_, Some(port)) if port != chain.default_platform_http_port => Some(ProTxInvalid::BadPlatformHttpPort { port }),
    _ => None,
  }
}

/// The port of the first entry that `network` does not take, if any.
///
/// On mainnet, the first entry of each purpose has the default port. Elsewhere,
/// a legacy service must not have the default port of mainnet.
fn bad_primary_port(net_info: &NetInfo, network: Network) -> Option<u16> {
  let port_of = |purpose| match net_info.entries(Some(purpose)).next()? {
    NIEntry::Service(service) => Some(service.port()),
    NIEntry::Domain { port, .. } => Some(port),
    NIEntry::Invalid => None,
  };
  let mainnet = Network::Main.chain();
  if network != Network::Main {
    let is_legacy = matches!(net_info, NetInfo::Legacy(_));
    return port_of(NIPurpose::CoreP2p).filter(|&port| is_legacy && port == mainnet.default_port);
  }
  let defaults = [
    (NIPurpose::CoreP2p, mainnet.default_port),
    (NIPurpose::PlatformP2p, mainnet.default_platform_p2p_port),
    (NIPurpose::PlatformHttps, mainnet.default_platform_http_port),
  ];
  defaults
    .into_iter()
    .find_map(|(purpose, default)| port_of(purpose).filter(|&port| port != default))
}

/// Checks that the first entry of each purpose is on one IPv4 address.
fn check_ipv4_primaries(net_info: &NetInfo) -> Option<ProTxInvalid> {
  let first_ipv4 = |purpose| match net_info.entries(Some(purpose)).next() {
    Some(NIEntry::Service(service)) if service.addr().is_ipv4() => Some(service.addr().clone()),
    _ => None,
  };
  let Some(core) = first_ipv4(NIPurpose::CoreP2p) else {
    return Some(ProTxInvalid::PrimaryNotIpv4 {
      purpose: NIPurpose::CoreP2p,
    });
  };
  [NIPurpose::PlatformP2p, NIPurpose::PlatformHttps]
    .into_iter()
    .filter(|&purpose| net_info.has_entries(purpose))
    .find_map(|purpose| match first_ipv4(purpose) {
      None => Some(ProTxInvalid::PrimaryNotIpv4 { purpose }),
      Some(addr) => (addr != core).then_some(ProTxInvalid::PrimaryAddrMismatch { purpose }),
    })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::prelude::*;
  use crate::types::{AddrV1, AddrV2, ServiceV1, ServiceV2};

  use bitcoin_units::BlockHeight;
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

  /// The port that mainnet wants in the first entry of `purpose`.
  fn mainnet_port(purpose: NIPurpose) -> u16 {
    match purpose {
      CORE => 9_999,
      P2P => 26_656,
      _ => 443,
    }
  }

  fn legacy(port: u16) -> NetInfo {
    NetInfo::Legacy(NetInfoV1::new(ServiceV1::new(AddrV1::from([1, 1, 1, 1]), port)))
  }

  /// An extended network info with a service on each of the first two ports and
  /// a domain on the last.
  fn on_ports([core, p2p, https]: [u16; 3]) -> NetInfo {
    let service = |port| NIEntry::Service(ServiceV2::new(V4, port));
    let domain = NIEntry::Domain {
      name: b"example.com".to_vec(),
      port: https,
    };
    let groups = vec![
      (CORE, vec![service(core)]),
      (P2P, vec![service(p2p)]),
      (HTTPS, vec![domain]),
    ];
    NetInfo::Extended(NetInfoV2::new(1, groups))
  }

  #[rstest]
  #[case::legacy(legacy(9_999), None, Some(9_999))]
  #[case::other_legacy(legacy(19_999), Some(19_999), None)]
  #[case::defaults(on_ports([9_999, 26_656, 443]), None, None)]
  #[case::other_core(on_ports([19_999, 26_656, 443]), Some(19_999), None)]
  #[case::other_p2p(on_ports([9_999, 26_657, 443]), Some(26_657), None)]
  #[case::other_https(on_ports([9_999, 26_656, 8_443]), Some(8_443), None)]
  fn mainnet_sets_primary_ports(
    #[case] net_info: NetInfo,
    #[case] on_mainnet: Option<u16>,
    #[case] on_testnet: Option<u16>,
  ) {
    for (network, port) in [(Network::Main, on_mainnet), (Network::Testnet3, on_testnet)] {
      // Mainnet takes a domain here only from this height.
      let height = network.consensus().deployment_height(BuriedDeployment::Ipv4Optional);
      let found = check_network_fields_at(&net_info, (None, None, None), &TxContext::new(network, height));
      let error = port.map(|port| ProTxInvalid::NetInfoInvalid {
        error: NIError::BadPort { port },
      });
      assert_eq!(found, error, "{network:?}");
    }
  }

  /// A domain is no IPv4 address, but the port of another entry is refused
  /// first.
  #[rstest]
  fn ports_come_before_addresses() {
    let ctx = TxContext::new(Network::Main, BlockHeight::from_u32(2_600_000));
    let at = |ports| check_network_fields_at(&on_ports(ports), (None, None, None), &ctx);
    let error = NIError::BadPort { port: 26_657 };
    assert_eq!(at([9_999, 26_657, 443]), Some(ProTxInvalid::NetInfoInvalid { error }));
    let purpose = HTTPS;
    assert_eq!(at([9_999, 26_656, 443]), Some(ProTxInvalid::PrimaryNotIpv4 { purpose }));
  }

  const V4: AddrV2 = AddrV2::Ipv4([1, 1, 1, 1]);
  const V6: AddrV2 = AddrV2::Ipv6([0x20; 16]);

  /// Only the first entry of a purpose is held to the rule, which testnet has
  /// lifted.
  #[rstest]
  #[case::one_address(&[(CORE, vec![V4]), (P2P, vec![V4]), (HTTPS, vec![V4])], None)]
  #[case::other_types_later(&[(CORE, vec![V4, V6]), (P2P, vec![V4, V6]), (HTTPS, vec![V4, V6])], None)]
  #[case::core_ipv6(&[(CORE, vec![V6, V4])], Some(ProTxInvalid::PrimaryNotIpv4 { purpose: CORE }))]
  #[case::p2p_ipv6(&[(CORE, vec![V4]), (P2P, vec![V6])], Some(ProTxInvalid::PrimaryNotIpv4 { purpose: P2P }))]
  #[case::https_elsewhere(
    &[(CORE, vec![V4]), (HTTPS, vec![AddrV2::Ipv4([1, 1, 1, 2])])],
    Some(ProTxInvalid::PrimaryAddrMismatch { purpose: HTTPS })
  )]
  fn first_entries_share_an_ipv4_address(
    #[case] groups: &[(NIPurpose, Vec<AddrV2>)],
    #[case] expected: Option<ProTxInvalid>,
  ) {
    let groups = groups.iter().map(|(purpose, addrs)| {
      let port = mainnet_port(*purpose);
      let service = |addr: &AddrV2| NIEntry::Service(ServiceV2::new(addr.clone(), port));
      (*purpose, addrs.iter().map(service).collect())
    });
    let net_info = NetInfo::Extended(NetInfoV2::new(1, groups.collect()));
    let at = |network| {
      let ctx = TxContext::new(network, BlockHeight::from_u32(2_600_000));
      check_network_fields_at(&net_info, (None, None, None), &ctx)
    };
    assert_eq!(at(Network::Main), expected);
    assert_eq!(at(Network::Testnet3), None);
  }

  #[rstest]
  fn first_entry_is_not_a_domain() {
    let domain = NIEntry::Domain {
      name: b"example.com".to_vec(),
      port: 443,
    };
    let core = vec![NIEntry::Service(ServiceV2::new(V4, 1))];
    let net_info = NetInfo::Extended(NetInfoV2::new(1, vec![(CORE, core), (HTTPS, vec![domain])]));
    let expected = Some(ProTxInvalid::PrimaryNotIpv4 { purpose: HTTPS });
    assert_eq!(check_ipv4_primaries(&net_info), expected);
  }

  #[rstest]
  #[case::defaults(Network::Main, 26_656, 443, None)]
  #[case::p2p(Network::Main, 26_657, 443, Some(ProTxInvalid::BadPlatformP2pPort { port: 26_657 }))]
  #[case::http(Network::Main, 26_656, 444, Some(ProTxInvalid::BadPlatformHttpPort { port: 444 }))]
  #[case::testnet(Network::Testnet3, 26_657, 444, None)]
  fn mainnet_sets_platform_ports(
    #[case] network: Network,
    #[case] p2p: u16,
    #[case] http: u16,
    #[case] expected: Option<ProTxInvalid>,
  ) {
    let net_info = legacy(if network == Network::Main { 9_999 } else { 19_999 });
    let ctx = TxContext::new(network, BlockHeight::from_u32(2_000_000));
    let fields = (Some(PlatformNodeId::from([1; 20])), Some(p2p), Some(http));
    assert_eq!(check_network_fields_at(&net_info, fields, &ctx), expected);
  }
}
