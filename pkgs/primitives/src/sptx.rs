//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Shared special transaction logic.

use crate::hash_impl;
use crate::payload::{
  AssetLock, AssetLockInvalid, AssetUnlock, AssetUnlockInvalid, CbTxInvalid, CoinbaseCommitment, MnHardFork,
  MnHardForkInvalid, QcTx, QcTxInvalid,
};
use crate::prelude::*;
use crate::provider::{
  ProDisTx, ProRegTx, ProTxVersion, ProUpRegTx, ProUpRevTx, ProUpServTx, ProUpShareTx, ProUpSharedRegTx,
};
use crate::rules::TxContext;
use crate::transaction::Transaction;
use crate::types::{NIError, NIPurpose};

use dash_num::make_hash;
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{enum_map, impl_new, impl_num, Checkable, Numeric};
use getset::{CopyGetters, Getters};

/// Maximum operator reward in basis points.
pub(crate) const MAX_OPERATOR_REWARD: u16 = 10_000;

make_hash! {
  /// Hash of serialized transaction inputs.
  InputsHash, 32
}

hash_impl!(InputsHash);

enum_map! {
  /// Dash transaction type, encoded in the upper 16 bits of the version field.
  #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, TypeId)]
  pub enum TxType, u16, Unknown {
    /// Spend transaction (includes legacy coinbase).
    Spend = 0 => "spend",
    /// Masternode registration (type 1).
    ProviderRegister = 1 => "provider_register",
    /// Masternode service address update (type 2).
    ProviderUpdateService = 2 => "provider_update_service",
    /// Masternode registrar key update (type 3).
    ProviderUpdateRegistrar = 3 => "provider_update_registrar",
    /// Masternode revocation (type 4).
    ProviderUpdateRevoke = 4 => "provider_update_revoke",
    /// Coinbase commitment special transaction (type 5).
    CoinbaseCommitment = 5 => "coinbase_commitment",
    /// LLMQ final commitment (type 6).
    QuorumCommitment = 6 => "quorum_commitment",
    /// Masternode hard fork signal (type 7).
    MnhfSignal = 7 => "mnhf_signal",
    /// Asset lock: L1 to platform (type 8).
    AssetLock = 8 => "asset_lock",
    /// Asset unlock: platform to L1 (type 9).
    AssetUnlock = 9 => "asset_unlock",
    /// Shared masternode dissolution (type 10).
    ProviderDissolve = 10 => "provider_dissolve",
    /// Share reward script update (type 11).
    ProviderUpdateShare = 11 => "provider_update_share",
    /// Shared masternode registrar update (type 12).
    ProviderUpdateSharedRegistrar = 12 => "provider_update_shared_registrar",
  }
}

impl_num!(TxType, u16);

hash_impl!(TxType);

enum_map! {
  /// Masternode type, used in provider registration and update transactions.
  #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, TypeId)]
  pub enum MnType, u16, Unknown {
    /// Regular masternode.
    Regular = 0 => "regular",
    /// Evolution (Evo) masternode with platform capabilities.
    Evo = 1 => "evo",
  }
}

impl_num!(MnType, u16);

hash_impl!(MnType);

/// Provider transaction validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Unencodable)]
pub enum ProTxInvalid {
  /// `bad-protx-evo-version`
  #[error("bad-protx-evo-version: {version}")]
  EvoVersionTooLow { version: ProTxVersion },
  /// `bad-protx-version`
  #[error("bad-protx-version: {version}")]
  BadVersion { version: ProTxVersion },
  /// `bad-protx-version-disallowed`
  #[error("bad-protx-version-disallowed: {version}")]
  VersionDisallowed { version: ProTxVersion },
  /// `bad-protx-shares-evo`
  #[error("bad-protx-shares-evo")]
  EvoShares,
  /// `bad-protx-payouts-evo`
  #[error("bad-protx-payouts-evo: {count}")]
  EvoPayouts { count: usize },
  /// `bad-protx-key-not-same`
  #[error("bad-protx-key-not-same")]
  VotingKeyMismatch,
  /// `bad-protx-type`
  #[error("bad-protx-type: {mn_type}")]
  BadMnType { mn_type: MnType },
  /// `bad-protx-mode`
  #[error("bad-protx-mode: {mode}")]
  BadMode { mode: u16 },
  /// `bad-protx-key-null`
  #[error("bad-protx-key-null")]
  NullKey,
  /// `bad-protx-operator-pubkey`
  #[error("bad-protx-operator-pubkey")]
  OperatorKeyMismatch,
  /// `bad-protx-payee`
  #[error("bad-protx-payee")]
  BadPayoutScript,
  /// `bad-protx-netinfo-version`
  #[error("bad-protx-netinfo-version")]
  NetInfoVersionMismatch,
  /// `bad-protx-netinfo-empty`
  #[error("bad-protx-netinfo-empty")]
  NetInfoEmpty,
  /// `bad-protx-netinfo-bad`
  #[error("bad-protx-netinfo-bad: {error}")]
  NetInfoInvalid {
    /// The underlying error.
    error: NIError,
  },
  /// `bad-protx-netinfo-addr-type`
  #[error("bad-protx-netinfo-addr-type: first {purpose} entry")]
  PrimaryNotIpv4 { purpose: NIPurpose },
  /// `bad-protx-netinfo-addr`
  #[error("bad-protx-netinfo-addr: first {purpose} entry")]
  PrimaryAddrMismatch { purpose: NIPurpose },
  /// `bad-protx-payee-reuse`
  #[error("bad-protx-payee-reuse")]
  PayoutKeyReuse,
  /// `bad-protx-payouts-count`
  #[error("bad-protx-payouts-count: {count}")]
  BadPayoutCount { count: usize },
  /// `bad-protx-payout-reward`
  #[error("bad-protx-payout-reward: {reward}")]
  BadPayoutReward { reward: u16 },
  /// `bad-protx-payee-dup`
  #[error("bad-protx-payee-dup")]
  DuplicatePayout,
  /// `bad-protx-payout-reward-sum`
  #[error("bad-protx-payout-reward-sum: {total}")]
  BadPayoutRewardSum { total: u32 },
  /// `bad-protx-collateral-index`
  #[error("bad-protx-collateral-index: {index}")]
  BadCollateralIndex { index: u32 },
  /// `bad-protx-collateral`
  #[error("bad-protx-collateral: {amount}")]
  BadCollateralAmount { amount: i64 },
  /// `bad-protx-collateral-dest`
  #[error("bad-protx-collateral-dest")]
  BadCollateralScript,
  /// `bad-protx-collateral-reuse`
  #[error("bad-protx-collateral-reuse")]
  CollateralKeyReuse,
  /// `bad-protx-sig`
  #[error("bad-protx-sig")]
  UnneededCollateralSig,
  /// `bad-protx-shares-collateral-script`
  #[error("bad-protx-shares-collateral-script")]
  BadSharedCollateralScript,
  /// `bad-protx-shares-external`
  #[error("bad-protx-shares-external")]
  ExternalSharedCollateral,
  /// `bad-protx-shares-owner-key`
  #[error("bad-protx-shares-owner-key")]
  SharedOwnerKey,
  /// `bad-protx-shares-payouts`
  #[error("bad-protx-shares-payouts")]
  SharedPayouts,
  /// `bad-protx-shares-empty-fields`
  #[error("bad-protx-shares-empty-fields")]
  UnsharedEarlyTerms,
  /// `bad-protx-shares-count`
  #[error("bad-protx-shares-count: {count}")]
  BadShareCount { count: usize },
  /// `bad-protx-shares-early-period`
  #[error("bad-protx-shares-early-period: {blocks}")]
  BadEarlyPeriod { blocks: u32 },
  /// `bad-protx-shares-amount`
  #[error("bad-protx-shares-amount: {amount}")]
  BadShareAmount { amount: i64 },
  /// `bad-protx-shares-key-null`
  #[error("bad-protx-shares-key-null")]
  NullShareKey,
  /// `bad-protx-shares-dup-key`
  #[error("bad-protx-shares-dup-key")]
  DuplicateShareKey,
  /// `bad-protx-shares-dup-refund`
  #[error("bad-protx-shares-dup-refund")]
  DuplicateShareRefund,
  /// `bad-protx-shares-payee`
  #[error("bad-protx-shares-payee")]
  BadShareScript,
  /// `bad-protx-shares-payee-reuse`
  #[error("bad-protx-shares-payee-reuse")]
  ShareKeyReuse,
  /// `bad-protx-shares-amount-sum`
  #[error("bad-protx-shares-amount-sum: {total}")]
  BadShareAmountSum { total: i64 },
  /// `bad-protx-shares-penalty`
  #[error("bad-protx-shares-penalty: {penalty}")]
  BadEarlyPenalty { penalty: i64 },
  /// The join signatures are not one per share.
  #[error("join signature count {sigs} does not match share count {shares}")]
  JoinSigCountMismatch { sigs: usize, shares: usize },
  /// Shares in a version that does not carry them.
  #[error("shares in version {version}")]
  SharesVersionTooLow { version: ProTxVersion },
  /// A payout form that the version does not carry.
  #[error("payout form does not match version {version}")]
  PayoutVersionMismatch { version: ProTxVersion },
  /// `bad-prodis-version`
  #[error("bad-prodis-version: {version}")]
  BadDissolveVersion { version: u16 },
  /// `bad-prodis-sig-count`
  #[error("bad-prodis-sig-count: {count}")]
  BadDissolveSigCount { count: usize },
  /// `bad-proupshare-version`
  #[error("bad-proupshare-version: {version}")]
  BadShareUpdateVersion { version: u16 },
  /// `bad-proupshare-sig-size`
  #[error("bad-proupshare-sig-size: {size}")]
  BadShareUpdateSigSize { size: usize },
  /// `bad-proupshare-payee`
  #[error("bad-proupshare-payee")]
  BadShareUpdateScript,
  /// `bad-proupsharedreg-version`
  #[error("bad-proupsharedreg-version: {version}")]
  BadSharedRegistrarVersion { version: u16 },
  /// `bad-proupsharedreg-sig-count`
  #[error("bad-proupsharedreg-sig-count: {count}")]
  BadSharedRegistrarSigCount { count: usize },
  /// `bad-protx-operator-reward`
  #[error("bad-protx-operator-reward: {reward}")]
  OperatorRewardTooHigh { reward: u16 },
  /// `bad-protx-reason`
  #[error("bad-protx-reason: {reason}")]
  BadReason { reason: crate::support::RevocationReason },
  /// `bad-protx-platform-fields`
  #[error("bad-protx-platform-fields")]
  BadPlatformFields,
  /// `bad-protx-platform-nodeid`
  #[error("bad-protx-platform-nodeid")]
  NullPlatformNodeId,
  /// `bad-protx-inputs-hash`
  #[error("bad-protx-inputs-hash")]
  BadInputsHash,
  /// `bad-protx-platform-p2p-port`
  #[error("bad-protx-platform-p2p-port: {port}")]
  BadPlatformP2pPort { port: u16 },
  /// `bad-protx-platform-http-port`
  #[error("bad-protx-platform-http-port: {port}")]
  BadPlatformHttpPort { port: u16 },
  /// `bad-protx-platform-dup-ports`
  #[error("bad-protx-platform-dup-ports")]
  DuplicatePlatformPorts,
  /// `bad-protx-operator-payee`
  #[error("bad-protx-operator-payee")]
  BadOperatorPayoutScript,
}

/// A decoded special transaction payload.
///
/// Provides a unified dispatch over all Dash special transaction types. Unknown
/// or future types are stored as opaque bytes for forward compatibility.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Unencodable)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
pub enum SpecialPayload {
  /// Masternode registration (type 1).
  ProviderRegister(ProRegTx),
  /// Masternode service update (type 2).
  ProviderUpdateService(ProUpServTx),
  /// Masternode registrar update (type 3).
  ProviderUpdateRegistrar(ProUpRegTx),
  /// Masternode revocation (type 4).
  ProviderUpdateRevoke(ProUpRevTx),
  /// Coinbase commitment (type 5).
  CoinbaseCommitment(CoinbaseCommitment),
  /// LLMQ final commitment (type 6).
  QuorumCommitment(QcTx),
  /// Hard-fork signal (type 7).
  MnhfSignal(MnHardFork),
  /// Asset lock: L1 to Platform (type 8).
  AssetLock(AssetLock),
  /// Asset unlock: Platform to L1 (type 9).
  AssetUnlock(AssetUnlock),
  /// Shared masternode dissolution (type 10).
  ProviderDissolve(ProDisTx),
  /// Share reward script update (type 11).
  ProviderUpdateShare(ProUpShareTx),
  /// Shared masternode registrar update (type 12).
  ProviderUpdateSharedRegistrar(ProUpSharedRegTx),
  /// Unrecognized type, stored as raw bytes.
  Unknown {
    /// The transaction type code.
    tx_type: TxType,
    /// The raw extra payload bytes.
    data: Vec<u8>,
  },
}

impl_new! {
/// Error decoding a special payload.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, PartialEq, Hash, thiserror::Error, Unencodable)]
#[error("{tx_type} payload: {message}")]
pub struct PayloadError {
  /// Which transaction type was being decoded.
  #[getset(get_copy = "pub")]
  tx_type: TxType,
  /// Human-readable description.
  #[getset(get = "pub")]
  message: String,
}
}

/// Structural check failure for a special payload.
#[derive(Clone, Debug, Eq, PartialEq, Hash, thiserror::Error, Unencodable)]
pub enum PayloadInvalid {
  /// Provider transaction check failed.
  #[error(transparent)]
  ProTx(ProTxInvalid),
  /// Coinbase commitment check failed.
  #[error(transparent)]
  CbTx(CbTxInvalid),
  /// Hard-fork signal check failed.
  #[error(transparent)]
  MnHardFork(MnHardForkInvalid),
  /// Asset lock check failed.
  #[error(transparent)]
  AssetLock(AssetLockInvalid),
  /// Asset unlock check failed.
  #[error(transparent)]
  AssetUnlock(AssetUnlockInvalid),
  /// Quorum commitment check failed.
  #[error(transparent)]
  Commitment(QcTxInvalid),
  /// Unrecognized special transaction.
  #[error("bad-txns-type: {0}")]
  UnknownType(TxType),
}

impl Checkable for SpecialPayload {
  type Error = PayloadInvalid;

  fn check(&self) -> Option<Self::Error> {
    match self {
      Self::ProviderRegister(p) => p.check().map(PayloadInvalid::ProTx),
      Self::ProviderUpdateService(p) => p.check().map(PayloadInvalid::ProTx),
      Self::ProviderUpdateRegistrar(p) => p.check().map(PayloadInvalid::ProTx),
      Self::ProviderUpdateRevoke(p) => p.check().map(PayloadInvalid::ProTx),
      Self::CoinbaseCommitment(p) => p.check().map(PayloadInvalid::CbTx),
      Self::QuorumCommitment(p) => p.check().map(PayloadInvalid::Commitment),
      Self::MnhfSignal(p) => p.check().map(PayloadInvalid::MnHardFork),
      Self::AssetLock(p) => p.check().map(PayloadInvalid::AssetLock),
      Self::AssetUnlock(p) => p.check().map(PayloadInvalid::AssetUnlock),
      Self::ProviderDissolve(p) => p.check().map(PayloadInvalid::ProTx),
      Self::ProviderUpdateShare(p) => p.check().map(PayloadInvalid::ProTx),
      Self::ProviderUpdateSharedRegistrar(p) => p.check().map(PayloadInvalid::ProTx),
      Self::Unknown { .. } => None,
    }
  }
}

impl SpecialPayload {
  /// Returns `true` for unrecognized transaction types.
  pub fn is_unknown(&self) -> bool {
    matches!(self, Self::Unknown { .. })
  }

  /// Checks the rules that depend on the block.
  pub(crate) fn check_at(&self, ctx: &TxContext) -> Option<PayloadInvalid> {
    match self {
      Self::ProviderRegister(p) => p.check_at(ctx).map(PayloadInvalid::ProTx),
      Self::ProviderUpdateService(p) => p.check_at(ctx).map(PayloadInvalid::ProTx),
      Self::ProviderUpdateRegistrar(p) => p.version().check_at(ctx).map(PayloadInvalid::ProTx),
      Self::ProviderUpdateRevoke(p) => p.version().check_at(ctx).map(PayloadInvalid::ProTx),
      Self::CoinbaseCommitment(p) => p.check_at(ctx).map(PayloadInvalid::CbTx),
      Self::QuorumCommitment(p) => p.check_at(ctx).map(PayloadInvalid::Commitment),
      Self::AssetUnlock(p) => p.check_at(ctx).map(PayloadInvalid::AssetUnlock),
      _ => None,
    }
  }

  /// Whether v24 has to be active for a block to hold the payload.
  ///
  /// Asset locks and unlocks of version 2 are valid before v24, where only the
  /// relay policy refuses them.
  pub(crate) fn needs_v24(&self) -> bool {
    match self {
      Self::ProviderRegister(p) => p.version() >= ProTxVersion::CoreV24,
      Self::ProviderUpdateService(p) => p.version() >= ProTxVersion::CoreV24,
      Self::ProviderUpdateRegistrar(p) => p.version() >= ProTxVersion::CoreV24,
      Self::ProviderUpdateRevoke(p) => p.version() >= ProTxVersion::CoreV24,
      Self::ProviderDissolve(_) | Self::ProviderUpdateShare(_) | Self::ProviderUpdateSharedRegistrar(_) => true,
      Self::CoinbaseCommitment(p) => p.version().to_base() >= 4,
      Self::QuorumCommitment(_)
      | Self::MnhfSignal(_)
      | Self::AssetLock(_)
      | Self::AssetUnlock(_)
      | Self::Unknown { .. } => false,
    }
  }

  /// Checks a sound payload against the transaction that carries it.
  pub(crate) fn check_carrier(&self, tx: &Transaction) -> Option<PayloadInvalid> {
    let inputs_hash = match self {
      Self::AssetLock(p) => return p.check_credits(tx).map(PayloadInvalid::AssetLock),
      Self::ProviderRegister(p) => {
        if let Some(e) = p.check_collateral(tx) {
          return Some(PayloadInvalid::ProTx(e));
        }
        p.inputs_hash()
      }
      Self::ProviderUpdateService(p) => p.inputs_hash(),
      Self::ProviderUpdateRegistrar(p) => p.inputs_hash(),
      Self::ProviderUpdateRevoke(p) => p.inputs_hash(),
      Self::ProviderUpdateShare(p) => p.inputs_hash(),
      Self::ProviderUpdateSharedRegistrar(p) => p.inputs_hash(),
      Self::CoinbaseCommitment(_)
      | Self::QuorumCommitment(_)
      | Self::MnhfSignal(_)
      | Self::AssetUnlock(_)
      | Self::ProviderDissolve(_)
      | Self::Unknown { .. } => return None,
    };
    if inputs_hash != tx.inputs_hash() {
      return Some(PayloadInvalid::ProTx(ProTxInvalid::BadInputsHash));
    }
    match self {
      Self::ProviderRegister(p) => p.check_collateral_sig().map(PayloadInvalid::ProTx),
      _ => None,
    }
  }

  /// Decodes a payload from its transaction type and raw bytes.
  ///
  /// Returns `Unknown` for unrecognized types rather than an error, ensuring
  /// forward compatibility with future transaction types.
  ///
  /// # Errors
  ///
  /// Returns `PayloadError` if a recognized type fails to decode.
  pub fn decode(tx_type: TxType, data: &mut &[u8]) -> Result<Self, PayloadError> {
    use dash_types::codec::{BaseCodec, DecodeError};

    let err = |e: DecodeError| PayloadError {
      tx_type,
      message: format!("{e}"),
    };
    match tx_type {
      TxType::Spend => Err(PayloadError {
        tx_type,
        message: String::from("spend transactions have no payload"),
      }),
      TxType::ProviderRegister => ProRegTx::decode(data).map(Self::ProviderRegister).map_err(err),
      TxType::ProviderUpdateService => ProUpServTx::decode(data).map(Self::ProviderUpdateService).map_err(err),
      TxType::ProviderUpdateRegistrar => ProUpRegTx::decode(data).map(Self::ProviderUpdateRegistrar).map_err(err),
      TxType::ProviderUpdateRevoke => ProUpRevTx::decode(data).map(Self::ProviderUpdateRevoke).map_err(err),
      TxType::CoinbaseCommitment => CoinbaseCommitment::decode(data)
        .map(Self::CoinbaseCommitment)
        .map_err(err),
      TxType::QuorumCommitment => QcTx::decode(data).map(Self::QuorumCommitment).map_err(err),
      TxType::MnhfSignal => MnHardFork::decode(data).map(Self::MnhfSignal).map_err(err),
      TxType::AssetLock => AssetLock::decode(data).map(Self::AssetLock).map_err(err),
      TxType::AssetUnlock => AssetUnlock::decode(data).map(Self::AssetUnlock).map_err(err),
      TxType::ProviderDissolve => ProDisTx::decode(data).map(Self::ProviderDissolve).map_err(err),
      TxType::ProviderUpdateShare => ProUpShareTx::decode(data).map(Self::ProviderUpdateShare).map_err(err),
      TxType::ProviderUpdateSharedRegistrar => ProUpSharedRegTx::decode(data)
        .map(Self::ProviderUpdateSharedRegistrar)
        .map_err(err),
      unknown => {
        let bytes = data.to_vec();
        *data = &[];
        Ok(Self::Unknown {
          tx_type: unknown,
          data: bytes,
        })
      }
    }
  }
}
