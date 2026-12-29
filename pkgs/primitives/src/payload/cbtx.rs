//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! CoinbaseCommitment coinbase commitment payload (type 5).

use crate::codec::impl_payload;
use crate::rules::TxContext;
use crate::{hash_impl, MerkleRoot};

use bitcoin_units::BlockHeight;
use dash_params::BuriedDeployment;
use dash_pkc::bls::{BlsScChia, BlsScIetf, BlsSigBytes};
use dash_types::codec::{BaseCodec, DecodeError, EncodeBuf};
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{enum_map, impl_new, impl_num, Checkable, CompactSize, Numeric};
use getset::CopyGetters;

use core::fmt;

enum_map! {
  /// Coinbase commitment payload version. Each version adds fields to the one
  /// before it.
  #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, TypeId)]
  pub enum CbCommitmentVersion, u16, Unknown {
    /// Merkle root of the masternode list.
    MerkleRootMnList = 1 => "merkle_root_mn_list",
    /// Merkle root of quorum commitments.
    MerkleRootQuorums = 2 => "merkle_root_quorums",
    /// ChainLock proof and credit pool balance.
    ClSigAndBalance = 3 => "clsig_and_balance",
    /// Merkle root of asset unlocks.
    MerkleRootAssetUnlocks = 4 => "merkle_root_asset_unlocks",
  }
}

impl_num!(CbCommitmentVersion, u16);

hash_impl!(CbCommitmentVersion);

impl_new! {
/// CoinbaseCommitment -- coinbase commitment payload.
#[derive(Clone, CopyGetters, Debug, Eq, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct CoinbaseCommitment {
  /// Payload version.
  #[getset(get_copy = "pub")]
  version: CbCommitmentVersion,
  /// Block height.
  #[getset(get_copy = "pub")]
  height: BlockHeight,
  /// Merkle root of the masternode list.
  #[getset(get_copy = "pub")]
  merkle_root_mn_list: MerkleRoot,
  /// Merkle root of quorum commitments (v2+).
  #[getset(get_copy = "pub")]
  merkle_root_quorums: Option<MerkleRoot>,
  /// Best ChainLock height difference (v3+, CompactSize).
  #[getset(get_copy = "pub")]
  best_cl_height_diff: Option<u64>,
  /// Best ChainLock BLS signature (v3+).
  #[getset(get_copy = "pub")]
  best_cl_signature: Option<BlsSigBytes>,
  /// Credit pool balance in duffs (v3+).
  #[getset(get_copy = "pub")]
  credit_pool_balance: Option<i64>,
  /// Merkle root of the instance hashes of the block's asset unlocks with a
  /// stable txid (v4+).
  #[getset(get_copy = "pub")]
  merkle_root_asset_unlocks: Option<MerkleRoot>,
}
}

impl_payload!(CoinbaseCommitment);

impl BaseCodec for CoinbaseCommitment {
  fn decode(data: &mut &[u8]) -> Result<Self, DecodeError> {
    let version = CbCommitmentVersion::decode(data)?;
    let height = BlockHeight::from_u32(u32::decode(data)?);
    let merkle_root_mn_list = MerkleRoot::decode(data)?;
    let merkle_root_quorums = if version.to_base() >= 2 {
      Some(MerkleRoot::decode(data)?)
    } else {
      None
    };
    let (best_cl_height_diff, best_cl_signature, credit_pool_balance) = if version.to_base() >= 3 {
      (
        Some(CompactSize::decode(data)?.to_base()),
        Some(BlsSigBytes::decode(data)?),
        Some(i64::decode(data)?),
      )
    } else {
      (None, None, None)
    };
    let merkle_root_asset_unlocks = if version.to_base() >= 4 {
      Some(MerkleRoot::decode(data)?)
    } else {
      None
    };

    Ok(Self {
      version,
      height,
      merkle_root_mn_list,
      merkle_root_quorums,
      best_cl_height_diff,
      best_cl_signature,
      credit_pool_balance,
      merkle_root_asset_unlocks,
    })
  }

  fn encode(&self, buf: &mut impl EncodeBuf) {
    self.version.encode(buf);
    self.height.to_u32().encode(buf);
    self.merkle_root_mn_list.encode(buf);
    if let Some(root) = self.merkle_root_quorums {
      root.encode(buf);
    }
    if let (Some(diff), Some(sig), Some(bal)) = (
      self.best_cl_height_diff,
      self.best_cl_signature,
      self.credit_pool_balance,
    ) {
      CompactSize::from(diff).encode(buf);
      sig.encode(buf);
      bal.encode(buf);
    }
    if let Some(root) = self.merkle_root_asset_unlocks {
      root.encode(buf);
    }
  }
}

/// Coinbase commitment validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Unencodable)]
pub enum CbTxInvalid {
  /// `bad-cbtx-version`
  #[error("bad-cbtx-version: {version}")]
  BadVersion { version: u16 },
  /// `bad-cbtx-missing-field`
  #[error("bad-cbtx-missing-field")]
  MissingField,
  /// `bad-cbtx-unexpected-field`
  #[error("bad-cbtx-unexpected-field")]
  UnexpectedField,
  /// The ChainLock signature does not encode back to its bytes in any encoding.
  #[error("bad-cbtx-payload")]
  BadSignature,
  /// `bad-cbtx-invalid`
  #[error("bad-cbtx-invalid")]
  NotCoinbase,
  /// `bad-cbtx-height`
  #[error("bad-cbtx-height: {height}")]
  BadHeight { height: BlockHeight },
  /// `bad-cbtx-null-clsig`
  #[error("bad-cbtx-null-clsig")]
  MissingChainLock,
  /// `bad-cbtx-older-clsig`
  #[error("bad-cbtx-older-clsig")]
  OlderChainLock,
  /// `bad-cbtx-cldiff`
  #[error("bad-cbtx-cldiff: {diff}")]
  BadClHeightDiff { diff: u64 },
}

impl Checkable for CoinbaseCommitment {
  type Error = CbTxInvalid;

  /// Checks the rules that need no chain context. [`Self::check_at`] covers the
  /// rules for the block, and [`Self::check_chainlock_age`] covers the age of
  /// the ChainLock.
  fn check(&self) -> Option<Self::Error> {
    let version = self.version.to_base();
    if matches!(self.version, CbCommitmentVersion::Unknown(_)) {
      return Some(CbTxInvalid::BadVersion { version });
    }

    if version >= 2 {
      if self.merkle_root_quorums.is_none() {
        return Some(CbTxInvalid::MissingField);
      }
    } else if self.merkle_root_quorums.is_some() {
      return Some(CbTxInvalid::UnexpectedField);
    }

    if version >= 3 {
      if self.best_cl_height_diff.is_none() || self.best_cl_signature.is_none() || self.credit_pool_balance.is_none() {
        return Some(CbTxInvalid::MissingField);
      }
    } else if self.best_cl_height_diff.is_some()
      || self.best_cl_signature.is_some()
      || self.credit_pool_balance.is_some()
    {
      return Some(CbTxInvalid::UnexpectedField);
    }

    if version >= 4 {
      if self.merkle_root_asset_unlocks.is_none() {
        return Some(CbTxInvalid::MissingField);
      }
    } else if self.merkle_root_asset_unlocks.is_some() {
      return Some(CbTxInvalid::UnexpectedField);
    }

    // Null bytes and signatures of either encoding let the payload be read.
    let has_chainlock = self.has_chainlock();
    let is_readable = has_chainlock
      || self
        .best_cl_signature
        .is_none_or(|sig| sig.is_null() || sig.is_canonical::<BlsScChia>());
    if !is_readable {
      return Some(CbTxInvalid::BadSignature);
    }

    // The offset leads to a block of the chain, or is 0 with no ChainLock.
    let diff = self.best_cl_height_diff?;
    let is_sound = if has_chainlock {
      self.height_before(diff).is_some()
    } else {
      diff == 0
    };
    (!is_sound).then_some(CbTxInvalid::BadClHeightDiff { diff })
  }
}

hash_impl!(CoinbaseCommitment);

impl CoinbaseCommitment {
  /// Checks the height, and the version that the active deployments require.
  pub fn check_at(&self, ctx: &TxContext) -> Option<CbTxInvalid> {
    if self.height != ctx.height() {
      return Some(CbTxInvalid::BadHeight { height: self.height });
    }

    let has_balance = ctx.is_active(BuriedDeployment::V20);
    let versions = if has_balance && ctx.is_active(BuriedDeployment::V24) {
      4..=4
    } else if has_balance {
      3..=3
    } else if ctx.is_active_before(BuriedDeployment::Dip0008) {
      2..=2
    } else {
      1..=2
    };
    let version = self.version.to_base();
    (!versions.contains(&version)).then_some(CbTxInvalid::BadVersion { version })
  }

  /// Checks that the ChainLock is no older than the ChainLock of `prev`, the
  /// commitment of the previous block.
  pub fn check_chainlock_age(&self, prev: &Self) -> Option<CbTxInvalid> {
    let prev_diff = prev.best_cl_height_diff.filter(|_| prev.has_chainlock())?;
    let diff = self.best_cl_height_diff?;
    if !self.has_chainlock() {
      return Some(CbTxInvalid::MissingChainLock);
    }
    // The offset of one ChainLock grows by one with each block.
    (diff > prev_diff.saturating_add(1)).then_some(CbTxInvalid::OlderChainLock)
  }

  /// Height of the block that the carried ChainLock covers, `None` without a
  /// ChainLock or with an offset past the genesis block.
  ///
  /// The offset counts back from the height in the payload, which must be the
  /// height of the block.
  pub fn chainlock_height(&self) -> Option<u32> {
    let diff = self.best_cl_height_diff.filter(|_| self.has_chainlock())?;
    self.height_before(diff)
  }

  /// Height of the block that is `diff` blocks before the previous one.
  fn height_before(&self, diff: u64) -> Option<u32> {
    let diff = u32::try_from(diff).ok()?.checked_add(1)?;
    self.height.to_u32().checked_sub(diff)
  }

  /// Whether the payload carries a ChainLock signature, which one that is not
  /// canonical does not count as.
  fn has_chainlock(&self) -> bool {
    self
      .best_cl_signature
      .is_some_and(|sig| !sig.is_null() && sig.is_canonical::<BlsScIetf>())
  }
}

impl fmt::Display for CoinbaseCommitment {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "CoinbaseCommitment {{ v{}, height: {} }}",
      self.version.to_base(),
      self.height
    )
  }
}

#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::prelude::*;

  use dash_dev::{assert_json_rt, assert_serde_rt, check_sptx, check_sptx_raw, vec_from_hex, Corpus};
  use dash_params::Network;
  use dash_pkc::bls::BlsSecretKey;
  use rstest::{fixture, rstest};

  #[rstest]
  fn corpus_cbtx() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "cbtx");
    let items = corpus.entries::<CoinbaseCommitment>("cbtx", check_sptx);
    assert_serde_rt("cbtx", &items);
  }

  /// Regtest transactions as txid and raw bytes, from functional tests of the
  /// reference implementation at v24.0.0-rc.4.
  /// `dash-cli -regtest decoderawtransaction <raw>` decodes each one.
  const REGTEST: [(&str, &str); 1] = [
    // feature_asset_locks.py line 1118
    ("76faabf33cadbe42fbe6ac5b876babddd83b9e307c079edf148c2b8ea192dca8", "03000500010000000000000000000000000000000000000000000000000000000000000000ffffffff016affffffff030ef9c604000000001976a914d1e414e99c4cf3160d099aeb70438a3ca92dad1a88ac478b5f0500000000016ae25ff508000000001976a91456908bca5913585daa9bad834f6a20d4ee792e4488ac00000000cf0400c9030000932cbd03b309d2d8c018844e23f3fbffd6d43de89380abe080220714ba4790197dca3f6655eede191c16618307a5d0234aed1aaba580ac03e1cb26670541ca1400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000696046c679000000b6ef079a8505a849326d910f14586af59339c996f366c9d6848b9cee7e436146"),
  ];

  #[rstest]
  #[case::asset_locks_1118(REGTEST[0])]
  fn regtest_vectors(#[case] vector: (&str, &str)) {
    let (txid, raw) = vector;
    assert_json_rt(&check_sptx_raw::<CoinbaseCommitment>(&vec_from_hex(raw), txid));
  }

  /// The testnet payload at the v24 activation height.
  #[fixture]
  fn activation() -> CoinbaseCommitment {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "cbtx");
    let mut entries = corpus.entries::<CoinbaseCommitment>("cbtx", |_, _, _| {});
    entries
      .remove("ab22dcb7082a94cbf8c11091dc3f4ac3aea5aee150177137791da2b33108bacc")
      .unwrap()
  }

  /// `cbtx` encoded as `version` with the fields of that version and the
  /// asset unlock root if `root`.
  fn encode_as(cbtx: CoinbaseCommitment, version: u16, root: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    CoinbaseCommitment {
      version: CbCommitmentVersion::from_base(version),
      merkle_root_quorums: cbtx.merkle_root_quorums.filter(|_| version >= 2),
      best_cl_height_diff: cbtx.best_cl_height_diff.filter(|_| version >= 3),
      best_cl_signature: cbtx.best_cl_signature.filter(|_| version >= 3),
      credit_pool_balance: cbtx.credit_pool_balance.filter(|_| version >= 3),
      merkle_root_asset_unlocks: cbtx.merkle_root_asset_unlocks.filter(|_| root),
      ..cbtx
    }
    .encode(&mut buf);
    buf
  }

  /// Each version reads its own fields, and the check refuses unknown ones.
  #[rstest]
  #[case::v0(0, Some(CbTxInvalid::BadVersion { version: 0 }))]
  #[case::v1(1, None)]
  #[case::v2(2, None)]
  #[case::v3(3, None)]
  #[case::v4(4, None)]
  #[case::v5(5, Some(CbTxInvalid::BadVersion { version: 5 }))]
  fn version_sets_fields(activation: CoinbaseCommitment, #[case] version: u16, #[case] expected: Option<CbTxInvalid>) {
    let raw = encode_as(activation, version, version >= 4);
    let mut cursor = &raw[..];
    let cbtx = CoinbaseCommitment::decode(&mut cursor).unwrap();
    assert!(cursor.is_empty());
    assert_eq!(cbtx.check(), expected);
  }

  /// A ChainLock is on an earlier block, and its absence has no offset.
  #[rstest]
  #[case::genesis(true, 6, None)]
  #[case::before_genesis(true, 7, Some(CbTxInvalid::BadClHeightDiff { diff: 7 }))]
  #[case::absent(false, 0, None)]
  #[case::absent_with_offset(false, 1, Some(CbTxInvalid::BadClHeightDiff { diff: 1 }))]
  fn chainlock_offset(
    activation: CoinbaseCommitment,
    #[case] locked: bool,
    #[case] diff: u64,
    #[case] expected: Option<CbTxInvalid>,
  ) {
    let cbtx = CoinbaseCommitment {
      height: BlockHeight::from_u32(7),
      best_cl_height_diff: Some(diff),
      best_cl_signature: activation
        .best_cl_signature
        .map(|sig| if locked { sig } else { BlsSigBytes::default() }),
      ..activation
    };
    assert_eq!(cbtx.check(), expected);
    let height = (locked && expected.is_none()).then_some(0);
    assert_eq!(cbtx.chainlock_height(), height);
  }

  /// A signature of the earlier encoding.
  fn earlier_signature() -> BlsSigBytes {
    let key = BlsSecretKey::<BlsScChia>::from_bytes(&[1; 32]).unwrap();
    BlsSigBytes::from(&key.sign_digest(&[9; 32]))
  }

  /// A signature of the earlier encoding is read as absent. Bytes of neither
  /// encoding spoil the payload.
  #[rstest]
  #[case::earlier_encoding(earlier_signature(), None)]
  #[case::neither_encoding(BlsSigBytes::from_bytes([0xFF; 96]), Some(CbTxInvalid::BadSignature))]
  fn chainlock_encoding(
    activation: CoinbaseCommitment,
    #[case] sig: BlsSigBytes,
    #[case] expected: Option<CbTxInvalid>,
  ) {
    let cbtx = CoinbaseCommitment {
      best_cl_height_diff: Some(0),
      best_cl_signature: Some(sig),
      ..activation
    };
    assert_eq!(cbtx.check(), expected);
    assert_eq!(cbtx.chainlock_height(), None);
  }

  /// Mainnet deployments raise the version at 1088641, 1987776 and 2588544.
  #[rstest]
  #[case::before_dip8(1_088_640, 1..=2)]
  #[case::dip8(1_088_641, 2..=2)]
  #[case::before_v20(1_987_775, 2..=2)]
  #[case::v20(1_987_776, 3..=3)]
  #[case::before_v24(2_588_543, 3..=3)]
  #[case::v24(2_588_544, 4..=4)]
  fn deployments_set_the_version(
    activation: CoinbaseCommitment,
    #[case] height: u32,
    #[case] versions: core::ops::RangeInclusive<u16>,
  ) {
    let ctx = TxContext::new(Network::Main, BlockHeight::from_u32(height));
    for version in 1..=4 {
      let cbtx = CoinbaseCommitment {
        version: CbCommitmentVersion::from_base(version),
        height: ctx.height(),
        ..activation.clone()
      };
      let expected = (!versions.contains(&version)).then_some(CbTxInvalid::BadVersion { version });
      assert_eq!(cbtx.check_at(&ctx), expected, "version {version}");
    }
  }

  #[rstest]
  fn height_is_that_of_the_block(activation: CoinbaseCommitment) {
    let height = activation.height();
    let at = |height: u32| activation.check_at(&TxContext::new(Network::Testnet3, BlockHeight::from_u32(height)));
    assert_eq!(at(height.to_u32()), None);
    assert_eq!(at(height.to_u32() + 1), Some(CbTxInvalid::BadHeight { height }));
  }

  /// The previous coinbase has a ChainLock of height 100 unless its offset is
  /// `None`.
  #[rstest]
  #[case::same_lock(Some(0), Some(1), None)]
  #[case::newer_lock(Some(0), Some(0), None)]
  #[case::older_lock(Some(0), Some(2), Some(CbTxInvalid::OlderChainLock))]
  #[case::past_genesis(Some(0), Some(102), Some(CbTxInvalid::OlderChainLock))]
  #[case::lock_dropped(Some(0), None, Some(CbTxInvalid::MissingChainLock))]
  #[case::first_lock(None, Some(50), None)]
  #[case::no_lock(None, None, None)]
  fn chainlock_does_not_age(
    activation: CoinbaseCommitment,
    #[case] prev: Option<u64>,
    #[case] diff: Option<u64>,
    #[case] expected: Option<CbTxInvalid>,
  ) {
    let at = |height, diff: Option<u64>| CoinbaseCommitment {
      height: BlockHeight::from_u32(height),
      best_cl_height_diff: Some(diff.unwrap_or_default()),
      best_cl_signature: diff.map_or(Some(BlsSigBytes::default()), |_| activation.best_cl_signature),
      ..activation.clone()
    };
    assert_eq!(at(102, diff).check_chainlock_age(&at(101, prev)), expected);
  }

  /// Only version 4 and later read the asset unlock root.
  #[rstest]
  #[case::v1_root(1, true)]
  #[case::v2_root(2, true)]
  #[case::v3_root(3, true)]
  #[case::v4_no_root(4, false)]
  #[case::v5_no_root(5, false)]
  fn root_follows_version(activation: CoinbaseCommitment, #[case] version: u16, #[case] root: bool) {
    let raw = encode_as(activation, version, root);
    let mut cursor = &raw[..];
    assert!(CoinbaseCommitment::decode(&mut cursor).is_err() || !cursor.is_empty());
  }
}
