//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Commitments that a block must carry.

use crate::payload::{QcTx, QcTxInvalid};
use crate::prelude::*;

use dash_llmq::{QrBase, QrCommitment, QrCommitmentInvalid, QrEncoding, QrHash, QrType};
use dash_params::{ConsensusParams, LlmqParams, LlmqType};
use dash_pkc::bls::Bls12;
use dash_types::type_id::Unencodable;
use dash_types::Checkable;

/// The chain that a block extends, as its commitments are judged by it.
pub trait QrChain {
  /// Hash of the block at `height`, or `None` past the tip.
  fn block_hash(&self, height: u32) -> Option<QrHash>;

  /// Whether a block of the chain carries the commitment of the quorum. Null
  /// commitments leave the quorum open.
  fn is_mined(&self, llmq_type: LlmqType, quorum_hash: &QrHash) -> bool;

  /// Whether the deployment that enables [`LlmqType::LlmqTestV17`] is active in
  /// the block after `prev_height`. Only regtest has the type.
  fn has_signalled_type(&self, _prev_height: u32) -> bool {
    false
  }
}

/// Rule that the commitments of a block break.
#[derive(Clone, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum QrMiningInvalid {
  /// The block precedes the deployment of special transactions.
  #[error("bad-qc-premature")]
  Premature,
  /// The block carries more commitments of the type than are due.
  #[error("bad-qc-not-allowed: {llmq_type}")]
  NotAllowed { llmq_type: LlmqType },
  /// The block carries fewer commitments of the type than are due.
  #[error("bad-qc-missing: {llmq_type}")]
  Missing { llmq_type: LlmqType },
  /// Two commitments name one quorum, or the chain already has one for it. A
  /// type that does not rotate may have only one commitment in a block.
  #[error("bad-qc-dup: {llmq_type}")]
  Duplicate { llmq_type: LlmqType },
  /// The commitment names a block other than the base block at its index.
  #[error("bad-qc-block")]
  BadBlock,
  /// The payload names another height, or the height is outside of the window.
  #[error("bad-qc-height")]
  BadHeight,
  /// The payload fails on its own.
  #[error(transparent)]
  Payload(#[from] QcTxInvalid),
  /// The commitment breaks a rule of its quorum.
  #[error("bad-qc-invalid: {0}")]
  Commitment(#[from] QrCommitmentInvalid),
}

/// Base blocks of the quorums of `llmq_type` that the block at `height` must
/// carry a commitment for, null when the session of the quorum failed.
///
/// The type must be enabled, which [`ConsensusParams::is_llmq_enabled`] tells.
pub fn due_quorums(consensus: &ConsensusParams, llmq_type: LlmqType, height: u32, chain: &impl QrChain) -> Vec<QrBase> {
  let Some(params) = consensus
    .llmq(llmq_type)
    .filter(|params| height >= consensus.dip0003_height.to_u32() && params.is_mining_height(height))
  else {
    return Vec::new();
  };
  let count = if consensus.is_llmq_rotating(llmq_type, height) {
    params.signing_active_quorum_count
  } else {
    1
  };
  (0..i64::from(count))
    .filter_map(|index| base_at(consensus, llmq_type, &params, height, index, chain))
    .filter(|base| !chain.is_mined(llmq_type, &base.quorum_hash()))
    .collect()
}

/// Checks `payloads`, every quorum commitment of the block at `height`, against
/// the chain that the block extends.
///
/// Each commitment to a quorum comes with its base block, from which the
/// members for [`QrCommitment::verify`] are selected. Null commitments are left
/// out.
///
/// # Errors
///
/// Returns the variant of [`QrMiningInvalid`] for a rule that the block breaks.
/// A block that breaks several is always refused, under any one of them.
pub fn check_commitments<'a>(
  consensus: &ConsensusParams,
  height: u32,
  payloads: &'a [QcTx],
  chain: &impl QrChain,
) -> Result<Vec<(QrBase, &'a QrCommitment<Bls12>)>, QrMiningInvalid> {
  if height < consensus.dip0003_height.to_u32() {
    return if payloads.is_empty() {
      Ok(Vec::new())
    } else {
      Err(QrMiningInvalid::Premature)
    };
  }
  let type_of = |tx: &QcTx| LlmqType::from(tx.commitment().llmq_type());
  let mut counts = BTreeMap::<QrType, usize>::new();
  for payload in payloads {
    *counts.entry(payload.commitment().llmq_type()).or_default() += 1;
  }
  let count = |llmq_type: LlmqType| counts.get(&llmq_type.into()).copied().unwrap_or(0);
  for payload in payloads {
    if let Some(err) = payload.check() {
      return Err(err.into());
    }
    let llmq_type = type_of(payload);
    if consensus.llmq(llmq_type).is_none() {
      return Err(QcTxInvalid::UnknownType.into());
    }
    if payload.height().to_u32() != height {
      return Err(QrMiningInvalid::BadHeight);
    }
    if count(llmq_type) > 1 && !consensus.is_llmq_rotating(llmq_type, height) {
      return Err(QrMiningInvalid::Duplicate { llmq_type });
    }
  }
  // The first block has none before it that could enable a type.
  let is_enabled_at = |llmq_type, height: u32| {
    height.checked_sub(1).is_some_and(|prev_height| {
      consensus
        .is_llmq_enabled(llmq_type, prev_height)
        .unwrap_or_else(|| chain.has_signalled_type(prev_height))
    })
  };
  for &llmq_type in consensus.llmqs {
    // Null commitments of a type that is not enabled may stay in the block.
    if !is_enabled_at(llmq_type, height) {
      continue;
    }
    let found = count(llmq_type);
    let due = due_quorums(consensus, llmq_type, height, chain).len();
    if found > due {
      return Err(QrMiningInvalid::NotAllowed { llmq_type });
    }
    if found < due {
      return Err(QrMiningInvalid::Missing { llmq_type });
    }
  }

  let mut quorums = Vec::<(QrBase, &QrCommitment<Bls12>)>::new();
  for payload in payloads {
    let commitment = payload.commitment();
    let llmq_type = type_of(payload);
    let params = consensus.llmq(llmq_type).ok_or(QcTxInvalid::UnknownType)?;
    let index = i64::from(commitment.quorum_index().unwrap_or(0));
    let base = base_at(consensus, llmq_type, &params, height, index, chain)
      .filter(|base| base.quorum_hash() == commitment.quorum_hash())
      .ok_or(QrMiningInvalid::BadBlock)?;
    if commitment.is_null() {
      continue;
    }
    let is_repeated = quorums.iter().any(|(held, _)| *held == base);
    if is_repeated || chain.is_mined(llmq_type, &base.quorum_hash()) {
      return Err(QrMiningInvalid::Duplicate { llmq_type });
    }
    if !params.is_mining_height(height) {
      return Err(QrMiningInvalid::BadHeight);
    }
    commitment.check_base(&params, &base)?;
    commitment.check_points()?;
    // Without members, every bit is for an absent one.
    let has_members = is_enabled_at(llmq_type, base.height())
      && params.use_rotation == consensus.is_llmq_rotating(llmq_type, base.height());
    if !has_members {
      return Err(QrCommitmentInvalid::AbsentMember.into());
    }
    quorums.push((base, commitment));
  }
  Ok(quorums)
}

/// The block `index` places into the cycle that holds `height`.
fn base_at(
  consensus: &ConsensusParams,
  llmq_type: LlmqType,
  params: &LlmqParams,
  height: u32,
  index: i64,
  chain: &impl QrChain,
) -> Option<QrBase> {
  let cycle = height - height.checked_rem(u32::from(params.dkg_interval))?;
  let base_height = u32::try_from(i64::from(cycle) + index).ok()?;
  let encoding = if base_height.saturating_add(1) >= consensus.v19_height.to_u32() {
    QrEncoding::Current
  } else {
    QrEncoding::Legacy
  };
  let quorum_hash = chain.block_hash(base_height)?;
  Some(QrBase::new(llmq_type.into(), base_height, quorum_hash, encoding))
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;

  use dash_llmq::{DynBitset, QrVvecHash};
  use dash_params::LlmqType::{
    LlmqTest as Plain, LlmqTestDip0024 as Rotating, LlmqTestPlatform as Platform, LlmqTestV17 as Signalled,
  };
  use dash_params::Network;
  use dash_pkc::bls::{BlsError, BlsPkBytes, BlsScChia, BlsScIetf, BlsScheme, BlsSecretKey, BlsSigBytes};
  use dash_types::Numeric;
  use rstest::rstest;

  /// A regtest chain up to `tip`, with the quorums that it already mined and
  /// the height after which the signalled type runs.
  #[derive(Default)]
  struct Chain {
    tip: u32,
    mined: Vec<(LlmqType, u32)>,
    signalled_after: Option<u32>,
  }

  impl QrChain for Chain {
    fn block_hash(&self, height: u32) -> Option<QrHash> {
      (height <= self.tip).then(|| hash(height))
    }

    fn is_mined(&self, llmq_type: LlmqType, quorum_hash: &QrHash) -> bool {
      let mut mined = self.mined.iter();
      mined.any(|(of, height)| *of == llmq_type && hash(*height) == *quorum_hash)
    }

    fn has_signalled_type(&self, prev_height: u32) -> bool {
      self.signalled_after.is_some_and(|height| prev_height >= height)
    }
  }

  fn hash(height: u32) -> QrHash {
    let mut bytes = [1; 32];
    bytes[..4].copy_from_slice(&height.to_le_bytes());
    QrHash::from_lendian(bytes)
  }

  fn regtest() -> &'static ConsensusParams {
    &Network::Regtest.chain().consensus
  }

  /// A payload at `height` for the quorum `index` places into the cycle of
  /// 480, null unless `is_formed`.
  fn payload(llmq_type: LlmqType, height: u32, index: u32, is_formed: bool) -> QcTx {
    let version = if llmq_type.params().unwrap().use_rotation { 4 } else { 3 };
    payload_of(llmq_type, version, height, 480 + index, is_formed)
  }

  /// A payload at `height` for the quorum with the base block `base`, in the
  /// form of `version`.
  fn payload_of(llmq_type: LlmqType, version: u16, height: u32, base: u32, is_formed: bool) -> QcTx {
    let params = llmq_type.params().unwrap();
    let bits: DynBitset = (0..params.size).map(|_| is_formed).collect();
    let (public_key, sig) = match (is_formed, version) {
      (false, _) => Default::default(),
      (true, 1 | 2) => points::<BlsScChia>(),
      (true, _) => points::<BlsScIetf>(),
    };
    let vvec_hash = QrVvecHash::from_lendian([is_formed.into(); 32]);
    let commitment = QrCommitment::new(
      version,
      llmq_type.into(),
      hash(base),
      params
        .use_rotation
        .then_some((base % u32::from(params.dkg_interval)) as i16),
      bits.clone(),
      bits,
      public_key,
      vvec_hash,
      sig,
      sig,
    );
    QcTx::new(
      QcTx::CURRENT_VERSION,
      bitcoin_units::BlockHeight::from_u32(height),
      commitment,
    )
  }

  /// A key with a signature, in the encoding of the scheme `S`.
  fn points<S: BlsScheme>() -> (BlsPkBytes, BlsSigBytes) {
    let key = BlsSecretKey::<S>::from_bytes(&[1; 32]).unwrap();
    ((&key.public_key()).into(), (&key.sign_digest(&[9; 32])).into())
  }

  /// The payload `tx` with signatures in the legacy encoding.
  fn with_legacy_sigs(tx: &QcTx) -> QcTx {
    let (_, sig) = points::<BlsScChia>();
    let formed = tx.commitment();
    let commitment = QrCommitment::new(
      formed.version(),
      formed.llmq_type(),
      formed.quorum_hash(),
      formed.quorum_index(),
      formed.signers().clone(),
      formed.valid_members().clone(),
      formed.quorum_public_key(),
      formed.quorum_vvec_hash(),
      sig,
      sig,
    );
    QcTx::new(tx.version(), tx.height(), commitment)
  }

  /// The payloads that every type of the chain owes in the window that all of
  /// them share.
  fn complete(height: u32) -> Vec<QcTx> {
    vec![
      payload(Plain, height, 0, true),
      payload(Rotating, height, 0, true),
      payload(Rotating, height, 1, false),
      payload(Platform, height, 0, false),
    ]
  }

  /// Null commitments satisfy the count, and leave nothing to verify.
  #[rstest]
  fn complete_block_passes() {
    let payloads = complete(495);
    let chain = Chain {
      tip: 494,
      ..Chain::default()
    };
    let quorums = check_commitments(regtest(), 495, &payloads, &chain).unwrap();
    let bases: Vec<_> = quorums
      .iter()
      .map(|(base, qc)| (base.height(), qc.llmq_type().into()))
      .collect();
    assert_eq!(bases, [(480, Plain), (480, Rotating)]);
  }

  /// Edit that breaks one rule.
  type Edit = fn(&mut Vec<QcTx>, &mut Chain);

  #[rstest]
  fn broken_blocks_are_refused() {
    use QrMiningInvalid as E;

    let legacy_sig = QrCommitmentInvalid::BadMembersSig(BlsError::InvalidSignature);
    let edits: [(Edit, E); 11] = [
      (|txs, _| txs.truncate(3), E::Missing { llmq_type: Platform }),
      (
        |_, chain| chain.mined.push((Plain, 480)),
        E::NotAllowed { llmq_type: Plain },
      ),
      (
        |txs, _| txs.push(payload(Plain, 495, 0, false)),
        E::Duplicate { llmq_type: Plain },
      ),
      (
        |txs, _| txs[2] = payload(Rotating, 495, 0, true),
        E::Duplicate { llmq_type: Rotating },
      ),
      // One slot is open, and the commitment is for the mined quorum.
      (
        |txs, chain| {
          chain.mined.push((Rotating, 480));
          txs.remove(2);
        },
        E::Duplicate { llmq_type: Rotating },
      ),
      (|txs, _| txs[3] = payload(Platform, 495, 1, false), E::BadBlock),
      (|txs, _| txs[0] = payload(Plain, 494, 0, true), E::BadHeight),
      (
        |txs, _| txs.push(payload(LlmqType::Llmq400_60, 495, 0, false)),
        E::Payload(QcTxInvalid::UnknownType),
      ),
      (
        |txs, _| txs[0] = QcTx::new(2, txs[0].height(), txs[0].commitment().clone()),
        E::Payload(QcTxInvalid::BadPayloadVersion { version: 2 }),
      ),
      (
        |txs, _| txs[0] = payload_of(Plain, 1, 495, 480, true),
        E::Commitment(QrCommitmentInvalid::BadVersion { version: 1 }),
      ),
      (|txs, _| txs[0] = with_legacy_sigs(&txs[0]), E::Commitment(legacy_sig)),
    ];
    for (edit, fault) in edits {
      let mut payloads = complete(495);
      let mut chain = Chain {
        tip: 494,
        ..Chain::default()
      };
      edit(&mut payloads, &mut chain);
      assert_eq!(check_commitments(regtest(), 495, &payloads, &chain), Err(fault));
    }
  }

  /// A quorum owes a commitment in each block of the window until one is
  /// mined.
  #[rstest]
  #[case::before_the_window(Rotating, 491, &[], &[])]
  #[case::window_opens(Rotating, 492, &[], &[480, 481])]
  #[case::window_ends(Rotating, 500, &[], &[480, 481])]
  #[case::after_the_window(Rotating, 501, &[], &[])]
  #[case::one_is_mined(Rotating, 495, &[(Rotating, 480)], &[481])]
  #[case::other_type_is_mined(Rotating, 495, &[(Plain, 480)], &[480, 481])]
  #[case::unrotated(Plain, 495, &[], &[480])]
  fn quorums_stay_due_until_mined(
    #[case] llmq_type: LlmqType,
    #[case] height: u32,
    #[case] mined: &[(LlmqType, u32)],
    #[case] due: &[u32],
  ) {
    let chain = Chain {
      tip: height - 1,
      mined: mined.to_vec(),
      ..Chain::default()
    };
    let bases = due_quorums(regtest(), llmq_type, height, &chain);
    assert_eq!(bases.iter().map(QrBase::height).collect::<Vec<_>>(), due);
  }

  /// The state after the base block sets the encoding of the quorum.
  #[rstest]
  #[case::last_legacy(850_098, QrEncoding::Legacy)]
  #[case::first_current(850_099, QrEncoding::Current)]
  fn encoding_follows_the_next_block(#[case] base_height: u32, #[case] encoding: QrEncoding) {
    let consensus = &Network::Testnet3.chain().consensus;
    let llmq_type = LlmqType::Llmq60_75;
    let params = llmq_type.params().unwrap();
    let index = i64::from(base_height % u32::from(params.dkg_interval));
    let chain = Chain {
      tip: base_height,
      ..Chain::default()
    };
    let base = base_at(consensus, llmq_type, &params, base_height, index, &chain);
    assert_eq!(
      base,
      Some(QrBase::new(llmq_type.into(), base_height, hash(base_height), encoding))
    );
  }

  /// The signalled type owes commitments once its deployment is active. Until
  /// then a null commitment to the base block is ignored at any height.
  #[rstest]
  #[case::unowed(495, None, 0, false, Ok(2))]
  #[case::ignored(495, None, 1, false, Ok(2))]
  #[case::ignored_outside_the_window(483, None, 1, false, Ok(0))]
  #[case::formed_too_early(495, None, 1, true, Err(QrCommitmentInvalid::AbsentMember.into()))]
  #[case::formed_outside_the_window(483, None, 1, true, Err(QrMiningInvalid::BadHeight))]
  #[case::active_after_the_block(495, Some(495), 0, false, Ok(2))]
  #[case::active_with_the_block(495, Some(494), 0, false, Err(QrMiningInvalid::Missing { llmq_type: Signalled }))]
  #[case::missing(495, Some(479), 0, false, Err(QrMiningInvalid::Missing { llmq_type: Signalled }))]
  #[case::owed(495, Some(479), 1, false, Ok(2))]
  #[case::formed(495, Some(479), 1, true, Ok(3))]
  #[case::active_after_the_base(495, Some(480), 1, true, Err(QrCommitmentInvalid::AbsentMember.into()))]
  #[case::outside_the_window(483, Some(479), 1, false, Err(QrMiningInvalid::NotAllowed { llmq_type: Signalled }))]
  #[case::too_many(495, Some(479), 2, false, Err(QrMiningInvalid::Duplicate { llmq_type: Signalled }))]
  fn signalled_type(
    #[case] height: u32,
    #[case] signalled_after: Option<u32>,
    #[case] count: usize,
    #[case] is_formed: bool,
    #[case] result: Result<usize, QrMiningInvalid>,
  ) {
    let mut payloads = if height == 495 { complete(height) } else { Vec::new() };
    payloads.extend((0..count).map(|_| payload(Signalled, height, 0, is_formed)));
    let chain = Chain {
      tip: height - 1,
      signalled_after,
      ..Chain::default()
    };
    assert_eq!(
      check_commitments(regtest(), height, &payloads, &chain).map(|quorums| quorums.len()),
      result
    );
  }

  /// A type that is not enabled at the base block selects no members there. The
  /// testnet type starts within a cycle, whose quorum never forms.
  #[rstest]
  #[case::replaced_on_regtest(Network::Regtest, LlmqType::LlmqTestInstantsend, 3, 495)]
  #[case::replaced_on_mainnet(Network::Main, LlmqType::Llmq50_60, 3, 2_000_002)]
  #[case::starts_within_the_cycle(Network::Testnet3, LlmqType::Llmq25_67, 1, 847_001)]
  fn disabled_types_form_no_quorum(
    #[case] network: Network,
    #[case] llmq_type: LlmqType,
    #[case] version: u16,
    #[case] height: u32,
  ) {
    let consensus = &network.chain().consensus;
    let chain = Chain {
      tip: height - 1,
      ..Chain::default()
    };
    let base = height - height % u32::from(llmq_type.params().unwrap().dkg_interval);
    let mut payloads = vec![payload_of(llmq_type, version, height, base, true)];
    for &due in consensus.llmqs {
      if due != llmq_type && consensus.is_llmq_enabled(due, height - 1) == Some(true) {
        let version = if due.params().unwrap().use_rotation { 4 } else { 3 };
        let bases = due_quorums(consensus, due, height, &chain).into_iter();
        payloads.extend(bases.map(|base| payload_of(due, version, height, base.height(), false)));
      }
    }
    let result = check_commitments(consensus, height, &payloads, &chain);
    assert_eq!(result, Err(QrCommitmentInvalid::AbsentMember.into()));
  }

  /// Rotation that activates within a cycle leaves the quorums of that cycle
  /// without members.
  #[rstest]
  fn rotation_starts_with_a_whole_cycle() {
    let mut consensus = *regtest();
    consensus.dip0024_height = bitcoin_units::BlockHeight::from_u32(481);
    let mut payloads = complete(495);
    payloads.remove(2);
    payloads[1] = payload(Rotating, 495, 1, true);
    let chain = Chain {
      tip: 494,
      ..Chain::default()
    };
    let result = check_commitments(&consensus, 495, &payloads, &chain);
    assert_eq!(result, Err(QrCommitmentInvalid::AbsentMember.into()));
  }

  /// No commitment is due before special transactions exist.
  #[rstest]
  #[case::empty(vec![], Ok(vec![]))]
  #[case::carries_one(vec![payload(Plain, 423, 0, false)], Err(QrMiningInvalid::Premature))]
  fn blocks_before_special_transactions(
    #[case] payloads: Vec<QcTx>,
    #[case] result: Result<Vec<(QrBase, &QrCommitment<Bls12>)>, QrMiningInvalid>,
  ) {
    let chain = Chain {
      tip: 422,
      ..Chain::default()
    };
    assert!(due_quorums(regtest(), Plain, 423, &chain).is_empty());
    assert_eq!(check_commitments(regtest(), 423, &payloads, &chain), result);
  }

  /// No type runs in the first block, even where special transactions do.
  #[rstest]
  #[case::empty(vec![], Ok(vec![]))]
  #[case::carries_one(vec![payload_of(Plain, 3, 0, 0, true)], Err(QrMiningInvalid::BadHeight))]
  fn first_block_has_no_quorums(
    #[case] payloads: Vec<QcTx>,
    #[case] result: Result<Vec<(QrBase, &QrCommitment<Bls12>)>, QrMiningInvalid>,
  ) {
    let mut consensus = *regtest();
    consensus.dip0003_height = bitcoin_units::BlockHeight::from_u32(0);
    assert_eq!(check_commitments(&consensus, 0, &payloads, &Chain::default()), result);
  }

  /// Every captured mainnet commitment lies in the window of its type and
  /// names the base block at its index.
  #[cfg(feature = "serde")]
  #[rstest]
  fn captured_commitments_are_in_place() {
    struct Lone(u32, QrHash);

    impl QrChain for Lone {
      fn block_hash(&self, height: u32) -> Option<QrHash> {
        (height == self.0).then_some(self.1)
      }

      fn is_mined(&self, _: LlmqType, _: &QrHash) -> bool {
        false
      }
    }

    let consensus = &Network::Main.chain().consensus;
    let corpus = dash_dev::Corpus::open(env!("CARGO_MANIFEST_DIR"), "qctx");
    let mut formed = 0;
    for (label, tx) in corpus.entries::<QcTx>("qctx", |_, _, _| {}) {
      let (commitment, height) = (tx.commitment(), tx.height().to_u32());
      let llmq_type = LlmqType::from(commitment.llmq_type());
      let params = consensus.llmq(llmq_type).unwrap();
      let index = u32::try_from(commitment.quorum_index().unwrap_or(0)).unwrap();
      let base_height = height - height % u32::from(params.dkg_interval) + index;
      let chain = Lone(base_height, commitment.quorum_hash());
      let due = due_quorums(consensus, llmq_type, height, &chain);
      assert_eq!(due.len(), 1, "{label}");
      if !commitment.is_null() {
        assert_eq!(commitment.check_base(&params, &due[0]).err(), None, "{label}");
        formed += 1;
      }
    }
    assert!(formed > 0);
  }
}
