//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! AssetLock (type 8): L1 to Platform.

use crate::codec::codec_payload;
use crate::prelude::*;
use crate::transaction::{Transaction, TxOut};

use bitcoin_units::SignedAmount;
use dash_script::{Opcode, Recipient};
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{Checkable, Numeric};
use getset::{CopyGetters, Getters};

use core::fmt;

codec_payload! {
/// AssetLock: L1-to-Platform (type 8).
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct AssetLock {
  /// Payload version.
  #[getset(get_copy = "pub")]
  version: u8,
  /// Platform credit allocations.
  #[getset(get = "pub")]
  credit_outputs: Vec<TxOut>,
}
}

/// Asset lock validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Hash, thiserror::Error, Unencodable)]
pub enum AssetLockInvalid {
  /// `bad-assetlocktx-version`
  #[error("bad-assetlocktx-version: {version}")]
  BadVersion { version: u8 },
  /// `bad-assetlocktx-emptycreditoutputs`
  #[error("bad-assetlocktx-emptycreditoutputs")]
  EmptyCreditOutputs,
  /// `bad-assetlocktx-credit-outofrange`
  #[error("bad-assetlocktx-credit-outofrange: output {index}")]
  CreditOutOfRange { index: usize },
  /// `bad-assetlocktx-pubKeyHash`
  #[error("bad-assetlocktx-pubKeyHash: output {index}")]
  CreditNotP2pkh { index: usize },
  /// `bad-assetlocktx-script-pubkey`
  #[error("bad-assetlocktx-script-pubkey: output {index}")]
  CreditBadScript { index: usize },
  /// `bad-assetlocktx-non-empty-return`
  #[error("bad-assetlocktx-non-empty-return: output {index}")]
  NonEmptyReturn { index: usize },
  /// `bad-assetlocktx-opreturn-outofrange`
  #[error("bad-assetlocktx-opreturn-outofrange: output {index}")]
  ReturnOutOfRange { index: usize },
  /// `bad-assetlocktx-multiple-return`
  #[error("bad-assetlocktx-multiple-return: output {index}")]
  MultipleReturn { index: usize },
  /// `bad-assetlocktx-no-return`
  #[error("bad-assetlocktx-no-return")]
  NoReturn,
  /// `bad-assetlocktx-creditamount`
  #[error("bad-assetlocktx-creditamount: {credited} credited, {locked} locked")]
  CreditAmountMismatch {
    credited: SignedAmount,
    locked: SignedAmount,
  },
}

impl Checkable for AssetLock {
  type Error = AssetLockInvalid;

  /// Checks the rules on the payload alone. The transaction must also burn what
  /// it credits, which its own check covers.
  fn check(&self) -> Option<Self::Error> {
    if self.version == 0 || self.version > 2 {
      return Some(AssetLockInvalid::BadVersion { version: self.version });
    }

    if self.credit_outputs.is_empty() {
      return Some(AssetLockInvalid::EmptyCreditOutputs);
    }

    let mut total = SignedAmount::ZERO;
    for (i, out) in self.credit_outputs.iter().enumerate() {
      total = match total.checked_add(out.value()) {
        Some(sum) if out.value().is_positive() => sum,
        _ => return Some(AssetLockInvalid::CreditOutOfRange { index: i }),
      };
      let recipient = Recipient::from_script(out.script_pubkey());
      if self.version >= 2 {
        if !matches!(recipient, Some(Recipient::PubKeyHash(_) | Recipient::ScriptHash(_))) {
          return Some(AssetLockInvalid::CreditBadScript { index: i });
        }
      } else if !matches!(recipient, Some(Recipient::PubKeyHash(_))) {
        return Some(AssetLockInvalid::CreditNotP2pkh { index: i });
      }
    }

    None
  }
}

impl AssetLock {
  /// Reads the amount that `tx` locks, the value of its one `OP_RETURN` output.
  ///
  /// # Errors
  ///
  /// Returns [`AssetLockInvalid`] unless exactly one output starts with
  /// `OP_RETURN`, pushes only an empty array after it and has a value.
  pub fn locked_amount(tx: &Transaction) -> Result<SignedAmount, AssetLockInvalid> {
    let mut locked = None;
    for (index, output) in tx.outputs().iter().enumerate() {
      let script = output.script_pubkey().as_bytes();
      if script.first() != Some(&Opcode::Return.to_base()) {
        continue;
      }
      if script != [Opcode::Return.to_base(), Opcode::Op0.to_base()] {
        return Err(AssetLockInvalid::NonEmptyReturn { index });
      }
      if !output.value().is_positive() {
        return Err(AssetLockInvalid::ReturnOutOfRange { index });
      }
      if locked.replace(output.value()).is_some() {
        return Err(AssetLockInvalid::MultipleReturn { index });
      }
    }
    locked.ok_or(AssetLockInvalid::NoReturn)
  }

  /// Checks that the credits of the payload add up to the amount `tx` locks.
  pub(crate) fn check_credits(&self, tx: &Transaction) -> Option<AssetLockInvalid> {
    let locked = match Self::locked_amount(tx) {
      Ok(locked) => locked,
      Err(e) => return Some(e),
    };
    let sum = |total: SignedAmount, out: &TxOut| total.checked_add(out.value());
    let credited = self.credit_outputs.iter().try_fold(SignedAmount::ZERO, sum);
    // A sum past the money range equals no amount.
    (credited != Some(locked)).then_some(AssetLockInvalid::CreditAmountMismatch {
      credited: credited.unwrap_or(SignedAmount::MAX),
      locked,
    })
  }
}

impl fmt::Display for AssetLock {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "AssetLock {{ v{}, outputs: {} }}",
      self.version,
      self.credit_outputs.len(),
    )
  }
}

#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::TxType;

  use bitcoin_primitives::script::ScriptPubKeyBuf;
  use dash_dev::{assert_json_rt, assert_serde_rt, check_sptx, check_sptx_raw, vec_from_hex, Corpus};
  use rstest::rstest;

  const MAX: i64 = SignedAmount::MAX.to_sat();
  const P2PKH: &str = "76a914000000000000000000000000000000000000000088ac";
  const P2SH: &str = "a914000000000000000000000000000000000000000087";
  const OP_TRUE: &str = "51";

  #[rstest]
  fn corpus_assetlock() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "assetlock");
    let items = corpus.entries::<AssetLock>("assetlock", check_sptx);
    assert_serde_rt("assetlock", &items);
  }

  /// Regtest transactions as txid and raw bytes, from functional tests of the
  /// reference implementation at v24.0.0-rc.4.
  /// `dash-cli -regtest decoderawtransaction <raw>` decodes each one.
  const REGTEST: [(&str, &str); 1] = [
    // feature_asset_locks.py line 1349
    ("3a7308f287fa457fdfb7d6d54944a7e1c1bc1ac338a4936f3bad38a8c3b84f64", "0300080001303449dc5584043509b2f37e4cbd2f0913259877538580beeaac961b14381807000000006a47304402202e57f5d34f003f1c379a545b2f28a9575efca583564b33e0850ce3509d320f93022004d981f4802cbfd6a24155880279529a54a7ab1cc7f5ad5079438222777878f90121038af19f35924e37ad7c3c8045d1e19b9b90b7310e08b892e620c253a102fe49f0feffffff0216b87600000000001976a9148171436067401ef70060848afa678dfe4ff9df6f88ac00e1f50500000000026a00ed02000024020100e1f505000000001976a914764c1bde1104218e51bd29ff8ce80878e892199388ac"),
  ];

  #[rstest]
  #[case::asset_locks_1349(REGTEST[0])]
  fn regtest_vectors(#[case] vector: (&str, &str)) {
    let (txid, raw) = vector;
    assert_json_rt(&check_sptx_raw::<AssetLock>(&vec_from_hex(raw), txid));
  }

  #[rstest]
  #[case::one_duff(1, &[(1, P2PKH)], None)]
  #[case::zero(1, &[(0, P2PKH)], Some(AssetLockInvalid::CreditOutOfRange { index: 0 }))]
  #[case::negative(1, &[(-1, P2PKH)], Some(AssetLockInvalid::CreditOutOfRange { index: 0 }))]
  #[case::max_money(1, &[(MAX, P2PKH)], None)]
  #[case::total_above_range(1, &[(MAX, P2PKH), (1, P2PKH)], Some(AssetLockInvalid::CreditOutOfRange { index: 1 }))]
  #[case::negative_after_valid(1, &[(1, P2PKH), (-1, P2PKH)], Some(AssetLockInvalid::CreditOutOfRange { index: 1 }))]
  #[case::v0(0, &[(1, P2PKH)], Some(AssetLockInvalid::BadVersion { version: 0 }))]
  #[case::v2(2, &[(1, P2PKH)], None)]
  #[case::v3(3, &[(1, P2PKH)], Some(AssetLockInvalid::BadVersion { version: 3 }))]
  #[case::v1_p2sh(1, &[(1, P2SH)], Some(AssetLockInvalid::CreditNotP2pkh { index: 0 }))]
  #[case::v2_p2sh(2, &[(1, P2SH)], None)]
  #[case::v1_other(1, &[(1, OP_TRUE)], Some(AssetLockInvalid::CreditNotP2pkh { index: 0 }))]
  #[case::v2_other(2, &[(1, OP_TRUE)], Some(AssetLockInvalid::CreditBadScript { index: 0 }))]
  #[case::v2_p2pkh_and_p2sh(2, &[(1, P2PKH), (1, P2SH)], None)]
  #[case::v2_other_after_valid(2, &[(1, P2SH), (1, OP_TRUE)], Some(AssetLockInvalid::CreditBadScript { index: 1 }))]
  #[case::range_before_script(2, &[(0, OP_TRUE)], Some(AssetLockInvalid::CreditOutOfRange { index: 0 }))]
  fn check(#[case] version: u8, #[case] credits: &[(i64, &str)], #[case] expected: Option<AssetLockInvalid>) {
    let credit_outputs = credits
      .iter()
      .map(|&(value, script)| {
        TxOut::new(
          SignedAmount::from_sat(value).unwrap(),
          ScriptPubKeyBuf::from_bytes(vec_from_hex(script)),
        )
      })
      .collect();
    assert_eq!(AssetLock::new(version, credit_outputs).check(), expected);
  }

  /// Credits past the money range do not match the most that a burn can lock.
  #[rstest]
  fn overflowing_credits_match_no_burn() {
    let [most, duff] = [SignedAmount::MAX, SignedAmount::ONE_SAT];
    let credit = |amount| TxOut::new(amount, ScriptPubKeyBuf::new());
    let burn = TxOut::new(most, ScriptPubKeyBuf::from_bytes(vec![0x6a, 0]));
    let tx = Transaction::new(3, TxType::AssetLock, Vec::new(), vec![burn], 0, Vec::new());
    assert_eq!(AssetLock::new(1, vec![credit(most)]).check_credits(&tx), None);
    let error = AssetLock::new(1, vec![credit(most), credit(duff)]).check_credits(&tx);
    assert!(matches!(error, Some(AssetLockInvalid::CreditAmountMismatch { .. })));
  }
}
