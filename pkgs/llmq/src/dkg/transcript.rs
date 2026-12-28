//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! What the messages of a session establish, without any secret.

use super::{DkgContribution, DkgError, DkgMessage, DkgPhase};
use crate::bitset::DynBitset;
use crate::commitment::QrBase;
use crate::curve::{QrCurve, QrEncoding};
use crate::member::QrMember;
use crate::prelude::*;
use crate::vvec::QrVvec;

use dash_params::LlmqParams;
use dash_types::type_id::Unencodable;
use getset::{CopyGetters, Getters};

/// What the session holds about one member.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, Unencodable)]
pub struct DkgRecord<C: QrCurve> {
  /// Messages of the member, at most two of a kind.
  #[getset(get = "pub")]
  messages: Vec<DkgMessage<C>>,
  /// Commitments that disagree with the contributions. They count toward the
  /// two that a member may send.
  #[getset(get = "pub")]
  refused: Vec<DkgMessage<C>>,
  /// Decoded verification vector of the first contribution.
  #[getset(get = "pub")]
  vvec: Vec<C::Key>,
  /// Members that vote to drop this one.
  #[getset(get = "pub")]
  bad_votes: BTreeSet<usize>,
  /// Members with an open complaint about this one.
  #[getset(get = "pub")]
  complaints: BTreeSet<usize>,
  /// Whether the member is dropped from the quorum.
  #[getset(get_copy = "pub")]
  is_bad: bool,
}

impl<C: QrCurve> DkgRecord<C> {
  const fn new() -> Self {
    Self {
      messages: Vec::new(),
      refused: Vec::new(),
      vvec: Vec::new(),
      bad_votes: BTreeSet::new(),
      complaints: BTreeSet::new(),
      is_bad: false,
    }
  }

  fn contribution(&self) -> Option<&DkgContribution<C>> {
    self.messages.iter().find_map(|message| match message {
      DkgMessage::Contribution(contribution) => Some(contribution),
      _ => None,
    })
  }
}

/// The public side of a session, as any observer of its messages keeps it.
///
/// The caller moves it through the phases and holds messages of a later phase
/// back until then.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, Unencodable)]
pub struct DkgTranscript<C: QrCurve> {
  /// Parameters of the quorum type.
  #[getset(get = "pub")]
  params: LlmqParams,
  /// Block that the quorum is named after.
  #[getset(get_copy = "pub")]
  base: QrBase,
  /// Members of the quorum.
  #[getset(get = "pub")]
  members: Vec<QrMember<C>>,
  /// Phase that the session is in.
  #[getset(get_copy = "pub")]
  phase: DkgPhase,
  /// Decoded key of each member.
  #[getset(get = "pub")]
  member_keys: Vec<C::Key>,
  /// Record of each member.
  #[getset(get = "pub")]
  records: Vec<DkgRecord<C>>,
  /// Verification vector for each set of valid members, where the
  /// contributions make one.
  #[getset(get = "pub")]
  vvecs: BTreeMap<Vec<u8>, Option<QrVvec<C>>>,
}

impl<C: QrCurve> DkgTranscript<C> {
  /// Opens the session of the quorum at `base` with the parameters `params` and
  /// `members`, the output of member selection.
  ///
  /// # Errors
  ///
  /// Returns `Unsupported` for a quorum of one member or the legacy encoding,
  /// `BadMemberCount` when `members` cannot form the quorum and `BadMemberKey`
  /// when a key does not decode.
  pub fn new(params: LlmqParams, base: QrBase, members: Vec<QrMember<C>>) -> Result<Self, DkgError> {
    if params.size < 2 || base.encoding() != QrEncoding::Current {
      return Err(DkgError::Unsupported);
    }
    if !(usize::from(params.min_size)..=usize::from(params.size)).contains(&members.len()) {
      return Err(DkgError::BadMemberCount { count: members.len() });
    }
    let member_keys = members
      .iter()
      .map(|member| C::decode_key(member.encoding(), &member.key()))
      .collect::<Result<Vec<C::Key>, _>>()
      .map_err(|_| DkgError::BadMemberKey)?;
    Ok(Self {
      params,
      base,
      phase: DkgPhase::Initialize,
      member_keys,
      records: vec![DkgRecord::new(); members.len()],
      vvecs: BTreeMap::new(),
      members,
    })
  }

  /// Ends the phase, drops the members that failed it and returns the phase
  /// that follows.
  pub fn advance(&mut self) -> DkgPhase {
    let drop: Vec<usize> = match self.phase {
      DkgPhase::Contribute => self.select(|record| record.contribution().is_none()),
      DkgPhase::Complain => {
        let limit = usize::from(self.params.dkg_bad_votes_threshold);
        self.select(|record| record.bad_votes.len() >= limit)
      }
      DkgPhase::Justify => self.select(|record| record.complaints.iter().any(|by| !self.records[*by].is_bad)),
      _ => Vec::new(),
    };
    for index in drop {
      self.records[index].is_bad = true;
    }
    self.phase = self.phase.next();
    self.phase
  }

  /// Whether the member at `index` is dropped from the quorum.
  pub fn is_bad(&self, index: usize) -> bool {
    self.records.get(index).is_none_or(|record| record.is_bad)
  }

  /// The contribution of the member at `index`.
  pub fn contribution(&self, index: usize) -> Option<&DkgContribution<C>> {
    self.records.get(index)?.contribution()
  }

  /// Members that are left in the quorum.
  pub fn valid_members(&self) -> DynBitset {
    self.bits(|index| !self.is_bad(index))
  }

  /// A bit for each place in the quorum, set where `is_set` holds.
  fn bits(&self, is_set: impl Fn(usize) -> bool) -> DynBitset {
    (0..usize::from(self.params.size)).map(is_set).collect()
  }

  fn select(&self, is_picked: impl Fn(&DkgRecord<C>) -> bool) -> Vec<usize> {
    let records = self.records.iter().enumerate();
    records
      .filter(|(_, record)| is_picked(record))
      .map(|(index, _)| index)
      .collect()
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::commitment::QrHash;
  use crate::qr_type::QrType;
  use crate::tests::SESSION;

  use dash_num::Hash256;
  use dash_pkc::bls::{Bls12, BlsPkBytes, BlsScIetf};
  use dash_pkc::bls12::Bls12SecretKey;
  use dash_types::Numeric;
  use rstest::rstest;

  type SecretKey = Bls12SecretKey<BlsScIetf>;

  const TYPE: QrType = QrType::new(101);

  fn secret(member: u8, place: u8) -> SecretKey {
    SecretKey::from_ikm(&[[member; 16], [place; 16]].concat()).unwrap()
  }

  fn members(count: u8) -> Vec<QrMember<Bls12>> {
    let member = |member| {
      let id = Hash256::from_lendian([member; 32]);
      let key = secret(member, 0).public_key();
      QrMember::new(id, Some(id), (&key).into(), QrEncoding::Current, true)
    };
    (1..=count).map(member).collect()
  }

  fn base(encoding: QrEncoding) -> QrBase {
    QrBase::new(TYPE, 240, QrHash::from_lendian([7; 32]), encoding)
  }

  /// Between 7 and 12 members open a session of the quorum.
  #[rstest]
  #[case::too_few(6, Some(DkgError::BadMemberCount { count: 6 }))]
  #[case::fewest(7, None)]
  #[case::most(12, None)]
  #[case::too_many(13, Some(DkgError::BadMemberCount { count: 13 }))]
  fn member_counts(#[case] count: u8, #[case] fault: Option<DkgError>) {
    let opened = DkgTranscript::<Bls12>::new(SESSION, base(QrEncoding::Current), members(count));
    assert_eq!(opened.err(), fault);
  }

  #[rstest]
  #[case::one_member(1, QrEncoding::Current)]
  #[case::legacy(12, QrEncoding::Legacy)]
  fn unsupported_quorums_are_refused(#[case] size: u16, #[case] encoding: QrEncoding) {
    let params = LlmqParams { size, ..SESSION };
    let opened = DkgTranscript::<Bls12>::new(params, base(encoding), members(12));
    assert_eq!(opened, Err(DkgError::Unsupported));
  }

  #[rstest]
  fn unreadable_member_keys_are_refused() {
    let mut members = members(12);
    let id = members[3].id();
    let key = BlsPkBytes::from_bytes([0xFF; 48]);
    members[3] = QrMember::new(id, Some(id), key, QrEncoding::Current, true);
    let opened = DkgTranscript::<Bls12>::new(SESSION, base(QrEncoding::Current), members);
    assert_eq!(opened, Err(DkgError::BadMemberKey));
  }

  /// Members have until the end of the contribution phase.
  #[rstest]
  fn silent_members_are_dropped() {
    let mut observer = DkgTranscript::<Bls12>::new(SESSION, base(QrEncoding::Current), members(12)).unwrap();
    assert_eq!(observer.advance(), DkgPhase::Contribute);
    assert_eq!(observer.valid_members().count_ones(), 12);
    assert_eq!(observer.advance(), DkgPhase::Complain);
    assert_eq!(observer.valid_members().count_ones(), 0);
  }
}
