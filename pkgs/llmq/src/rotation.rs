//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Rotated quorums, which replace a quarter of their members each cycle.

use crate::bitset::DynBitset;
use crate::member::{QrMember, QrModifier};
use crate::prelude::*;

use dash_num::{codec_type, hash_impl};
use dash_params::LlmqParams;
use dash_pkc::bls::BlsCurve;
use dash_types::type_id::{TypeId, Unencodable};
use dash_types::{enum_map, impl_num};
use getset::{CopyGetters, Getters};

/// Members that one cycle adds to the quorum at each index.
pub type QrQuarter<C> = Vec<Vec<QrMember<C>>>;

enum_map! {
  /// How the skip list of a snapshot is read.
  #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, TypeId)]
  pub enum QrSkipMode, i32, Unknown {
    /// No candidate is skipped.
    NoSkipping = 0 => "no_skipping",
    /// The skip list holds the skipped candidates.
    SkippingEntries = 1 => "skipping_entries",
    /// The skip list holds the candidates that are kept.
    NoSkippingEntries = 2 => "no_skipping_entries",
    /// Every candidate is skipped.
    AllSkipped = 3 => "all_skipped",
    /// Some quorum lacks members of the quarter. The skip list holds the steps
    /// that skip a candidate.
    ShortQuarters = 4 => "short_quarters",
  }
}

impl_num!(QrSkipMode, i32);

hash_impl!(QrSkipMode);

codec_type! {
/// Record from which the quarter of a past cycle is rebuilt.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, TypeId)]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
pub struct QrSnapshot {
  /// How `skip_list` is read.
  #[cfg_attr(feature = "serde", serde(rename = "mnSkipListMode"))]
  #[getset(get_copy = "pub")]
  skip_list_mode: QrSkipMode,
  /// One bit for each ranked candidate, set when the preceding cycles already
  /// use it. Padded to the number of candidates.
  #[getset(get = "pub")]
  active_quorum_members: DynBitset,
  /// Skipped places in the combined ranking. Entries after the first are
  /// offsets from it. For [`QrSkipMode::ShortQuarters`] these are steps, each
  /// an offset from the one before.
  #[cfg_attr(feature = "serde", serde(rename = "mnSkipList"))]
  #[getset(get = "pub")]
  skip_list: Vec<i32>,
}
}

/// Failure to draw or rebuild a quarter.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum QrRotationError {
  /// The quorum type does not rotate.
  #[error("quorum type does not rotate")]
  NotRotating,
  /// The snapshot has fewer bits than there are ranked candidates.
  #[error("snapshot holds {bits} bits for {ranked} ranked candidates")]
  TooFewBits { bits: u64, ranked: usize },
  /// No walk over the candidates writes the skip list of the snapshot.
  #[error("snapshot has a skip list that no walk writes")]
  BadSkipList,
}

/// State that a rotation cycle draws its members from.
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, Unencodable)]
pub struct QrCycle<'a, C: BlsCurve> {
  /// Every candidate at the start of the cycle, valid or not.
  #[getset(get_copy = "pub")]
  list: &'a [QrMember<C>],
  /// Seed of the cycle.
  #[getset(get_copy = "pub")]
  modifier: QrModifier,
}

impl<'a, C: BlsCurve> QrCycle<'a, C> {
  /// Pairs the candidates of the cycle with its seed.
  pub fn new(list: &'a [QrMember<C>], modifier: QrModifier) -> Self {
    Self { list, modifier }
  }

  /// Rebuilds the quarter of a past cycle from its snapshot.
  ///
  /// # Errors
  ///
  /// Returns [`QrRotationError`] when `params` do not rotate or the snapshot
  /// does not fit the candidates.
  pub fn quarter(&self, params: &LlmqParams, snapshot: &QrSnapshot) -> Result<QrQuarter<C>, QrRotationError> {
    let shape = Shape::new(params).ok_or(QrRotationError::NotRotating)?;
    let ranked = self.modifier.rank(self.list);
    if snapshot.active_quorum_members.num_bits() < ranked.len() as u64 {
      return Err(QrRotationError::TooFewBits {
        bits: snapshot.active_quorum_members.num_bits(),
        ranked: ranked.len(),
      });
    }

    let (used, mut combined): (Vec<_>, Vec<_>) = ranked
      .into_iter()
      .zip(0..)
      .partition(|(_, i)| snapshot.active_quorum_members.get(*i) == Some(true));
    combined.extend(used);

    let mut quarter = shape.empty();
    let skips = match snapshot.skip_list_mode {
      QrSkipMode::NoSkipping => Vec::new(),
      QrSkipMode::SkippingEntries => absolute_skips(&snapshot.skip_list),
      QrSkipMode::ShortQuarters => {
        let places = replay_steps(combined.len(), shape, &snapshot.skip_list).ok_or(QrRotationError::BadSkipList)?;
        for (members, places) in quarter.iter_mut().zip(places) {
          members.extend(places.into_iter().map(|place| combined[place].0.clone()));
        }
        return Ok(quarter);
      }
      _ => return Ok(quarter),
    };
    if combined.is_empty() {
      return Ok(quarter);
    }

    let mut skips = skips.into_iter().peekable();
    let mut places = (0..combined.len()).cycle();
    for members in &mut quarter {
      while members.len() < shape.quarter {
        let Some(place) = places.next() else { break };
        if skips.next_if(|skip| usize::try_from(*skip) == Ok(place)).is_none() {
          members.push(combined[place].0.clone());
        }
      }
    }
    Ok(quarter)
  }
}

/// Resolves the places that a skip list names.
fn absolute_skips(skip_list: &[i32]) -> Vec<i64> {
  let mut first = 0;
  skip_list
    .iter()
    .map(|&skip| {
      let place = first + i64::from(skip);
      if first == 0 {
        first = place;
      }
      place
    })
    .collect()
}

/// Repeats the walk over `count` candidates that `skip_list` records, and
/// returns the places that each quorum receives. Steps count the candidates
/// that the walk visits, across all quorums.
///
/// Returns `None` for a list that no walk writes.
fn replay_steps(count: usize, shape: Shape, skip_list: &[i32]) -> Option<Vec<Vec<usize>>> {
  let mut skips = Vec::with_capacity(skip_list.len());
  let mut last = 0_usize;
  for (index, &entry) in skip_list.iter().enumerate() {
    let offset = usize::try_from(entry).ok()?;
    if index > 0 && offset == 0 {
      return None;
    }
    last = last.checked_add(offset)?;
    skips.push(last);
  }

  let mut skips = skips.into_iter().peekable();
  let mut step = 0;
  let mut quarter = vec![Vec::new(); shape.quorums];
  for places in &mut quarter {
    let mut skipped_in_a_row = 0;
    while places.len() < shape.quarter && skipped_in_a_row < count {
      if skips.next_if_eq(&step).is_some() {
        skipped_in_a_row += 1;
      } else {
        let place = step % count;
        if places.contains(&place) {
          return None;
        }
        places.push(place);
        skipped_in_a_row = 0;
      }
      step += 1;
    }
  }
  skips.next().is_none().then_some(quarter)
}

/// Dimensions of a quarter.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Unencodable)]
struct Shape {
  /// Number of quorum indexes.
  quorums: usize,
  /// Members that a cycle adds to each quorum.
  quarter: usize,
}

impl Shape {
  fn new(params: &LlmqParams) -> Option<Self> {
    params.use_rotation.then(|| Self {
      quorums: usize::from(params.signing_active_quorum_count),
      quarter: usize::from(params.size / 4),
    })
  }

  fn empty<C: BlsCurve>(self) -> QrQuarter<C> {
    vec![Vec::new(); self.quorums]
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::curve::QrEncoding;
  use crate::qr_type::QrType;
  use crate::tests::ROTATED;

  use dash_num::Hash256;
  use dash_pkc::bls::Bls12;
  use dash_types::codec::BaseCodec;
  use dash_types::Numeric;
  use rstest::rstest;

  /// Two quorums of eight members, two of which each cycle replaces.
  const PARAMS: LlmqParams = LlmqParams {
    size: 8,
    min_size: 6,
    ..ROTATED
  };

  /// A list of `count` candidates where those in `banned` are not valid.
  fn list(count: u8, banned: &[u8]) -> Vec<QrMember<Bls12>> {
    let member = |id: u8| {
      let hash = Hash256::from_lendian([id + 1; 32]);
      QrMember::new(
        hash,
        Some(hash),
        Default::default(),
        QrEncoding::Current,
        !banned.contains(&id),
      )
    };
    (0..count).map(member).collect()
  }

  fn modifier(cycle: u8) -> QrModifier {
    QrModifier::from_block(QrType::new(105), &Numeric::from_lendian([cycle; 32]))
  }

  /// The mode and the skip list are signed integers of four bytes.
  #[rstest]
  fn snapshot_layout() {
    let wire = [
      &[4, 0, 0, 0][..],
      &[9, 0b101, 1],
      &[2, 3, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF],
    ]
    .concat();
    let bits = [true, false, true, false, false, false, false, false, true];
    let snapshot = QrSnapshot::new(QrSkipMode::ShortQuarters, bits.into_iter().collect(), vec![3, -1]);
    assert_eq!(QrSnapshot::decode(&mut &wire[..]), Ok(snapshot.clone()));
    let mut buf = Vec::new();
    snapshot.encode(&mut buf);
    assert_eq!(buf, wire);
  }

  #[rstest]
  fn quarter_refuses_a_short_snapshot() {
    let snapshot = QrSnapshot::new(QrSkipMode::NoSkipping, [false; 8].into_iter().collect(), vec![]);
    assert_eq!(
      QrCycle::new(&list(9, &[]), modifier(0)).quarter(&PARAMS, &snapshot),
      Err(QrRotationError::TooFewBits { bits: 8, ranked: 9 })
    );
  }

  /// Offsets count from the first entry, except after a first entry of zero.
  #[rstest]
  #[case::offsets(&[3, 1, 4], &[3, 4, 7])]
  #[case::zero_first(&[0, 3, 1], &[0, 3, 4])]
  fn skip_list_places(#[case] skip_list: &[i32], #[case] places: &[i64]) {
    assert_eq!(absolute_skips(skip_list), places);
  }

  /// Outcomes that the reference implementation expects of these lists.
  #[rstest]
  #[case::full(2, (1, 2), &[], Some(vec![vec![0, 1]]))]
  #[case::second_quorum_short(1, (2, 1), &[1], Some(vec![vec![0], vec![]]))]
  #[case::first_quorum_short(1, (2, 1), &[0], Some(vec![vec![], vec![0]]))]
  #[case::no_candidates(0, (3, 2), &[], Some(vec![vec![]; 3]))]
  #[case::negative(4, (2, 2), &[-1], None)]
  #[case::negative_offset(4, (2, 2), &[3, -1], None)]
  #[case::repeated_step(4, (2, 2), &[0, 0], None)]
  #[case::unreached_step(4, (2, 2), &[0, i32::MAX, 1], None)]
  #[case::repeated_place(2, (1, 3), &[], None)]
  #[case::repeated_place_after_skip(3, (1, 3), &[1], None)]
  fn step_lists_are_replayed(
    #[case] count: usize,
    #[case] (quorums, quarter): (usize, usize),
    #[case] skip_list: &[i32],
    #[case] places: Option<Vec<Vec<usize>>>,
  ) {
    assert_eq!(replay_steps(count, Shape { quorums, quarter }, skip_list), places);
  }

  #[rstest]
  fn quarter_refuses_a_bad_step_list() {
    let snapshot = QrSnapshot::new(QrSkipMode::ShortQuarters, [false; 9].into_iter().collect(), vec![-1]);
    assert_eq!(
      QrCycle::new(&list(9, &[]), modifier(0)).quarter(&PARAMS, &snapshot),
      Err(QrRotationError::BadSkipList)
    );
  }
}
