//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Rotated quorums, which replace a quarter of their members each cycle.

use crate::bitset::DynBitset;
use crate::member::{QrMember, QrModifier};
use crate::prelude::*;

use dash_num::{codec_type, hash_impl, Hash256};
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

/// Rule by which a cycle draws its quarter.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Unencodable)]
pub enum QrWalk {
  /// Each quorum takes candidates until its quarter is full or a whole pass
  /// adds none. The snapshot records short quarters as they were drawn.
  Current,
  /// The snapshot leaves out that a quarter is short, so later cycles read a
  /// full one from it. A cycle that adds nobody in a whole pass draws no
  /// quarter. Networks keep this rule for cycles that later ones depend on.
  Legacy,
}

/// What becomes of earlier members that left the list of candidates.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Unencodable)]
pub enum QrRemoved {
  /// They leave the draw, and their claims are free.
  Dropped,
  /// They stay candidates and keep their claims. When [`QrWalk::Current`]
  /// leaves a quarter short, all are drawn again from listed candidates.
  Kept,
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

  /// Draws the quarter that this cycle adds to the quorums of the three
  /// cycles before it, `previous`, latest first. Later cycles read the quarter
  /// from the snapshot. It is absent when [`QrWalk::Legacy`] draws none.
  ///
  /// Members that are listed but not valid are dropped, and `removed` decides
  /// on those that left the list. A candidate is passed over for a quorum in
  /// which a member holds one of its [`QrMember::claims`].
  ///
  /// # Errors
  ///
  /// Returns [`QrRotationError::NotRotating`] when `params` do not rotate.
  pub fn build_quarter(
    &self,
    params: &LlmqParams,
    walk: QrWalk,
    removed: QrRemoved,
    previous: [&QrQuarter<C>; 3],
  ) -> Result<(QrQuarter<C>, Option<QrSnapshot>), QrRotationError> {
    let shape = Shape::new(params).ok_or(QrRotationError::NotRotating)?;
    let is_scarce = self.list.iter().filter(|m| m.is_valid()).count() < shape.quarter;
    if walk == QrWalk::Legacy && is_scarce {
      return Ok((shape.empty(), None));
    }

    let listed: BTreeMap<Hash256, bool> = self.list.iter().map(|m| (m.id(), m.is_valid())).collect();
    let is_removed = |member: &QrMember<C>| !listed.contains_key(&member.id());
    let stays = |member: &&QrMember<C>| listed.get(&member.id()).copied().unwrap_or(removed == QrRemoved::Kept);
    let mut used = Roster::new();
    let mut used_at = vec![Roster::new(); shape.quorums];
    for (index, used_here) in used_at.iter_mut().enumerate() {
      let earlier = previous.iter().filter_map(|quarter| quarter.get(index)).flatten();
      for member in earlier.filter(stays) {
        // The first record met stands, with the key it holds.
        used.add(member);
        used_here.add(member);
      }
    }

    let unused = self.list.iter().filter(|m| !used.contains(m));
    let mut combined = self.modifier.rank(unused);
    combined.extend(self.modifier.rank(used.members.values()));

    let Some((mut quarter, mut skips)) = draw(&combined, used_at.clone(), shape, walk) else {
      return Ok((shape.empty(), None));
    };
    let is_filled = |quarter: &QrQuarter<C>| quarter.iter().all(|members| members.len() == shape.quarter);
    let mut is_short = walk == QrWalk::Current && !is_filled(&quarter);
    // A snapshot can name listed candidates only.
    if (is_short || is_scarce) && combined.iter().any(|m| is_removed(m)) {
      combined.retain(|m| !is_removed(m));
      let Some(redrawn) = draw(&combined, used_at, shape, walk) else {
        return Ok((shape.empty(), None));
      };
      (quarter, skips) = redrawn;
      is_short = true;
    }

    let (skip_mode, skip_list) = match skips.is_empty() {
      _ if is_short => (QrSkipMode::ShortQuarters, step_offsets(&skips)),
      true => (QrSkipMode::NoSkipping, Vec::new()),
      false => (QrSkipMode::SkippingEntries, place_offsets(&skips, combined.len())),
    };
    let ranked = self.modifier.rank(self.list);
    let mut active: Vec<bool> = ranked.iter().map(|m| used.contains(m)).collect();
    active.resize(self.list.len(), false);
    let snapshot = QrSnapshot::new(skip_mode, active.into_iter().collect(), skip_list);
    Ok((quarter, Some(snapshot)))
  }
}

/// Fills a quarter from `combined`, and returns it with the steps that passed
/// over a candidate. The quorum at each index already holds `used_at`.
///
/// Returns `None` when [`QrWalk::Legacy`] draws no quarter.
fn draw<C: BlsCurve>(
  combined: &[&QrMember<C>],
  mut used_at: Vec<Roster<C>>,
  shape: Shape,
  walk: QrWalk,
) -> Option<(QrQuarter<C>, Vec<usize>)> {
  let count = combined.len();
  let mut quarter = shape.empty();
  let mut skips = Vec::new();
  let mut step = 0;
  for (members, used_here) in quarter.iter_mut().zip(&mut used_at) {
    let already_used = used_here.members.len();
    let mut skipped_in_a_row = 0;
    let start = step;
    while members.len() < shape.quarter {
      match walk {
        QrWalk::Current if skipped_in_a_row >= count => break,
        QrWalk::Legacy if already_used + members.len() >= count => break,
        QrWalk::Legacy if skipped_in_a_row >= count && (step - start) % count == 0 => return None,
        _ => {}
      }
      let candidate = combined[step % count];
      if used_here.add(candidate) {
        members.push(candidate.clone());
        skipped_in_a_row = 0;
      } else {
        skips.push(step);
        skipped_in_a_row += 1;
      }
      step += 1;
    }
  }
  Some((quarter, skips))
}

/// Joins the quarters of four consecutive cycles into the members of the quorum
/// at each index. They come oldest first, the reverse of what
/// [`QrCycle::build_quarter`] takes, as this is the order of the members.
pub fn rotated_members<C: BlsCurve>(quarters: [&QrQuarter<C>; 4]) -> Vec<Vec<QrMember<C>>> {
  let quorums = quarters.iter().map(|quarter| quarter.len()).max().unwrap_or(0);
  (0..quorums)
    .map(|index| {
      let parts = quarters.iter().filter_map(|quarter| quarter.get(index));
      parts.flatten().cloned().collect()
    })
    .collect()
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

/// Writes the places of the skipped steps as [`absolute_skips`] reads them.
fn place_offsets(skips: &[usize], count: usize) -> Vec<i32> {
  let mut first = 0;
  skips
    .iter()
    .map(|step| {
      let place = (step % count) as i32;
      let offset = place - first;
      if first == 0 {
        first = place;
      }
      offset
    })
    .collect()
}

/// Writes the skipped steps as [`replay_steps`] reads them.
fn step_offsets(skips: &[usize]) -> Vec<i32> {
  let mut last = 0;
  skips
    .iter()
    .map(|&step| {
      let offset = (step - last) as i32;
      last = step;
      offset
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

/// Members that share neither id nor claims.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Unencodable)]
struct Roster<C: BlsCurve> {
  /// Members by their id.
  members: BTreeMap<Hash256, QrMember<C>>,
  /// Claims of all `members`.
  claims: BTreeSet<Hash256>,
}

impl<C: BlsCurve> Roster<C> {
  const fn new() -> Self {
    Self {
      members: BTreeMap::new(),
      claims: BTreeSet::new(),
    }
  }

  /// Adds `member`, or returns `false` when its id or one of its claims is
  /// taken.
  fn add(&mut self, member: &QrMember<C>) -> bool {
    let is_taken = member.claims().iter().any(|claim| self.claims.contains(claim));
    if is_taken || self.contains(member) {
      return false;
    }
    self.claims.extend(member.claims());
    self.members.insert(member.id(), member.clone());
    true
  }

  fn contains(&self, member: &QrMember<C>) -> bool {
    self.members.contains_key(&member.id())
  }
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
#[expect(clippy::unwrap_used, reason = "test code")]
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

  /// Runs rotation for many cycles while bans come and go. Every snapshot
  /// rebuilds its quarter, and no quorum holds a member twice.
  #[rstest]
  #[case::scarce(9)]
  #[case::tight(13)]
  #[case::ample(40)]
  fn snapshots_rebuild_their_quarters(#[case] count: u8) {
    let mut quarters = vec![Shape::new(&PARAMS).unwrap().empty(); 3];
    let mut skipping = 0;
    for cycle in 0..60 {
      let list = list(count, &[cycle % count]);
      let state = QrCycle::new(&list, modifier(cycle));
      let previous = [&quarters[0], &quarters[1], &quarters[2]];
      let (built, snapshot) = state
        .build_quarter(&PARAMS, QrWalk::Current, QrRemoved::Dropped, previous)
        .unwrap();
      let snapshot = snapshot.unwrap();
      skipping += usize::from(snapshot.skip_list_mode() == QrSkipMode::SkippingEntries);
      assert_eq!(state.quarter(&PARAMS, &snapshot), Ok(built.clone()), "cycle {cycle}");

      for members in rotated_members([&quarters[2], &quarters[1], &quarters[0], &built]) {
        let ids: BTreeSet<Hash256> = members.iter().map(QrMember::id).collect();
        assert_eq!(ids.len(), members.len(), "cycle {cycle}");
      }
      quarters.rotate_right(1);
      quarters[0] = built;
    }
    assert_eq!(skipping > 0, count < 40);
  }

  /// Two candidates with one claim never serve in one quorum. Each pass over
  /// one of them lands in the skip list, so the snapshot rebuilds the quarter.
  #[rstest]
  fn shared_claims_keep_candidates_apart() {
    let mut list = list(16, &[]);
    for member in &mut list[..2] {
      *member = member.clone().claim(&7u16);
    }
    let twins = [list[0].id(), list[1].id()];
    let mut quarters = vec![Shape::new(&PARAMS).unwrap().empty(); 3];
    let mut served = BTreeSet::<Hash256>::new();
    for cycle in 0..40 {
      let state = QrCycle::new(&list, modifier(cycle));
      let previous = [&quarters[0], &quarters[1], &quarters[2]];
      let (built, snapshot) = state
        .build_quarter(&PARAMS, QrWalk::Current, QrRemoved::Dropped, previous)
        .unwrap();
      assert_eq!(
        state.quarter(&PARAMS, &snapshot.unwrap()),
        Ok(built.clone()),
        "cycle {cycle}"
      );

      for members in rotated_members([&quarters[2], &quarters[1], &quarters[0], &built]) {
        let here: Vec<_> = members.iter().map(QrMember::id).collect();
        let present: Vec<_> = twins.iter().filter(|twin| here.contains(twin)).collect();
        assert!(present.len() < 2, "cycle {cycle}");
        served.extend(present);
      }
      quarters.rotate_right(1);
      quarters[0] = built;
    }
    assert_eq!(served.len(), 2);
  }

  /// Too few candidates leave quarters short. The snapshot rebuilds them as
  /// they were drawn, and no quorum holds a member twice.
  #[rstest]
  #[case::none(1)]
  #[case::fewer_than_a_quarter(2)]
  #[case::fewer_than_a_quorum(6)]
  fn short_quarters_are_rebuilt(#[case] count: u8) {
    let mut quarters = vec![Shape::new(&PARAMS).unwrap().empty(); 3];
    let mut short = 0;
    for cycle in 0..60 {
      let list = list(count, &[cycle % count]);
      let state = QrCycle::new(&list, modifier(cycle));
      let previous = [&quarters[0], &quarters[1], &quarters[2]];
      let (built, snapshot) = state
        .build_quarter(&PARAMS, QrWalk::Current, QrRemoved::Dropped, previous)
        .unwrap();
      let snapshot = snapshot.unwrap();
      let is_short = built.iter().any(|members| members.len() < 2);
      assert_eq!(
        snapshot.skip_list_mode() == QrSkipMode::ShortQuarters,
        is_short,
        "cycle {cycle}"
      );
      if is_short {
        short += 1;
        assert_eq!(state.quarter(&PARAMS, &snapshot), Ok(built.clone()), "cycle {cycle}");
      }

      for members in rotated_members([&quarters[2], &quarters[1], &quarters[0], &built]) {
        let ids: BTreeSet<Hash256> = members.iter().map(QrMember::id).collect();
        assert_eq!(ids.len(), members.len(), "cycle {cycle}");
      }
      quarters.rotate_right(1);
      quarters[0] = built;
    }
    assert!(short > 0);
  }

  /// Both walks draw one quarter from ample candidates. From few, the legacy
  /// snapshot rebuilds a longer quarter than was drawn, or none is drawn.
  #[rstest]
  #[case::ample(13, Some(true))]
  #[case::short(7, Some(false))]
  #[case::fewer_than_a_quarter(1, None)]
  fn legacy_walk_loses_short_quarters(#[case] count: u8, #[case] is_rebuilt: Option<bool>) {
    let list = list(count, &[]);
    let shape = Shape::new(&PARAMS).unwrap();
    // The first quorum already holds six of the candidates.
    let held = |places: core::ops::Range<usize>| vec![list.get(places).unwrap_or_default().to_vec(), Vec::new()];
    let quarters = [held(0..2), held(2..4), held(4..6)];
    let state = QrCycle::new(&list, modifier(0));
    let draw = |walk| {
      state
        .build_quarter(
          &PARAMS,
          walk,
          QrRemoved::Dropped,
          [&quarters[0], &quarters[1], &quarters[2]],
        )
        .unwrap()
    };

    let (built, snapshot) = draw(QrWalk::Legacy);
    match is_rebuilt {
      Some(is_rebuilt) => {
        let rebuilt = state.quarter(&PARAMS, &snapshot.clone().unwrap()).unwrap();
        assert_eq!(rebuilt == built, is_rebuilt);
        assert!(rebuilt.iter().all(|members| members.len() == shape.quarter));
        assert_eq!(draw(QrWalk::Current) == (built, snapshot), is_rebuilt);
      }
      None => assert_eq!((built, snapshot), (shape.empty(), None)),
    }
  }

  /// Candidate 0 is gone from the list. It served at index 0 and candidate 1 at
  /// index 1, which only 0 and 2 can fill.
  #[rstest]
  #[case::dropped(QrRemoved::Dropped, &[2])]
  #[case::kept(QrRemoved::Kept, &[0, 2])]
  fn removed_members_can_serve(#[case] removed: QrRemoved, #[case] second: &[usize]) {
    let list = list(3, &[]);
    let none = Shape::new(&PARAMS).unwrap().empty();
    let latest = vec![vec![list[0].clone()], vec![list[1].clone()]];
    for seed in 0..20 {
      let state = QrCycle::new(&list[1..], modifier(seed));
      let previous = [&latest, &none, &none];
      let (built, snapshot) = state
        .build_quarter(&PARAMS, QrWalk::Current, removed, previous)
        .unwrap();
      let ids = |places: &[usize]| places.iter().map(|place| list[*place].id()).collect::<BTreeSet<_>>();
      let drawn = built.iter().map(|members| members.iter().map(QrMember::id).collect());
      assert_eq!(
        drawn.collect::<Vec<BTreeSet<_>>>(),
        [ids(&[1, 2]), ids(second)],
        "seed {seed}"
      );
      let is_short = snapshot.unwrap().skip_list_mode() == QrSkipMode::ShortQuarters;
      assert_eq!(is_short, second.len() < 2, "seed {seed}");
    }
  }

  /// A removed member keeps newcomers with its claim out of its quorum.
  #[rstest]
  #[case::dropped(QrRemoved::Dropped, true)]
  #[case::kept(QrRemoved::Kept, false)]
  fn removed_members_can_hold_claims(#[case] removed: QrRemoved, #[case] is_drawn: bool) {
    let mut list = list(40, &[]);
    for member in &mut list[..2] {
      *member = member.clone().claim(&7u16);
    }
    let none = Shape::new(&PARAMS).unwrap().empty();
    let latest = vec![vec![list[0].clone()], Vec::new()];
    let is_drawn_with = |seed| {
      let state = QrCycle::new(&list[1..], modifier(seed));
      let previous = [&latest, &none, &none];
      let (built, _) = state
        .build_quarter(&PARAMS, QrWalk::Current, removed, previous)
        .unwrap();
      built[0].contains(&list[1])
    };
    assert_eq!((0..100).any(is_drawn_with), is_drawn);
  }

  /// Candidate 0 left the list and holds the claims of 1 and 2, so that a walk
  /// with it leaves a quarter short. The next walk fills both quarters without
  /// it, and the snapshot still records them as short.
  #[rstest]
  fn short_quarters_are_drawn_again() {
    let mut list = list(5, &[]);
    list[0] = list[0].clone().claim(&1u16).claim(&2u16);
    list[1] = list[1].clone().claim(&1u16);
    list[2] = list[2].clone().claim(&2u16);
    let none = Shape::new(&PARAMS).unwrap().empty();
    let latest = vec![vec![list[0].clone()], list[3..].to_vec()];
    let mut modes = BTreeSet::new();
    for seed in 0..20 {
      let state = QrCycle::new(&list[1..], modifier(seed));
      let previous = [&latest, &none, &none];
      let (built, snapshot) = state
        .build_quarter(&PARAMS, QrWalk::Current, QrRemoved::Kept, previous)
        .unwrap();
      assert!(built[0].iter().all(|member| list[3..].contains(member)), "seed {seed}");
      assert!(built[1].iter().all(|member| list[1..3].contains(member)), "seed {seed}");
      assert!(built.iter().all(|members| members.len() == 2), "seed {seed}");
      let snapshot = snapshot.unwrap();
      let is_short = snapshot.skip_list_mode() == QrSkipMode::ShortQuarters;
      if is_short {
        assert_eq!(state.quarter(&PARAMS, &snapshot), Ok(built), "seed {seed}");
      }
      modes.insert(is_short);
    }
    assert_eq!(modes.len(), 2);
  }

  /// Members that left the list fill both quarters. The list is too short for
  /// one, so they are drawn again from what it holds.
  #[rstest]
  #[case::none_listed(0)]
  #[case::one_listed(1)]
  fn scarce_lists_are_drawn_alone(#[case] listed: usize) {
    let list = list(5, &[]);
    let none = Shape::new(&PARAMS).unwrap().empty();
    let latest = vec![list[1..3].to_vec(), list[3..].to_vec()];
    for seed in 0..20 {
      let state = QrCycle::new(&list[..listed], modifier(seed));
      let previous = [&latest, &none, &none];
      let (built, snapshot) = state
        .build_quarter(&PARAMS, QrWalk::Current, QrRemoved::Kept, previous)
        .unwrap();
      assert_eq!(built, [&list[..listed]; 2], "seed {seed}");
      assert_eq!(state.quarter(&PARAMS, &snapshot.unwrap()), Ok(built), "seed {seed}");
    }
  }

  /// The claims of the member at index 0 bar all candidates. The legacy walk
  /// then draws no quarter at all, where the current one leaves this one short.
  #[rstest]
  #[case::legacy(QrWalk::Legacy, None)]
  #[case::current(QrWalk::Current, Some(QrSkipMode::ShortQuarters))]
  fn barred_candidates_end_the_walk(#[case] walk: QrWalk, #[case] mode: Option<QrSkipMode>) {
    let list: Vec<_> = list(3, &[]).into_iter().map(|member| member.claim(&7u16)).collect();
    let none = Shape::new(&PARAMS).unwrap().empty();
    let latest = vec![vec![list[0].clone()], Vec::new()];
    let state = QrCycle::new(&list, modifier(0));
    let (built, snapshot) = state
      .build_quarter(&PARAMS, walk, QrRemoved::Dropped, [&latest, &none, &none])
      .unwrap();
    assert!(built[0].is_empty());
    assert_eq!(snapshot.map(|snapshot| snapshot.skip_list_mode()), mode);
  }

  /// A refused candidate leaves no claims behind, and may repeat its own.
  #[rstest]
  fn roster_refuses_taken_claims() {
    let [a, b, c]: [QrMember<Bls12>; 3] = list(3, &[]).try_into().unwrap();
    let mut roster = Roster::new();
    assert!(roster.add(&a.clone().claim(&1u16).claim(&1u16)));
    assert!(!roster.add(&a));
    assert!(!roster.add(&b.claim(&2u16).claim(&1u16)));
    assert!(roster.add(&c.claim(&2u16)));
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
