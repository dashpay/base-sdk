//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! What the messages of a session establish, without any secret.

use super::{DkgCommitment, DkgContribution, DkgError, DkgJustification, DkgMessage, DkgPhase};
use crate::bitset::DynBitset;
use crate::commitment::{QrBase, QrCommitment};
use crate::curve::{QrCurve, QrEncoding};
use crate::member::QrMember;
use crate::prelude::*;
use crate::vvec::{share_id, QrVvec};

use dash_num::Hash256;
use dash_params::LlmqParams;
use dash_pkc::bls::{BlsEnvelopes, BlsError, BlsKey};
use dash_types::type_id::Unencodable;
use dash_types::Hashable;
use getset::{CopyGetters, Getters};
use rand_core::TryCryptoRng;

/// Decoded signature of the curve `C`.
type Signature<C> = <<C as QrCurve>::Key as BlsKey>::Signature;

/// How the transcript took a message. Peers need the first two kinds.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Unencodable)]
pub enum DkgReceipt {
  /// The first message of its kind from its sender.
  Accepted,
  /// A second, distinct message, which proves its sender bad.
  Conflict,
  /// A message the transcript already holds.
  Known,
}

/// Distinct messages of a kind that are taken from one member. Two are enough
/// to show that it contradicts itself.
const MAX_PER_KIND: usize = 2;

/// What the session holds about one member.
#[derive(Clone, CopyGetters, Debug, Eq, Getters, Hash, PartialEq, Unencodable)]
pub struct DkgRecord<C: QrCurve> {
  /// Messages of the member, at most two of a kind.
  #[getset(get = "pub")]
  messages: Vec<DkgMessage<C>>,
  /// Commitments that the contributions refute. They count toward the two that
  /// a member may send.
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

  fn of_phase(&self, phase: DkgPhase) -> impl Iterator<Item = &DkgMessage<C>> {
    self.messages.iter().filter(move |message| message.phase() == phase)
  }

  fn contribution(&self) -> Option<&DkgContribution<C>> {
    self.messages.iter().find_map(|message| match message {
      DkgMessage::Contribution(contribution) => Some(contribution),
      _ => None,
    })
  }

  /// How `message` would be taken.
  fn receipt(&self, message: &DkgMessage<C>) -> Result<DkgReceipt, DkgError> {
    if self.messages.contains(message) {
      return Ok(DkgReceipt::Known);
    }
    if self.refused.contains(message) {
      return Err(DkgError::BadCommitment);
    }
    match self.count(message.phase()) {
      0 => Ok(DkgReceipt::Accepted),
      1 => Ok(DkgReceipt::Conflict),
      _ => Err(DkgError::TooMany),
    }
  }

  /// How many distinct messages of `phase` the member signed.
  fn count(&self, phase: DkgPhase) -> usize {
    let refused = self.refused.iter().filter(|message| message.phase() == phase);
    self.of_phase(phase).count() + refused.count()
  }

  /// Counts the commitment `message`, whose sender signed it, once.
  fn refuse(&mut self, message: &DkgMessage<C>) {
    if self.receipt(message).is_ok() {
      self.refused.push(message.clone());
    }
  }
}

/// A message that passed the checks that need no other message.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Unencodable)]
struct Checked<C: QrCurve> {
  sender: usize,
  digest: Hash256,
  sig: Signature<C>,
  /// Decoded verification vector of a contribution.
  vvec: Vec<C::Key>,
  /// Decoded threshold signature share of a commitment.
  share: Option<Signature<C>>,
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
  /// Results of [`Self::quorum_vvec`] so far, by the bits of its argument.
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
      // Complaints of members that are already dropped lapse.
      DkgPhase::Justify => self.select(|record| record.complaints.iter().any(|by| !self.records[*by].is_bad)),
      _ => Vec::new(),
    };
    for index in drop {
      self.records[index].is_bad = true;
    }
    if self.phase == DkgPhase::Justify {
      // A copy of a vector looks like its original, so both dealers go.
      for index in self.key_sharers(&self.valid_members()) {
        self.records[index].is_bad = true;
      }
    }
    self.phase = self.phase.next();
    self.phase
  }

  /// Takes `messages` of the current phase, verifying their signatures
  /// together with weights from `rng`, which no sender may predict.
  ///
  /// Read payloads with [`DkgMessage::from_payload`], which settles the keys
  /// that senders sign. Each error in the list names why a message was refused.
  /// One with a false signature leaves no trace, as anyone can send it.
  ///
  /// # Errors
  ///
  /// Returns the failure of `rng`, with no message taken.
  pub fn receive<R: TryCryptoRng + ?Sized>(
    &mut self,
    messages: &[DkgMessage<C>],
    rng: &mut R,
  ) -> Result<Vec<Result<DkgReceipt, DkgError>>, R::Error> {
    let mut checked: Vec<Result<Option<Checked<C>>, DkgError>> =
      messages.iter().map(|message| self.check(message)).collect();

    let sigs = checked.iter_mut().filter_map(|slot| match slot {
      Ok(Some(message)) => Some((self.member_keys[message.sender], message.digest, message.sig, slot)),
      _ => None,
    });
    verify_sigs::<C, _, _>(sigs.collect(), rng)?;

    let mut shares = Vec::new();
    let mut signers = Vec::new();
    let mut batch = BTreeMap::<usize, Vec<&DkgMessage<C>>>::new();
    for (slot, message) in checked.iter_mut().zip(messages) {
      let (Ok(Some(found)), DkgMessage::Commitment(commitment)) = (&*slot, message) else {
        signers.push(None);
        continue;
      };
      // Each commitment can cost a sum of vectors, so excess ones stop here.
      let earlier = batch.entry(found.sender).or_default();
      if !earlier.contains(&message) {
        if self.records[found.sender].count(DkgPhase::Commit) + earlier.len() >= MAX_PER_KIND {
          *slot = Err(DkgError::TooMany);
          signers.push(None);
          continue;
        }
        earlier.push(message);
      }
      signers.push(Some(found.sender));
      match (self.check_commitment(found.sender, commitment), found.share) {
        (Ok(Some(key)), Some(share)) => shares.push((key, found.digest, share, slot)),
        (Ok(_), _) => {}
        (Err(err), _) => *slot = Err(err),
      }
    }
    verify_sigs::<C, _, _>(shares, rng)?;

    let taken = checked.into_iter().zip(messages).zip(signers);
    Ok(
      taken
        .map(|((slot, message), signer)| match (slot, signer) {
          (Ok(Some(found)), _) => self.take(found, message),
          (Ok(None), _) => Ok(DkgReceipt::Known),
          (Err(err), Some(signer)) => {
            self.records[signer].refuse(message);
            Err(err)
          }
          (Err(err), None) => Err(err),
        })
        .collect(),
    )
  }

  /// Combines the commitments of members that agree, once the session reaches
  /// [`DkgPhase::Finalize`]. Each result passes [`QrCommitment::verify`].
  ///
  /// Every set of valid members gives one commitment at most. Its message with
  /// the lowest hash decides the quorum key, and those with another are left
  /// out.
  ///
  /// # Errors
  ///
  /// Returns `WrongPhase` in any other phase.
  pub fn finalize(&self) -> Result<Vec<QrCommitment<C>>, DkgError> {
    self.require(DkgPhase::Finalize)?;
    let mut groups = BTreeMap::<&[u8], BTreeMap<Hash256, (usize, &DkgCommitment<C>)>>::new();
    for (sender, record) in self.records.iter().enumerate() {
      for message in &record.messages {
        if let DkgMessage::Commitment(commitment) = message {
          groups
            .entry(commitment.valid_members().data())
            .or_default()
            .insert(commitment.hash(), (sender, commitment));
        }
      }
    }
    let large = groups
      .values()
      .filter(|group| group.len() >= usize::from(self.params.min_size));
    let agreed = large.filter_map(|group| {
      let digest = group.values().next()?.1.digest();
      let same = group.values().filter(|(_, commitment)| commitment.digest() == digest);
      Some(same.copied().collect::<BTreeMap<_, _>>())
    });
    Ok(
      agreed
        .filter_map(|group| self.combine(&group))
        .filter(|commitment| commitment.verify(&self.params, &self.base, &self.members).is_ok())
        .collect(),
    )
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

  /// The verification vector that the contributions of `valid_members` make,
  /// or `None` when one is missing or two share a key.
  pub fn quorum_vvec(&mut self, valid_members: &DynBitset) -> Option<&QrVvec<C>> {
    if !self.vvecs.contains_key(valid_members.data()) {
      let vvec = self.sum_vvecs(valid_members);
      self.vvecs.insert(valid_members.data().clone(), vvec);
    }
    self.vvecs.get(valid_members.data())?.as_ref()
  }

  /// A bit for each place in the quorum, set where `is_set` holds.
  fn bits(&self, is_set: impl Fn(usize) -> bool) -> DynBitset {
    (0..usize::from(self.params.size)).map(is_set).collect()
  }

  /// The index of the member with `id`.
  fn index_of(&self, id: &Hash256) -> Option<usize> {
    self.members.iter().position(|member| member.id() == *id)
  }

  /// Those of `members` whose verification vector has a key of another one.
  fn key_sharers(&self, members: &DynBitset) -> BTreeSet<usize> {
    let mut owners = BTreeMap::<C::PkBytes, usize>::new();
    let mut sharers = BTreeSet::new();
    for index in members.iter_set_bits().filter_map(|bit| usize::try_from(bit).ok()) {
      let contribution = self.contribution(index).into_iter();
      for key in contribution.flat_map(DkgContribution::vvec) {
        let owner = *owners.entry(*key).or_insert(index);
        if owner != index {
          sharers.extend([owner, index]);
        }
      }
    }
    sharers
  }

  /// The decoded verification vector of the member at `index`, empty without a
  /// contribution.
  fn vvec(&self, index: usize) -> &[C::Key] {
    self.records.get(index).map_or(&[], |record| &record.vvec)
  }

  fn require(&self, phase: DkgPhase) -> Result<(), DkgError> {
    if self.phase != phase {
      return Err(DkgError::WrongPhase { phase: self.phase });
    }
    Ok(())
  }

  fn select(&self, is_picked: impl Fn(&DkgRecord<C>) -> bool) -> Vec<usize> {
    let records = self.records.iter().enumerate();
    records
      .filter(|(_, record)| is_picked(record))
      .map(|(index, _)| index)
      .collect()
  }

  /// The sum of the verification vectors of `valid_members`, as
  /// [`Self::quorum_vvec`] returns it.
  fn sum_vvecs(&self, valid_members: &DynBitset) -> Option<QrVvec<C>> {
    let indices = valid_members
      .iter_set_bits()
      .map(|bit| usize::try_from(bit).ok())
      .collect::<Option<Vec<_>>>()?;
    let vvecs: Vec<&[C::Key]> = indices.iter().map(|index| self.vvec(*index)).collect();
    if vvecs.iter().any(|vvec| vvec.is_empty()) {
      return None;
    }
    QrVvec::sum(&vvecs).ok()
  }

  /// Checks what needs no signature, or returns `None` for a known message.
  fn check(&self, message: &DkgMessage<C>) -> Result<Option<Checked<C>>, DkgError> {
    self.require(message.phase())?;
    if message.llmq_type() != self.base.llmq_type() || message.quorum_hash() != self.base.quorum_hash() {
      return Err(DkgError::OtherQuorum);
    }
    let sender = self.index_of(&message.member_id()).ok_or(DkgError::NotMember)?;
    if self.records[sender].receipt(message)? == DkgReceipt::Known {
      return Ok(None);
    }
    let sig = C::Key::decode_sig(&message.sig()).map_err(|_| DkgError::BadSig)?;
    let mut vvec = Vec::new();
    let mut share = None;
    match message {
      DkgMessage::Contribution(contribution) => vvec = self.check_contribution(contribution)?,
      DkgMessage::Complaint(complaint) => {
        self.check_bits(complaint.bad_members())?;
        self.check_bits(complaint.complain_for())?;
      }
      DkgMessage::Justification(justification) => self.check_reveals(justification)?,
      DkgMessage::Commitment(commitment) => {
        if !C::Key::is_pk_canonical(&commitment.quorum_public_key()) {
          return Err(DkgError::Malformed);
        }
        share = Some(C::Key::decode_sig(&commitment.quorum_sig()).map_err(|_| DkgError::BadSig)?);
        let valid = commitment.valid_members();
        self.check_bits(valid)?;
        if valid.count_ones() < u64::from(self.params.min_size) {
          return Err(DkgError::TooFewMembers {
            count: valid.count_ones(),
          });
        }
        if valid.iter_set_bits().any(|bit| bit >= self.members.len() as u64) {
          return Err(DkgError::NotMember);
        }
      }
    }
    Ok(Some(Checked {
      sender,
      digest: message.digest(),
      sig,
      vvec,
      share,
    }))
  }

  fn check_bits(&self, bits: &DynBitset) -> Result<(), DkgError> {
    if bits.num_bits() != u64::from(self.params.size) {
      return Err(DkgError::BadSize { size: bits.num_bits() });
    }
    Ok(())
  }

  fn check_contribution(&self, contribution: &DkgContribution<C>) -> Result<Vec<C::Key>, DkgError> {
    if !C::Key::is_pk_canonical(contribution.shares().sender_key()) {
      return Err(DkgError::Malformed);
    }
    let sizes = [
      (contribution.shares().recipients(), self.members.len()),
      (contribution.vvec().len(), usize::from(self.params.threshold)),
    ];
    if let Some((size, _)) = sizes.iter().find(|(size, expected)| size != expected) {
      return Err(DkgError::BadSize { size: *size as u64 });
    }
    if contribution.vvec().iter().collect::<BTreeSet<_>>().len() != contribution.vvec().len() {
      return Err(DkgError::BadVvec);
    }
    let keys = contribution.vvec().iter().map(C::Key::decode_pk);
    keys.collect::<Result<_, _>>().map_err(|_| DkgError::BadVvec)
  }

  fn check_reveals(&self, justification: &DkgJustification<C>) -> Result<(), DkgError> {
    let reveals = justification.reveals();
    let named: BTreeSet<u32> = reveals.iter().map(|reveal| reveal.member()).collect();
    let is_sound = !reveals.is_empty()
      && named.len() == reveals.len()
      && named.last().is_some_and(|last| (*last as usize) < self.members.len())
      && reveals.iter().all(|reveal| {
        let scalar = reveal.scalar();
        // The group order stands for a zero share, which `judge` looks into.
        scalar == C::Key::ORDER || C::Key::decode_sk(&scalar).is_ok()
      });
    if is_sound {
      Ok(())
    } else {
      Err(DkgError::BadReveal)
    }
  }

  /// Checks a commitment against the contributions it names, and returns the
  /// key share that its threshold signature verifies under.
  ///
  /// Returns `None` when this transcript lacks one of the contributions. Its
  /// peers may hold them, so the commitment still counts.
  fn check_commitment(&mut self, sender: usize, commitment: &DkgCommitment<C>) -> Result<Option<C::Key>, DkgError> {
    let member = self.members[sender].clone();
    let Some(vvec) = self.quorum_vvec(commitment.valid_members()) else {
      return Ok(None);
    };
    let key = vvec.keys().first().map(C::Key::encode_pk);
    if key != Some(commitment.quorum_public_key()) || vvec.vvec_hash() != commitment.quorum_vvec_hash() {
      return Err(DkgError::BadCommitment);
    }
    Ok(Some(vvec.key_share(&member)?))
  }

  /// Records a message whose signatures hold.
  fn take(&mut self, found: Checked<C>, message: &DkgMessage<C>) -> Result<DkgReceipt, DkgError> {
    let sender = found.sender;
    let receipt = self.records[sender].receipt(message)?;
    if receipt == DkgReceipt::Known {
      return Ok(receipt);
    }
    self.records[sender].messages.push(message.clone());
    if receipt == DkgReceipt::Conflict {
      // Distinct commitments can both be honest once members disagree.
      self.records[sender].is_bad |= message.phase() != DkgPhase::Commit;
      return Ok(receipt);
    }
    match message {
      DkgMessage::Contribution(_) => {
        self.records[sender].vvec = found.vvec;
        self.vvecs.clear();
      }
      DkgMessage::Complaint(complaint) => {
        for (index, record) in self.records.iter_mut().enumerate() {
          if complaint.bad_members().get(index as u64) == Some(true) {
            record.bad_votes.insert(sender);
          }
          if complaint.complain_for().get(index as u64) == Some(true) {
            record.complaints.insert(sender);
          }
        }
      }
      DkgMessage::Justification(justification) => self.judge(sender, justification),
      DkgMessage::Commitment(_) => {}
    }
    Ok(receipt)
  }

  /// Closes the complaints that the reveals of `sender` answer, and drops it
  /// for a reveal that is false or that no one asked for.
  fn judge(&mut self, sender: usize, justification: &DkgJustification<C>) {
    let record = &self.records[sender];
    if record.is_bad {
      return;
    }
    let mut answered = Vec::new();
    for reveal in justification.reveals() {
      let index = reveal.member() as usize;
      let expected = C::Key::share_of(&record.vvec.iter().collect::<Vec<_>>(), &share_id(&self.members[index]));
      let is_true = match expected {
        Ok(key) => C::Key::decode_sk(&reveal.scalar()).is_ok_and(|share| C::Key::from_sk(&share) == key),
        // A zero share has no public key. The group order stands for it.
        Err(BlsError::InvalidPublicKey) => reveal.scalar() == C::Key::ORDER,
        Err(_) => false,
      };
      if !record.complaints.contains(&index) || !is_true {
        self.records[sender].is_bad = true;
        return;
      }
      answered.push(index);
    }
    self.records[sender].complaints.retain(|by| !answered.contains(by));
  }

  /// Combines `group`, commitments with one digest by the index of their
  /// senders.
  fn combine(&self, group: &BTreeMap<usize, &DkgCommitment<C>>) -> Option<QrCommitment<C>> {
    let first = group.values().next()?;
    let mut sigs = Vec::new();
    let mut shares = Vec::new();
    for (sender, commitment) in group {
      sigs.push(C::Key::decode_sig(&commitment.sig()).ok()?);
      let id = share_id(&self.members[*sender]);
      shares.push((id, C::Key::decode_sig(&commitment.quorum_sig()).ok()?));
    }
    let keys: Vec<&C::Key> = group.keys().map(|sender| &self.member_keys[*sender]).collect();
    let members_sig = C::Key::aggregate_sigs(&sigs.iter().collect::<Vec<_>>(), &keys).ok()?;
    let quorum_sig = C::Key::recover_sig(&shares).ok()?;
    let (version, index) = if self.params.use_rotation {
      let index = self.base.height().checked_rem(u32::from(self.params.dkg_interval))?;
      (4, Some(i16::try_from(index).ok()?))
    } else {
      (3, None)
    };
    Some(QrCommitment::new(
      version,
      self.base.llmq_type(),
      self.base.quorum_hash(),
      index,
      self.bits(|index| group.contains_key(&index)),
      first.valid_members().clone(),
      first.quorum_public_key(),
      first.quorum_vvec_hash(),
      C::Key::encode_sig(&quorum_sig),
      C::Key::encode_sig(&members_sig),
    ))
  }
}

/// A signature to verify, and the slot of its message.
type SigCheck<'a, C, T> = (<C as QrCurve>::Key, Hash256, Signature<C>, &'a mut Result<T, DkgError>);

/// Verifies `checks` together and marks the slot of each that fails.
fn verify_sigs<C: QrCurve, T, R: TryCryptoRng + ?Sized>(
  checks: Vec<SigCheck<'_, C, T>>,
  rng: &mut R,
) -> Result<(), R::Error> {
  let items: Vec<(&C::Key, &[u8; 32], &Signature<C>)> = checks
    .iter()
    .map(|(key, digest, sig, _)| (key, digest.as_bytes(), sig))
    .collect();
  let results = C::Key::verify_digests(&items, rng)?;
  for ((.., slot), result) in checks.into_iter().zip(results) {
    if result.is_err() {
      *slot = Err(DkgError::BadSig);
    }
  }
  Ok(())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::commitment::{QrHash, QrVvecHash};
  use crate::dkg::{DkgComplaint, DkgReveal};
  use crate::qr_type::QrType;
  use crate::tests::{PLAIN, SESSION};

  use dash_dev::rng::{FailedDraw, RngFailAfter, RngSeeded};
  use dash_pkc::bls::{Bls12, BlsPkBytes, BlsScIetf, BlsSigBytes};
  use dash_pkc::bls12::Bls12SecretKey;
  use dash_pkc::dh::Bls12EsMultiEnvelopeBytes;
  #[cfg(feature = "bls24")]
  use dash_pkc::{
    bls::Bls24,
    bls24::{Bls24PkBytes, Bls24SecretKey, Bls24SigBytes},
    dh::Bls24EsMultiEnvelopeBytes,
  };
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

  /// An observer, and a dealer with the secrets of all members. The dealer
  /// signs whatever a test asks for, so that false messages verify.
  struct Session {
    observer: DkgTranscript<Bls12>,
    member_keys: Vec<SecretKey>,
    polynomials: Vec<Vec<SecretKey>>,
    rng: RngSeeded,
  }

  impl Session {
    /// A session of 12 members, which are about to contribute.
    fn new() -> Self {
      Self::open(SESSION, base(QrEncoding::Current), 12)
    }

    fn open(params: LlmqParams, base: QrBase, count: u8) -> Self {
      let mut observer = DkgTranscript::<Bls12>::new(params, base, members(count)).unwrap();
      observer.advance();
      Self {
        observer,
        member_keys: (1..=count).map(|member| secret(member, 0)).collect(),
        polynomials: (1..=count)
          .map(|member| (1..=6).map(|k| secret(member, k)).collect())
          .collect(),
        rng: RngSeeded(3),
      }
    }

    /// The message that `build` makes for `sender`, signed by it.
    fn sign<M: Into<DkgMessage<Bls12>>>(&self, sender: usize, build: impl Fn(Hash256, BlsSigBytes) -> M) -> M {
      let id = self.observer.members[sender].id();
      let digest = build(id, BlsSigBytes::default()).into().digest();
      let sig = self.member_keys[sender].sign_digest(digest.as_bytes());
      build(id, BlsSigBytes::from(&sig))
    }

    fn hash(&self) -> QrHash {
      self.observer.base.quorum_hash()
    }

    /// The contribution of `sender`. Its shares are noise, as an observer opens
    /// none, and `seed` tells two contributions apart.
    fn contribute(&self, sender: usize, seed: u8) -> DkgContribution<Bls12> {
      let keys = self.polynomials[sender].iter().map(SecretKey::public_key);
      let vvec: Vec<BlsPkBytes> = keys.map(|key| BlsPkBytes::from(&key)).collect();
      let shares = Bls12EsMultiEnvelopeBytes::new(vvec[0], [seed; 32], vec![vec![0; 32]; self.size()]);
      self.sign(sender, |id, sig| {
        DkgContribution::new(TYPE, self.hash(), id, vvec.clone(), shares.clone(), sig)
      })
    }

    fn size(&self) -> usize {
      self.observer.members.len()
    }

    fn contributions(&self) -> Vec<DkgMessage<Bls12>> {
      (0..self.size())
        .map(|sender| self.contribute(sender, 1).into())
        .collect()
    }

    /// The complaint of `sender`, which votes against `bad` and asks `dealers`
    /// for its share.
    fn complain(&self, sender: usize, bad: &[usize], dealers: &[usize]) -> DkgMessage<Bls12> {
      let bits = |members: &[usize]| self.observer.bits(|index| members.contains(&index));
      self
        .sign(sender, |id, sig| {
          DkgComplaint::new(TYPE, self.hash(), id, bits(bad), bits(dealers), sig)
        })
        .into()
    }

    /// The share of `member` in the polynomial of `dealer`.
    fn share(&self, dealer: usize, member: usize) -> SecretKey {
      let id = share_id(&self.observer.members[member]);
      SecretKey::derive_share(&self.polynomials[dealer].iter().collect::<Vec<_>>(), &id).unwrap()
    }

    /// The justification of `sender`, which reveals a scalar as the share of
    /// each member that `shares` names.
    fn justify(&self, sender: usize, shares: &[(usize, [u8; 32])]) -> DkgMessage<Bls12> {
      let reveals = shares
        .iter()
        .map(|(member, scalar)| DkgReveal::new(*member as u32, *scalar));
      let reveals: Vec<_> = reveals.collect();
      self
        .sign(sender, |id, sig| {
          DkgJustification::new(TYPE, self.hash(), id, reveals.clone(), sig)
        })
        .into()
    }

    /// The commitment of `sender` to the members that are left, after `edit`.
    fn commit(&self, sender: usize, edit: impl Fn(&mut Commit)) -> DkgMessage<Bls12> {
      let valid = self.observer.valid_members();
      let dealers: Vec<_> = (0..self.size()).filter(|index| !self.observer.is_bad(*index)).collect();
      let shares: Vec<_> = dealers.iter().map(|dealer| self.share(*dealer, sender)).collect();
      let key_share = SecretKey::aggregate(&shares.iter().collect::<Vec<_>>()).unwrap();
      let vvecs: Vec<_> = dealers.iter().map(|dealer| self.observer.vvec(*dealer)).collect();
      let vvec = QrVvec::<Bls12>::sum(&vvecs).unwrap();
      let mut commit = Commit {
        key: BlsPkBytes::from(&vvec.keys()[0]),
        vvec_hash: vvec.vvec_hash(),
        signer: key_share,
        valid,
      };
      edit(&mut commit);
      let build = |id, share, sig| {
        DkgCommitment::new(
          TYPE,
          self.hash(),
          id,
          commit.valid.clone(),
          commit.key,
          commit.vvec_hash,
          share,
          sig,
        )
      };
      let digest = build(Hash256::ZERO, BlsSigBytes::default(), BlsSigBytes::default()).digest();
      let share = BlsSigBytes::from(&commit.signer.sign_digest(digest.as_bytes()));
      self.sign(sender, |id, sig| build(id, share, sig)).into()
    }

    /// Hands `messages` to the observer, which takes them all, and ends the
    /// phase.
    fn settle(&mut self, messages: &[DkgMessage<Bls12>]) {
      let receipts = self.observer.receive(messages, &mut self.rng).unwrap();
      assert!(receipts.iter().all(Result::is_ok), "{receipts:?}");
      self.observer.advance();
    }

    fn dropped(&self) -> Vec<usize> {
      (0..self.size()).filter(|index| self.observer.is_bad(*index)).collect()
    }
  }

  /// What a member commits to, and the key that signs its share.
  struct Commit {
    key: BlsPkBytes,
    vvec_hash: QrVvecHash,
    signer: SecretKey,
    valid: DynBitset,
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

  /// Member 0 stays silent and 4 contradicts itself. All others vote against 3.
  /// Members 1 and 2 face a complaint, which only 1 answers.
  #[rstest]
  fn faults_drop_members() {
    let mut session = Session::new();
    let mut messages = session.contributions();
    messages.push(session.contribute(4, 2).into());
    messages.remove(0);
    session.settle(&messages);
    assert_eq!(session.dropped(), [0, 4]);

    let voters = (1..12).filter(|member| ![3, 4, 5].contains(member));
    let mut messages: Vec<_> = voters.map(|member| session.complain(member, &[3], &[])).collect();
    messages.push(session.complain(5, &[3], &[1, 2]));
    session.settle(&messages);
    assert_eq!(session.dropped(), [0, 3, 4]);

    let answer = session.justify(1, &[(5, *session.share(1, 5).to_bytes())]);
    session.settle(&[answer]);
    assert_eq!(session.dropped(), [0, 2, 3, 4]);
  }

  /// Seven votes drop a member and six do not.
  #[rstest]
  #[case::enough(7, &[3])]
  #[case::too_few(6, &[])]
  fn votes_have_a_threshold(#[case] votes: usize, #[case] dropped: &[usize]) {
    let mut session = Session::new();
    session.settle(&session.contributions());
    let voters = (4..12).take(votes);
    let messages: Vec<_> = voters.map(|member| session.complain(member, &[3], &[])).collect();
    session.settle(&messages);
    assert_eq!(session.dropped(), dropped);
  }

  /// Member 0 is dropped for its silence, so its complaint lapses. Members 7
  /// and 8 complain about each other, which drops both.
  #[rstest]
  fn complaints_of_dropped_members_lapse() {
    let mut session = Session::new();
    session.settle(&session.contributions()[1..]);
    session.settle(&[
      session.complain(0, &[], &[5]),
      session.complain(7, &[], &[8]),
      session.complain(8, &[], &[7]),
    ]);
    assert_eq!(session.dropped(), [0]);
    session.settle(&[]);
    assert_eq!(session.dropped(), [0, 7, 8]);
  }

  /// Member 7 reveals a share that is false, or that no one asked for.
  #[rstest]
  #[case::true_share(5, Some(5), &[])]
  #[case::false_share(5, Some(6), &[7])]
  #[case::not_asked_for(6, Some(6), &[7])]
  #[case::zero_share(5, None, &[7])]
  fn reveals_are_judged(#[case] named: usize, #[case] dealt_to: Option<usize>, #[case] dropped: &[usize]) {
    let mut session = Session::new();
    session.settle(&session.contributions());
    session.settle(&[session.complain(5, &[], &[7])]);
    let scalar = dealt_to.map_or(<Bls12 as QrCurve>::Key::ORDER, |to| *session.share(7, to).to_bytes());
    let answer = session.justify(7, &[(named, scalar)]);
    let receipts = session.observer.receive(&[answer], &mut session.rng).unwrap();
    assert_eq!(receipts, [Ok(DkgReceipt::Accepted)]);
    // A bad reveal drops its sender at once, and an open complaint only later.
    assert_eq!(session.dropped(), dropped);
  }

  /// The polynomial of member 7 is zero at member 5. The group order stands for
  /// that share, as no key does.
  #[rstest]
  #[case::order(true, &[])]
  #[case::other_scalar(false, &[7])]
  fn zero_shares_are_revealed(#[case] is_order: bool, #[case] dropped: &[usize]) {
    let mut session = Session::new();
    let mut offset = <Bls12 as QrCurve>::Key::ORDER;
    let mut is_borrowed = false;
    for (byte, part) in offset.iter_mut().zip(*session.share(7, 5).to_bytes()).rev() {
      let (rest, is_below) = byte.overflowing_sub(part);
      let (rest, is_zero) = rest.overflowing_sub(is_borrowed.into());
      (*byte, is_borrowed) = (rest, is_below || is_zero);
    }
    let constant = [&session.polynomials[7][0], &SecretKey::from_bytes(&offset).unwrap()];
    session.polynomials[7][0] = SecretKey::aggregate(&constant).unwrap();

    session.settle(&session.contributions());
    session.settle(&[session.complain(5, &[], &[7])]);
    let scalar = if is_order {
      <Bls12 as QrCurve>::Key::ORDER
    } else {
      *session.share(7, 6).to_bytes()
    };
    session.settle(&[session.justify(7, &[(5, scalar)])]);
    assert_eq!(session.dropped(), dropped);
  }

  /// The key, the vector and the signature share of a commitment follow from
  /// the contributions. A key that is no point spoils the message.
  #[rstest]
  fn commitments_are_judged() {
    type Edit = fn(&mut Commit);
    let edits: [(Edit, Result<DkgReceipt, DkgError>); 7] = [
      (|_| {}, Ok(DkgReceipt::Accepted)),
      (
        |commit| commit.key = (&commit.signer.public_key()).into(),
        Err(DkgError::BadCommitment),
      ),
      (
        |commit| commit.vvec_hash = QrVvecHash::ZERO,
        Err(DkgError::BadCommitment),
      ),
      (
        |commit| commit.signer = SecretKey::from_ikm(&[9; 32]).unwrap(),
        Err(DkgError::BadSig),
      ),
      (
        |commit| commit.key = BlsPkBytes::from_bytes([0xFF; 48]),
        Err(DkgError::Malformed),
      ),
      (
        |commit| commit.valid = (0..12).map(|index| index < 6).collect(),
        Err(DkgError::TooFewMembers { count: 6 }),
      ),
      (
        |commit| commit.valid = [true; 11].into_iter().collect(),
        Err(DkgError::BadSize { size: 11 }),
      ),
    ];
    let mut session = Session::new();
    session.settle(&session.contributions());
    session.settle(&[]);
    session.settle(&[]);
    // Each comes from a member of its own, as a member may send only two.
    for (sender, (edit, receipt)) in edits.into_iter().enumerate() {
      let commit = session.commit(sender, edit);
      assert_eq!(
        session.observer.receive(&[commit], &mut session.rng).unwrap(),
        [receipt]
      );
    }
  }

  /// Reveals name members once each, with a scalar that a share can have.
  #[rstest]
  #[case::none(&[])]
  #[case::repeated(&[(5, [1; 32]), (5, [2; 32])])]
  #[case::no_member(&[(12, [1; 32])])]
  #[case::zero(&[(5, [0; 32])])]
  #[case::past_the_order(&[(5, [0xFF; 32])])]
  fn bad_reveals_are_refused(#[case] shares: &[(usize, [u8; 32])]) {
    let mut session = Session::new();
    session.settle(&session.contributions());
    session.settle(&[session.complain(5, &[], &[7])]);
    let answer = session.justify(7, shares);
    let receipts = session.observer.receive(&[answer], &mut session.rng).unwrap();
    assert_eq!(receipts, [Err(DkgError::BadReveal)]);
    assert!(session.dropped().is_empty());
  }

  #[rstest]
  #[case::bad_members(11, 12)]
  #[case::complain_for(12, 11)]
  fn narrow_complaints_are_refused(#[case] bad: usize, #[case] complain: usize) {
    let mut session = Session::new();
    session.settle(&session.contributions());
    let bits = |count| vec![false; count].into_iter().collect::<DynBitset>();
    let message = session.sign(5, |id, sig| {
      DkgComplaint::new(TYPE, session.hash(), id, bits(bad), bits(complain), sig)
    });
    let receipts = session.observer.receive(&[message.into()], &mut session.rng).unwrap();
    assert_eq!(receipts, [Err(DkgError::BadSize { size: 11 })]);
  }

  /// A quorum of 9 members keeps places for 12, which nobody can vouch for.
  #[rstest]
  fn empty_places_hold_no_member() {
    let mut session = Session::open(SESSION, base(QrEncoding::Current), 9);
    let shares = Bls12EsMultiEnvelopeBytes::new(BlsPkBytes::default(), [1; 32], vec![vec![0; 32]; 12]);
    let first = session.contribute(0, 1);
    let wide = session.sign(0, |id, sig| {
      DkgContribution::new(TYPE, session.hash(), id, first.vvec().clone(), shares.clone(), sig)
    });
    let receipts = session.observer.receive(&[wide.into()], &mut session.rng).unwrap();
    assert_eq!(receipts, [Err(DkgError::BadSize { size: 12 })]);

    session.settle(&session.contributions());
    session.settle(&[]);
    session.settle(&[]);
    let commits = [
      session.commit(0, |_| {}),
      session.commit(1, |commit| commit.valid = (0..12).map(|index| index < 10).collect()),
    ];
    let receipts = session.observer.receive(&commits, &mut session.rng).unwrap();
    assert_eq!(receipts, [Ok(DkgReceipt::Accepted), Err(DkgError::NotMember)]);
  }

  /// Two distinct messages of a kind show that their sender is bad, but for
  /// commitments. A repeated message changes nothing.
  #[rstest]
  fn contradictions_drop_members() {
    use DkgReceipt::{Accepted, Conflict, Known};

    let mut session = Session::new();
    session.settle(&session.contributions());
    let first = session.complain(1, &[], &[7, 8]);
    let messages = [first.clone(), first, session.complain(1, &[2], &[])];
    let receipts = session.observer.receive(&messages, &mut session.rng).unwrap();
    assert_eq!(receipts, [Accepted, Known, Conflict].map(Ok));
    assert_eq!(session.dropped(), [1]);
    let late = session.contribute(3, 2).into();
    let phase = DkgPhase::Complain;
    assert_eq!(
      session.observer.receive(&[late], &mut session.rng).unwrap(),
      [Err(DkgError::WrongPhase { phase })]
    );
    session.observer.advance();

    let share = |member| (member, *session.share(7, member).to_bytes());
    let answers = [session.justify(7, &[share(1)]), session.justify(7, &[share(2)])];
    let receipts = session.observer.receive(&answers, &mut session.rng).unwrap();
    assert_eq!(receipts, [Accepted, Conflict].map(Ok));
    assert_eq!(session.dropped(), [1, 7]);
    session.observer.advance();

    let commit = session.commit(2, |_| {});
    session.observer.receive(&[commit], &mut session.rng).unwrap();
    let valid = |index| index != 3 && index != 7;
    let other = session.commit(2, |commit| commit.valid = (0..12).map(valid).collect());
    session.observer.receive(&[other], &mut session.rng).unwrap();
    assert_eq!(session.dropped(), [1, 7]);
  }

  /// Commitments to a member whose contribution never came count unverified,
  /// as others may have it.
  #[rstest]
  fn commitments_to_unseen_dealers_count() {
    let mut session = Session::new();
    session.settle(&session.contributions()[1..]);
    session.settle(&[]);
    session.settle(&[]);
    let commit = session.commit(1, |commit| commit.valid = [true; 12].into_iter().collect());
    let receipts = session.observer.receive(&[commit], &mut session.rng).unwrap();
    assert_eq!(receipts, [Ok(DkgReceipt::Accepted)]);
  }

  /// Commitments that disagree with the contributions count toward the two that
  /// a member may send. Repeats of one count once.
  #[rstest]
  #[case::one(1, Ok(DkgReceipt::Conflict))]
  #[case::two(2, Err(DkgError::TooMany))]
  fn refused_commitments_count(#[case] refused: usize, #[case] receipt: Result<DkgReceipt, DkgError>) {
    let mut session = Session::new();
    session.settle(&session.contributions());
    session.settle(&[]);
    session.settle(&[]);

    // One whose key is no point counts as no commitment at all.
    let malformed = session.commit(1, |commit| commit.key = BlsPkBytes::from_bytes([0xFF; 48]));
    let receipts = session.observer.receive(&[malformed], &mut session.rng).unwrap();
    assert_eq!(receipts, [Err(DkgError::Malformed)]);

    let false_hash = session.commit(1, |commit| commit.vvec_hash = QrVvecHash::ZERO);
    let false_share = session.commit(1, |commit| commit.signer = SecretKey::from_ikm(&[9; 32]).unwrap());
    let twice = [false_hash.clone(), false_hash];
    let receipts = session.observer.receive(&twice, &mut session.rng).unwrap();
    assert_eq!(receipts, [Err(DkgError::BadCommitment); 2]);

    let mut batch = vec![false_share; refused - 1];
    batch.push(session.commit(1, |_| {}));
    let mut receipts = vec![Err(DkgError::BadSig); refused - 1];
    receipts.push(receipt);
    assert_eq!(session.observer.receive(&batch, &mut session.rng).unwrap(), receipts);
    assert!(session.dropped().is_empty());
  }

  /// Copies of a commitment in one batch are refused for the same reason.
  #[rstest]
  fn copies_share_their_error() {
    let mut session = Session::new();
    session.settle(&session.contributions());
    session.settle(&[]);
    session.settle(&[]);
    let false_share = session.commit(1, |commit| commit.signer = SecretKey::from_ikm(&[9; 32]).unwrap());
    let copies = [false_share.clone(), false_share];
    let receipts = session.observer.receive(&copies, &mut session.rng).unwrap();
    assert_eq!(receipts, [Err(DkgError::BadSig); 2]);
  }

  /// A batch makes the session sum the vectors for two commitments of a member,
  /// however many it signs.
  #[rstest]
  fn a_batch_of_commitments_is_bounded() {
    let mut session = Session::new();
    session.settle(&session.contributions());
    session.settle(&[]);
    session.settle(&[]);
    let without = |left_out: usize| {
      let valid: DynBitset = (0..12).map(|index| index != left_out).collect();
      session.commit(1, move |commit| commit.valid = valid.clone())
    };
    let batch: Vec<_> = (2..7).map(without).collect();
    let receipts = session.observer.receive(&batch, &mut session.rng).unwrap();
    let refused = [
      DkgError::BadCommitment,
      DkgError::BadCommitment,
      DkgError::TooMany,
      DkgError::TooMany,
      DkgError::TooMany,
    ];
    assert_eq!(receipts, refused.map(Err));
    assert_eq!(session.observer.vvecs.len(), 2);
  }

  /// Whichever draw fails, no message is taken and the batch can be handed over
  /// again.
  #[rstest]
  fn failed_draws_take_nothing() {
    let mut session = Session::new();
    session.settle(&session.contributions());
    session.settle(&[]);
    session.settle(&[]);
    let commits: Vec<_> = (0..12).map(|sender| session.commit(sender, |_| {})).collect();
    let records = session.observer.records.clone();
    let mut draws = 0;
    let receipts = loop {
      let mut rng = RngFailAfter::new(draws, RngSeeded(3));
      match session.observer.receive(&commits, &mut rng) {
        Ok(receipts) => break receipts,
        Err(FailedDraw) => assert_eq!(session.observer.records, records),
      }
      draws += 1;
    };
    assert!(draws > 0);
    assert_eq!(receipts, [Ok(DkgReceipt::Accepted); 12]);
  }

  /// Refused contributions leave no trace on the transcript.
  #[rstest]
  fn refused_messages_change_nothing() {
    let mut session = Session::new();
    let first = session.contribute(0, 1);
    let rebuild = |hash, sender, vvec: &[BlsPkBytes]| {
      let shares = first.shares().clone();
      DkgMessage::from(DkgContribution::new(
        TYPE,
        hash,
        sender,
        vvec.to_vec(),
        shares,
        first.sig(),
      ))
    };
    let (hash, sender, vvec) = (first.quorum_hash(), first.member_id(), first.vvec());
    let repeated = vec![vvec[0]; vvec.len()];
    let ciphertexts = first.shares().ciphertexts().to_vec();
    let unreadable = Bls12EsMultiEnvelopeBytes::new(BlsPkBytes::from_bytes([0xFF; 48]), [1; 32], ciphertexts);
    let bad = [
      (
        rebuild(QrHash::from_lendian([8; 32]), sender, vvec),
        DkgError::OtherQuorum,
      ),
      (
        rebuild(hash, Hash256::from_lendian([99; 32]), vvec),
        DkgError::NotMember,
      ),
      (rebuild(hash, sender, &vvec[1..]), DkgError::BadSize { size: 5 }),
      (rebuild(hash, sender, &repeated), DkgError::BadVvec),
      (
        DkgContribution::new(TYPE, hash, sender, vvec.clone(), unreadable, first.sig()).into(),
        DkgError::Malformed,
      ),
      (rebuild(hash, session.observer.members[1].id(), vvec), DkgError::BadSig),
    ];
    let before = session.observer.clone();
    let (messages, errors): (Vec<_>, Vec<_>) = bad.into_iter().unzip();
    let receipts = session.observer.receive(&messages, &mut session.rng).unwrap();
    assert_eq!(receipts, errors.into_iter().map(Err).collect::<Vec<_>>());
    assert_eq!(session.observer, before);
  }

  /// The commitments of seven members make the quorum. Those of six do not, and
  /// a member that commits to a false key adds nothing.
  #[rstest]
  #[case::enough(7, 1)]
  #[case::too_few(6, 0)]
  fn quorum_forms(#[case] signers: usize, #[case] formed: usize) {
    let mut session = Session::new();
    session.settle(&session.contributions()[1..]);
    session.settle(&[]);
    session.settle(&[]);
    assert_eq!(
      session.observer.finalize(),
      Err(DkgError::WrongPhase {
        phase: DkgPhase::Commit
      })
    );
    let commits: Vec<_> = (1..=signers).map(|member| session.commit(member, |_| {})).collect();
    session.observer.receive(&commits, &mut session.rng).unwrap();
    let false_hash = session.commit(11, |commit| commit.vvec_hash = QrVvecHash::ZERO);
    session.observer.receive(&[false_hash], &mut session.rng).unwrap();
    session.observer.advance();

    let commitments = session.observer.finalize().unwrap();
    assert_eq!(commitments.len(), formed);
    for commitment in commitments {
      assert_eq!(
        commitment.verify(&SESSION, &session.observer.base, &session.observer.members),
        Ok(())
      );
      let bits = |range: core::ops::Range<usize>| session.observer.bits(|index| range.contains(&index));
      assert_eq!(*commitment.valid_members(), bits(1..12));
      assert_eq!(*commitment.signers(), bits(1..1 + signers));
    }
  }

  /// Nobody can judge commitments to a member whose contribution never came.
  /// Seven members agree and one does not, whose key counts if its message has
  /// the lowest hash. No quorum forms then.
  #[rstest]
  fn lowest_hash_decides_the_key() {
    let mut session = Session::new();
    session.settle(&session.contributions()[1..]);
    session.settle(&[]);
    session.settle(&[]);
    let vvecs: Vec<Vec<_>> = (session.polynomials.iter())
      .map(|polynomial| polynomial.iter().map(SecretKey::public_key).collect())
      .collect();
    let vvec = QrVvec::<Bls12>::sum(&vvecs.iter().map(Vec::as_slice).collect::<Vec<_>>()).unwrap();
    let signer = |sender| {
      let shares: Vec<_> = (0..12).map(|dealer| session.share(dealer, sender)).collect();
      SecretKey::aggregate(&shares.iter().collect::<Vec<_>>()).unwrap()
    };
    let commit = |sender, signer: &SecretKey, vvec_hash| {
      let message = session.commit(sender, |commit| {
        commit.valid = [true; 12].into_iter().collect();
        commit.key = (&vvec.keys()[0]).into();
        commit.vvec_hash = vvec_hash;
        commit.signer = signer.clone();
      });
      let hash = match &message {
        DkgMessage::Commitment(commitment) => commitment.hash(),
        _ => Hash256::ZERO,
      };
      (hash, message)
    };
    let agreed: BTreeMap<_, _> = (1..=7)
      .map(|sender| commit(sender, &signer(sender), vvec.vvec_hash()))
      .collect();
    let lowest = *agreed.keys().next().unwrap();
    let other_signer = signer(8);
    for formed in [0, 1] {
      let mut others = (0..=u8::MAX).map(|byte| commit(8, &other_signer, QrVvecHash::from_lendian([byte; 32])));
      let (_, other) = others.find(|(hash, _)| usize::from(*hash > lowest) == formed).unwrap();
      let mut observer = session.observer.clone();
      let messages: Vec<_> = agreed.values().cloned().chain([other]).collect();
      let receipts = observer.receive(&messages, &mut RngSeeded(3)).unwrap();
      assert_eq!(receipts, [Ok(DkgReceipt::Accepted); 8]);
      observer.advance();
      let commitments = observer.finalize().unwrap();
      assert_eq!(commitments.len(), formed);
      assert!(commitments
        .iter()
        .all(|commitment| commitment.signers().count_ones() == 7));
    }
  }

  /// The commitment of a quorum that rotates carries its index, also with
  /// places left empty.
  #[rstest]
  #[case::plain(false, 240, 3, None)]
  #[case::rotated(true, 241, 4, Some(1))]
  fn short_quorums_form(
    #[case] use_rotation: bool,
    #[case] height: u32,
    #[case] version: u16,
    #[case] index: Option<i16>,
  ) {
    let params = LlmqParams {
      use_rotation,
      ..SESSION
    };
    let base = QrBase::new(TYPE, height, QrHash::from_lendian([7; 32]), QrEncoding::Current);
    let mut session = Session::open(params, base, 9);
    session.settle(&session.contributions());
    session.settle(&[]);
    session.settle(&[]);
    let commits: Vec<_> = (0..7).map(|member| session.commit(member, |_| {})).collect();
    session.settle(&commits);
    let commitments = session.observer.finalize().unwrap();
    assert_eq!(commitments.len(), 1);
    assert_eq!(
      (commitments[0].version(), commitments[0].quorum_index()),
      (version, index)
    );
    assert_eq!(commitments[0].valid_members().count_ones(), 9);
  }

  /// A session of three members on BLS24-509 gives a commitment that verifies.
  #[cfg(feature = "bls24")]
  #[rstest]
  fn bls24_quorum_forms() {
    let params = crate::tests::PLAIN;
    let secret = |member: u8, place: u8| Bls24SecretKey::from_ikm(&[[member; 24], [place; 24]].concat()).unwrap();
    let ids = [1, 2, 3].map(|member| Hash256::from_lendian([member; 32]));
    let members = [1, 2, 3].map(|member| {
      let key = secret(member, 0).public_key();
      QrMember::<Bls24>::new(
        ids[usize::from(member) - 1],
        None,
        (&key).into(),
        QrEncoding::Current,
        true,
      )
    });
    let mut observer = DkgTranscript::new(params, base(QrEncoding::Current), members.to_vec()).unwrap();
    let hash = observer.base.quorum_hash();
    let polynomials = [1, 2, 3].map(|dealer| [secret(dealer, 1), secret(dealer, 2)]);
    let mut rng = RngSeeded(3);
    let mut send = |observer: &mut DkgTranscript<Bls24>, build: &dyn Fn(usize, Bls24SigBytes) -> DkgMessage<Bls24>| {
      let messages = [0, 1, 2].map(|sender| {
        let digest = build(sender, Bls24SigBytes::default()).digest();
        let sig = secret(sender as u8 + 1, 0).sign_digest(digest.as_bytes());
        build(sender, (&sig).into())
      });
      let receipts = observer.receive(&messages, &mut rng).unwrap();
      assert_eq!(receipts, [Ok(DkgReceipt::Accepted); 3]);
      observer.advance();
    };

    observer.advance();
    send(&mut observer, &|sender, sig| {
      let vvec: Vec<Bls24PkBytes> = polynomials[sender].iter().map(|sk| (&sk.public_key()).into()).collect();
      let shares = Bls24EsMultiEnvelopeBytes::new(vvec[0], vec![vec![0; 80]; 3]).unwrap();
      DkgContribution::new(TYPE, hash, ids[sender], vvec, shares, sig).into()
    });
    observer.advance();
    observer.advance();

    let valid = observer.valid_members();
    let vvec = observer.quorum_vvec(&valid).unwrap().clone();
    let key = Bls24PkBytes::from(&vvec.keys()[0]);
    send(&mut observer, &|sender, sig| {
      let id = share_id(&members[sender]);
      let shares = [0, 1, 2].map(|dealer| Bls24SecretKey::derive_share(&polynomials[dealer].each_ref(), &id).unwrap());
      let key_share = Bls24SecretKey::aggregate(&shares.each_ref()).unwrap();
      let build = |share, sig| {
        DkgCommitment::new(
          TYPE,
          hash,
          ids[sender],
          valid.clone(),
          key,
          vvec.vvec_hash(),
          share,
          sig,
        )
      };
      let digest = build(Bls24SigBytes::default(), sig).digest();
      build((&key_share.sign_digest(digest.as_bytes())).into(), sig).into()
    });

    let commitments = observer.finalize().unwrap();
    assert_eq!(commitments.len(), 1);
    assert_eq!(commitments[0].verify(&params, &observer.base, &members), Ok(()));
  }

  /// Dealers with a key in common are dropped before members commit.
  #[rstest]
  #[case::one_key(3)]
  #[case::whole_vector(0)]
  fn dealers_that_share_a_key_are_dropped(#[case] own_keys: usize) {
    let mut session = Session::new();
    let copied = session.polynomials[8][own_keys..].to_vec();
    session.polynomials[9].splice(own_keys.., copied);
    session.settle(&session.contributions());
    session.settle(&[]);
    assert!(session.dropped().is_empty());
    session.settle(&[]);
    assert_eq!(session.dropped(), [8, 9]);
    let all = session.observer.bits(|_| true);
    assert_eq!(session.observer.quorum_vvec(&all), None);
  }

  /// The messages of a session as the reference implementation writes them give
  /// its commitment, and the vector that a member hands out later matches it.
  #[cfg(feature = "serde")]
  #[rstest]
  fn corpus_session() {
    use crate::{QrDataRequest, QrDataResponse};

    use dash_dev::{assert_serde_rt, check_wire, Corpus};
    use dash_types::Hashable;

    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "dkg");
    macro_rules! load {
      ($type:ty, $section:literal) => {{
        let items = corpus.entries::<$type>($section, |raw, details, label| {
          check_wire(raw, details, label);
          assert_eq!(details.hash(), Hash256::from_hex(label).unwrap(), "{label}: hash");
        });
        assert_serde_rt($section, &items);
        items.into_values().collect::<Vec<_>>()
      }};
    }
    macro_rules! messages {
      ($type:ty, $section:literal, $phase:ident) => {{
        corpus.entries::<$type>($section, |raw, details, label| {
          let read = DkgMessage::from_payload(DkgPhase::$phase, &PLAIN, raw);
          assert_eq!(read, Ok(details.clone().into()), "{label}: payload");
        });
        let messages = load!($type, $section).into_iter();
        messages.map(Into::into).collect::<Vec<DkgMessage<Bls12>>>()
      }};
    }
    let phases = [
      messages!(DkgContribution<Bls12>, "qcontrib", Contribute),
      messages!(DkgComplaint<Bls12>, "qcomplaint", Complain),
      messages!(DkgJustification<Bls12>, "qjustify", Justify),
      messages!(DkgCommitment<Bls12>, "qpcommit", Commit),
    ];
    let commitment = &load!(QrCommitment<Bls12>, "qfcommit")[0];

    let members = (0xa0..).zip(1..=3u8).map(|(byte, key)| {
      let mut id = [0; 32];
      id[0] = byte;
      let id = Hash256::from_lendian(id);
      let key = SecretKey::from_bytes(&[key; 32]).unwrap().public_key();
      QrMember::new(id, Some(id), (&key).into(), QrEncoding::Current, true)
    });
    let base = QrBase::new(QrType::new(100), 24, commitment.quorum_hash(), QrEncoding::Current);
    let mut observer = DkgTranscript::<Bls12>::new(PLAIN, base, members.collect()).unwrap();
    observer.advance();
    let mut open = Vec::new();
    for messages in phases {
      let receipts = observer.receive(&messages, &mut RngSeeded(3)).unwrap();
      assert_eq!(receipts, vec![Ok(DkgReceipt::Accepted); messages.len()]);
      open.push(observer.records[1].complaints.len());
      observer.advance();
      assert_eq!(observer.valid_members(), *commitment.valid_members());
    }
    // The third member complains about the second one, which answers.
    assert_eq!(open, [0, 1, 0, 0]);
    assert_eq!(observer.finalize(), Ok(vec![commitment.clone()]));

    let vvec = observer.quorum_vvec(commitment.valid_members()).unwrap();
    assert!(!load!(QrDataRequest, "qgetdata").is_empty());
    let responses = load!(QrDataResponse<Bls12>, "qdata");
    let response = responses.iter().find(|response| !response.vvec().is_empty()).unwrap();
    assert_eq!(response.open_vvec(&PLAIN, commitment).as_ref(), Ok(vvec));
  }
}
