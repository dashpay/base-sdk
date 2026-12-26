//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Batch verification of BLS12-381 signatures and secret key shares.

use super::blst_ffi::pairings_equal_with_g1_generator_prod;
use super::group::{G1Affine, G1, G2};
use super::public_ops::Bls12PublicKey;
use super::scalar::Fr;
use super::secret_ops::Bls12SecretKey;
use super::sig_basic::Bls12Signature;
use crate::bls::scheme_ops::BlsScheme;
use crate::bls::{admit_share, impl_batch, verify_admitted, BlsError, BlsScIetf, BlsShareId, SharePoints};
use crate::prelude::*;

use bells::util::batch::{self, PairingScheme};
use group::GroupEncoding;
use rand_core::TryCryptoRng;

impl PairingScheme for BlsScIetf {
  type Key = G1;
  type Sig = G2;

  fn key_bytes(key: &G1) -> Vec<u8> {
    key.to_bytes().as_ref().to_vec()
  }

  fn hash(message: &[u8]) -> G2 {
    Self::hash_to_g2(message)
  }

  fn holds(sig: &G2, pairs: &[(G2, G1)]) -> bool {
    let hashes: Vec<G2> = pairs.iter().map(|(hash, _)| *hash).collect();
    let keys: Vec<G1Affine> = pairs.iter().map(|(_, key)| key.to_affine()).collect();
    pairings_equal_with_g1_generator_prod(&sig.to_affine(), &hashes, &keys.iter().collect::<Vec<_>>())
  }
}

impl Bls12Signature<BlsScIetf> {
  /// Verify of each item of a key, a 32-byte hashed message and its
  /// signature, with one pairing check for all. An item takes a weight of
  /// 128 bits of `rng`, and a batch that fails is halved to find its failures.
  ///
  /// Only this scheme has it, as the weights rely on points of the prime-order
  /// subgroup, which Chia decoding leaves unchecked. The output of `rng` must
  /// be unpredictable to whoever made the items.
  ///
  /// Returns the result of [`Bls12PublicKey::verify_digest`] for each item.
  ///
  /// # Errors
  ///
  /// Returns the failure of `rng`.
  pub fn verify_batch_digests<R: TryCryptoRng + ?Sized>(
    items: &[(&Bls12PublicKey<BlsScIetf>, &[u8; 32], &Self)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), BlsError>>, R::Error> {
    let points: Vec<Option<(G1, &[u8], G2)>> = items
      .iter()
      .map(|(pk, digest, sig)| {
        pk.0.validate().ok()?;
        sig.0.validate(false).ok()?;
        let (key, sig) = (BlsScIetf::pk_to_g1(&pk.0).ok()?, BlsScIetf::sig_to_g2(&sig.0).ok()?);
        Some((key, digest.as_slice(), sig))
      })
      .collect();
    let valid: Vec<(G1, &[u8], G2)> = points.iter().flatten().copied().collect();
    let mut verified = batch::verify_sigs::<BlsScIetf, R>(&valid, rng)?.into_iter();
    let results = points.iter().map(|point| point.and_then(|_| verified.next()));
    let results = results.map(|holds| {
      if holds == Some(true) {
        Ok(())
      } else {
        Err(BlsError::VerifyFailed)
      }
    });
    Ok(results.collect())
  }
}

impl Bls12PublicKey<BlsScIetf> {
  /// Verifies secret key shares made for `id`, each against the master public
  /// keys of its dealer, with weights of 128 bits of `rng` that check all of
  /// them together. A batch that fails is halved to find its failures.
  ///
  /// Only this scheme has it, as the weights rely on points of the prime-order
  /// subgroup, which Chia decoding leaves unchecked. The output of `rng` must
  /// be unpredictable to whoever made the items.
  ///
  /// Each result is `InsufficientCoefficients` for fewer than two master keys,
  /// `InvalidSecretKey` for a share of zero, or `VerifyFailed` for a share off
  /// the polynomial of its dealer.
  ///
  /// # Errors
  ///
  /// Returns `ZeroScalar` on a zero-reducing id, or `EntropyUnavailable` when
  /// `rng` fails.
  pub fn verify_batch_shares<R: TryCryptoRng + ?Sized>(
    id: &BlsShareId,
    items: &[(&[Self], &Bls12SecretKey<BlsScIetf>)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), BlsError>>, BlsError> {
    let x = Fr::from_bendian_reduce(id.as_bytes())?;
    let lift = |pk: &Self| BlsScIetf::pk_to_g1(&pk.0);
    let points = items.iter().map(|(master_pks, share)| {
      let share = lift(&share.public_key())?;
      admit_share(master_pks.len(), &share)?;
      Ok((master_pks.iter().map(lift).collect::<Result<_, _>>()?, share))
    });
    let points: Vec<Result<SharePoints<G1>, BlsError>> = points.collect();
    verify_admitted(&x, points, rng)
  }
}

impl_batch!(
  Bls12PublicKey<BlsScIetf>,
  Bls12SecretKey<BlsScIetf>,
  Bls12Signature<BlsScIetf>
);

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::bls::BlsScChia;
  use crate::tests::bls::{make_id, test_ikm};
  use crate::tests::bls12::{G1_OFF_SUBGROUP_CHIA, G2_OFF_SUBGROUP_CHIA, GROUP_ORDER};

  use blst::{blst_p1_affine, blst_p2_affine};
  use dash_dev::rng::RngSeeded;
  use dash_dev::{arr_from_hex, Corpus, Value};
  use group::Group;
  use hex_conservative::hex;
  use rstest::rstest;
  use vsss_rs::{DefaultShare, FeldmanVerifierSet, IdentifierPrimeField, ValueGroup};

  use core::cell::RefCell;

  type PublicKey = Bls12PublicKey<BlsScIetf>;
  type SecretKey = Bls12SecretKey<BlsScIetf>;
  type Signature = Bls12Signature<BlsScIetf>;

  /// Key and message of each item. Items share keys, messages or both.
  const LAYOUT: [(usize, u8); 10] = [
    (0, 1),
    (0, 2),
    (0, 3),
    (1, 4),
    (1, 4),
    (2, 5),
    (3, 5),
    (4, 5),
    (0, 5),
    (5, 6),
  ];

  /// Points that a batch checks, open to values that decoding refuses.
  struct Forgery {
    keys: Vec<G1>,
    sigs: Vec<G2>,
  }

  impl Forgery {
    /// Moves two signatures apart by `by`, which keeps their sum.
    fn shift(&mut self, a: usize, b: usize, by: G2) {
      self.sigs[a] += by;
      self.sigs[b] -= by;
    }
  }

  /// The signature of the key at `key` of [`secret_keys`].
  fn sign(key: usize, message: u8) -> G2 {
    let sig = secret_keys(key + 1)[key].sign_digest(&[message; 32]);
    BlsScIetf::sig_to_g2(&sig.0).unwrap()
  }

  fn secret_keys(count: usize) -> Vec<SecretKey> {
    (0..count).map(|i| SecretKey::from_ikm(&test_ikm(i)).unwrap()).collect()
  }

  /// Cofactor of G2 divided by 169, its power of 13.
  ///
  /// # References
  ///
  /// - Section 4.2.1, "BLS Curves for the 128-bit Security Level (BLS12-381)", draft-irtf-cfrg-pairing-friendly-curves-16 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-pairing-friendly-curves/16/>
  const G2_COFACTOR_PART: [u8; 64] = hex!(concat!(
    "0008d5fc7522f6c4d5a3c5663541d68b60a5f9bdc250555d81be2a9b0c648304",
    "5a5b213dcb71085945e0aef29c5e8629edf4046db800a8373336b3150941cfdd",
  ));

  /// The sum of `count` copies of `point`, by additions that hold outside the
  /// prime-order subgroup.
  fn times<G: Group>(point: G, count: &[u8]) -> G {
    let bits = count
      .iter()
      .flat_map(|byte| (0..8).rev().map(move |bit| byte >> bit & 1));
    bits.fold(G::identity(), |sum, bit| {
      let sum = sum.double();
      if bit == 1 {
        sum + point
      } else {
        sum
      }
    })
  }

  /// A point that the group order does not take to infinity.
  fn cofactor_g1() -> G1 {
    let key = Bls12PublicKey::<BlsScChia>::from_bytes(&G1_OFF_SUBGROUP_CHIA).unwrap();
    times(BlsScChia::pk_to_g1(&key.0).unwrap(), &GROUP_ORDER)
  }

  /// The counterpart of [`cofactor_g1`] in G2.
  fn cofactor_g2() -> G2 {
    let sig = Bls12Signature::<BlsScChia>::from_bytes(&G2_OFF_SUBGROUP_CHIA).unwrap();
    times(BlsScChia::sig_to_g2(&sig.0).unwrap(), &GROUP_ORDER)
  }

  fn signature(point: G2) -> Signature {
    Signature::from_inner(blst_p2_affine::from(point.to_affine()).into())
  }

  /// A point of order 13 vanishes under one weight in 13, so the subgroup
  /// check has to refuse it before any weight applies.
  #[rstest]
  fn points_of_small_order_are_refused() {
    let small = times(cofactor_g2(), &G2_COFACTOR_PART);
    assert_ne!(small, G2::identity());
    assert_eq!(times(small, &[13]), G2::identity());

    let sk = &secret_keys(1)[0];
    let (pk, digest) = (sk.public_key(), [1; 32]);
    let honest = sk.sign_digest(&digest);
    let forged = signature(BlsScIetf::sig_to_g2(&honest.0).unwrap() + small);
    let alone = [pk.verify_digest(&digest, &honest), pk.verify_digest(&digest, &forged)];
    assert_eq!(alone, [Ok(()), Err(BlsError::VerifyFailed)]);
    for seed in 0..64 {
      let items = [(&pk, &digest, &honest), (&pk, &digest, &forged)];
      assert_eq!(
        Signature::verify_batch_digests(&items, &mut RngSeeded(seed)).unwrap(),
        alone,
        "{seed}"
      );
    }
  }

  std::thread_local! {
    /// Number of pairs in each pairing check of the test.
    static CHECKS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
  }

  /// [`BlsScIetf`] with its pairing checks counted.
  #[derive(Clone, Debug, Eq, Hash, PartialEq)]
  enum Counted {}

  impl PairingScheme for Counted {
    type Key = G1;
    type Sig = G2;

    fn key_bytes(key: &G1) -> Vec<u8> {
      BlsScIetf::key_bytes(key)
    }

    fn hash(message: &[u8]) -> G2 {
      BlsScIetf::hash(message)
    }

    fn holds(sig: &G2, pairs: &[(G2, G1)]) -> bool {
      CHECKS.with_borrow_mut(|checks| checks.push(pairs.len()));
      BlsScIetf::holds(sig, pairs)
    }
  }

  /// An honest batch takes one check, with a pair for each key of many items,
  /// for the message of many keys and for the item that shares neither.
  #[rstest]
  fn honest_signatures_take_one_check() {
    let sks = secret_keys(6);
    let digests: Vec<[u8; 32]> = LAYOUT.iter().map(|(_, message)| [*message; 32]).collect();
    let items: Vec<(G1, &[u8], G2)> = LAYOUT
      .iter()
      .zip(&digests)
      .map(|((key, message), digest)| {
        let pk = BlsScIetf::pk_to_g1(&sks[*key].public_key().0).unwrap();
        (pk, digest.as_slice(), sign(*key, *message))
      })
      .collect();
    CHECKS.take();
    let verified = batch::verify_sigs::<Counted, _>(&items, &mut RngSeeded(5));
    assert_eq!((verified, CHECKS.take()), (Ok(vec![true; LAYOUT.len()]), vec![4]));
  }

  /// Signatures that only pass under the weights of other items fail.
  #[rstest]
  // Two keys of two items, where the first carries what the second owes.
  #[case::across_keys([(0, 1), (0, 2), (1, 3), (1, 4)])]
  // Two lone items carry what two keys owe over one message.
  #[case::across_messages([(0, 1), (1, 2), (2, 3), (3, 3)])]
  fn weights_follow_their_items(#[case] layout: [(usize, u8); 4]) {
    let pks: Vec<PublicKey> = secret_keys(4).iter().map(SecretKey::public_key).collect();
    let sigs = layout.map(|(key, message)| sign(key, message));
    let owed = signature(G2::identity());
    let carried = [signature(sigs[0] + sigs[2]), signature(sigs[1] + sigs[3])];
    let digests = layout.map(|(_, message)| [message; 32]);
    let handed = [&carried[0], &carried[1], &owed, &owed];
    let items: Vec<(&PublicKey, &[u8; 32], &Signature)> = (0..4)
      .map(|index| (&pks[layout[index].0], &digests[index], handed[index]))
      .collect();
    let failed = Err(BlsError::VerifyFailed);
    assert_eq!(
      Signature::verify_batch_digests(&items, &mut RngSeeded(3)),
      Ok(vec![failed; 4])
    );
  }

  /// A batch gives each signature the result of verifying it alone. Faults
  /// that cancel would pass a batch that sums its items without weights.
  #[rstest]
  #[case::honest(|_: &mut Forgery| {}, &[])]
  #[case::cancel_under_one_key(|f: &mut Forgery| f.shift(0, 1, G2::generator()), &[0, 1])]
  #[case::cancel_over_one_message(|f: &mut Forgery| f.shift(5, 6, G2::generator()), &[5, 6])]
  #[case::cancel_in_a_repeated_item(|f: &mut Forgery| f.shift(3, 4, G2::generator()), &[3, 4])]
  #[case::cancel_across_groups(|f: &mut Forgery| f.shift(2, 7, G2::generator()), &[2, 7])]
  #[case::signature_off_subgroup(|f: &mut Forgery| f.sigs[9] += cofactor_g2(), &[9])]
  #[case::cancel_off_subgroup(|f: &mut Forgery| f.shift(5, 6, cofactor_g2()), &[5, 6])]
  #[case::swapped_signers(|f: &mut Forgery| f.sigs.swap(5, 6), &[5, 6])]
  #[case::swapped_messages(|f: &mut Forgery| f.sigs.swap(0, 2), &[0, 2])]
  #[case::signature_at_infinity(|f: &mut Forgery| f.sigs[9] = G2::identity(), &[9])]
  #[case::key_at_infinity(|f: &mut Forgery| f.keys[5] = G1::identity(), &[9])]
  #[case::key_and_signature_at_infinity(|f: &mut Forgery| {
    f.keys[5] = G1::identity();
    f.sigs[9] = G2::identity();
  }, &[9])]
  #[case::key_off_subgroup(|f: &mut Forgery| f.keys[5] += cofactor_g1(), &[9])]
  #[case::rogue_key(|f: &mut Forgery| {
    // The key hides that of item 8, whose signature it then cancels.
    f.keys[2] = f.keys[2] - f.keys[0];
    f.sigs[8] = G2::generator();
    f.sigs[5] -= G2::generator();
  }, &[5, 8])]
  #[case::negated_key(|f: &mut Forgery| {
    f.keys[5] = -f.keys[0];
    f.sigs[9] = sign(0, 6);
  }, &[9])]
  #[case::all_negated(|f: &mut Forgery| f.sigs.iter_mut().for_each(|sig| *sig = -*sig), &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9])]
  fn signatures_match_single_verification(#[case] forge: fn(&mut Forgery), #[case] failing: &[usize]) {
    let sks = secret_keys(6);
    let mut forgery = Forgery {
      keys: sks
        .iter()
        .map(|sk| BlsScIetf::pk_to_g1(&sk.public_key().0).unwrap())
        .collect(),
      sigs: LAYOUT
        .iter()
        .map(|(key, message)| BlsScIetf::sig_to_g2(&sks[*key].sign_digest(&[*message; 32]).0).unwrap())
        .collect(),
    };
    forge(&mut forgery);

    let keys: Vec<PublicKey> = forgery
      .keys
      .iter()
      .map(|key| PublicKey::from_inner(blst_p1_affine::from(key.to_affine()).into()))
      .collect();
    let digests: Vec<[u8; 32]> = LAYOUT.iter().map(|(_, message)| [*message; 32]).collect();
    let sigs: Vec<Signature> = forgery.sigs.iter().map(|sig| signature(*sig)).collect();
    let items: Vec<(&PublicKey, &[u8; 32], &Signature)> = LAYOUT
      .iter()
      .zip(&digests)
      .zip(&sigs)
      .map(|(((key, _), digest), sig)| (&keys[*key], digest, sig))
      .collect();

    let alone: Vec<_> = items
      .iter()
      .map(|(pk, digest, sig)| pk.verify_digest(digest, sig))
      .collect();
    let refused: Vec<usize> = (0..items.len()).filter(|index| alone[*index].is_err()).collect();
    assert_eq!(refused, failing);
    for seed in 0..4 {
      assert_eq!(
        Signature::verify_batch_digests(&items, &mut RngSeeded(seed)).unwrap(),
        alone,
        "{seed}"
      );
    }
  }

  /// What five dealers hand to one member.
  struct Deal {
    vvecs: Vec<Vec<G1>>,
    shares: Vec<SecretKey>,
  }

  impl Deal {
    /// Moves two shares apart by one scalar, which keeps their sum.
    fn shift(&mut self, a: usize, b: usize) {
      let by = SecretKey::from_ikm(&test_ikm(99)).unwrap();
      self.shares[a] = SecretKey::aggregate(&[&self.shares[a], &by]).unwrap();
      self.shares[b] = SecretKey::aggregate(&[&self.shares[b], &by.negate().unwrap()]).unwrap();
    }
  }

  /// A batch gives each share the result of evaluating the polynomial of its
  /// dealer alone, which an independent implementation confirms.
  #[rstest]
  #[case::honest(|_: &mut Deal| {}, &[])]
  #[case::cancelling_shares(|d: &mut Deal| d.shift(1, 3), &[1, 3])]
  #[case::cancelling_coefficients(|d: &mut Deal| {
    d.vvecs[0][2] += G1::generator();
    d.vvecs[2][2] -= G1::generator();
  }, &[0, 2])]
  #[case::swapped_shares(|d: &mut Deal| d.shares.swap(0, 4), &[0, 4])]
  #[case::swapped_coefficients(|d: &mut Deal| d.vvecs[3].swap(0, 1), &[3])]
  #[case::missing_coefficient(|d: &mut Deal| { d.vvecs[1].pop(); }, &[1])]
  #[case::extra_coefficient(|d: &mut Deal| d.vvecs[4].push(G1::generator()), &[4])]
  #[case::repeated_dealer(|d: &mut Deal| {
    d.vvecs[1] = d.vvecs[0].clone();
    d.shares[1] = d.shares[0].clone();
  }, &[])]
  #[case::share_of_another_member(|d: &mut Deal| d.shares[2] = deal(&make_id(8)).shares[2].clone(), &[2])]
  #[case::all_of_another_member(|d: &mut Deal| d.shares = deal(&make_id(8)).shares, &[0, 1, 2, 3, 4])]
  fn shares_match_single_verification(#[case] forge: fn(&mut Deal), #[case] failing: &[usize]) {
    type Share = DefaultShare<IdentifierPrimeField<Fr>, IdentifierPrimeField<Fr>>;
    let id = make_id(9);
    let mut dealt = deal(&id);
    forge(&mut dealt);

    let vvecs: Vec<Vec<PublicKey>> = dealt
      .vvecs
      .iter()
      .map(|vvec| vvec.iter().map(|key| PublicKey::try_from(key).unwrap()).collect())
      .collect();
    let items: Vec<(&[PublicKey], &SecretKey)> = vvecs.iter().map(Vec::as_slice).zip(&dealt.shares).collect();

    let alone: Vec<_> = items
      .iter()
      .map(|(vvec, share)| {
        let expected = PublicKey::derive_share(&vvec.iter().collect::<Vec<_>>(), &id).unwrap();
        if share.verify_pubkey(&expected) {
          Ok(())
        } else {
          Err(BlsError::VerifyFailed)
        }
      })
      .collect();
    let refused: Vec<usize> = (0..items.len()).filter(|index| alone[*index].is_err()).collect();
    assert_eq!(refused, failing);

    let x = Fr::from_bendian_reduce(id.as_bytes()).unwrap();
    for ((vvec, share), alone) in dealt.vvecs.iter().zip(&dealt.shares).zip(&alone) {
      let y = Fr::from_bendian_reduce(&share.to_bytes()).unwrap();
      let set: Vec<_> = [G1::generator()]
        .iter()
        .chain(vvec)
        .map(|key| ValueGroup(*key))
        .collect();
      let verified = FeldmanVerifierSet::<Share, _>::verify_share(&set, &Share::from((x, y)));
      assert_eq!(verified.is_ok(), alone.is_ok());
    }
    for seed in 0..4 {
      let verified = PublicKey::verify_batch_shares(&id, &items, &mut RngSeeded(seed)).unwrap();
      assert_eq!(verified, alone, "{seed}");
    }
  }

  /// A batch of the contributions each quorum member received gives the results
  /// recorded for them.
  #[rstest]
  fn shares_match_recorded_quorum() {
    let corpus: Value = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_llmq_100")
      .scope("ietf")
      .into_value();
    let list = |value: &Value| value.as_array().unwrap().clone();
    let public_key = |hex: &Value| PublicKey::from_bytes(&arr_from_hex(hex.as_str().unwrap())).unwrap();
    let secret_key = |hex: &Value| SecretKey::from_bytes(&arr_from_hex(hex.as_str().unwrap())).unwrap();

    for member in list(&corpus["verify"]) {
      let index = member["member_idx"].as_u64().unwrap() as usize;
      let id = BlsShareId::from_hex(corpus["inputs"]["member_ids"][index].as_str().unwrap()).unwrap();
      let vvecs: Vec<Vec<PublicKey>> = list(&member["received_vvecs"])
        .iter()
        .map(|vvec| list(vvec).iter().map(public_key).collect())
        .collect();
      let shares: Vec<SecretKey> = list(&member["received_sk_contributions"])
        .iter()
        .map(secret_key)
        .collect();
      let expected: Vec<bool> = list(&member["verification_results"])
        .iter()
        .map(|result| result.as_bool().unwrap())
        .collect();
      assert_eq!((vvecs.len(), shares.len()), (expected.len(), expected.len()));

      let items: Vec<(&[PublicKey], &SecretKey)> = vvecs.iter().map(Vec::as_slice).zip(&shares).collect();
      let verified = PublicKey::verify_batch_shares(&id, &items, &mut RngSeeded(7)).unwrap();
      let verified: Vec<bool> = verified.iter().map(Result::is_ok).collect();
      assert_eq!(verified, expected, "member {index}");
    }
  }

  /// Shares for `id` of five polynomials with three coefficients each.
  fn deal(id: &BlsShareId) -> Deal {
    let sks = secret_keys(15);
    let polynomials = sks.chunks(3);
    let lift = |sk: &SecretKey| BlsScIetf::pk_to_g1(&sk.public_key().0).unwrap();
    Deal {
      vvecs: polynomials.clone().map(|sks| sks.iter().map(lift).collect()).collect(),
      shares: polynomials
        .map(|sks| SecretKey::derive_share(&sks.iter().collect::<Vec<_>>(), id).unwrap())
        .collect(),
    }
  }
}
