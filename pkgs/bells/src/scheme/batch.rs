//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Batch verification of signatures over the curves of this crate.

use super::{PublicKey, Signature};
use crate::encoding::encode_uncompressed_vartime;
use crate::error::Error;
use crate::group::{G1, G2};
use crate::params::Bls24Params;
use crate::prelude::*;
use crate::util::batch::{self, PairingScheme};
use crate::util::MultiScalarMul;

use rand_core::TryCryptoRng;

use core::marker::PhantomData;

/// The basic scheme over a curve, as batches check it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Basic<P>(PhantomData<P>);

impl<P: Bls24Params> PairingScheme for Basic<P>
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  type Key = G2<P>;
  type Sig = G1<P>;

  fn key_bytes(key: &G2<P>) -> Vec<u8> {
    let [x, y] = encode_uncompressed_vartime(&key.0);
    [x.as_ref(), y.as_ref()].concat()
  }

  fn hash(message: &[u8]) -> G1<P> {
    P::hash_to_g1(message, P::SIG_DST)
  }

  fn holds(sig: &G1<P>, pairs: &[(G1<P>, G2<P>)]) -> bool {
    let mut all = Vec::with_capacity(pairs.len() + 1);
    all.push((*sig, -G2::base_point()));
    all.extend_from_slice(pairs);
    P::pairing_product_is_one(&[], &all)
  }
}

impl<P: Bls24Params> Signature<P> {
  /// Verify of each item of a key, a message and its signature, with one
  /// pairing check for all. Returns the result of Verify of each item.
  ///
  /// An item takes a weight of 128 bits of `rng` on its signature and on its
  /// hashed message or its key, so a batch that holds a failing item passes
  /// with a chance of `2^-128`. A batch that fails is halved to find its
  /// failures, and each failure is that of Verify of its item.
  ///
  /// The output of `rng` must be unpredictable to whoever made the items.
  ///
  /// # Errors
  ///
  /// Returns the failure of `rng`.
  pub fn verify_batch<R: TryCryptoRng + ?Sized>(
    items: &[(&PublicKey<P>, &[u8], &Self)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), Error>>, R::Error>
  where
    G1<P>: MultiScalarMul<Scalar = P::Fr>,
    G2<P>: MultiScalarMul<Scalar = P::Fr>,
  {
    let mut results: Vec<Result<(), Error>> = items.iter().map(|(pk, ..)| pk.validate()).collect();
    let valid = items.iter().zip(&results).filter(|(_, result)| result.is_ok());
    let points: Vec<(G2<P>, &[u8], G1<P>)> = valid.map(|((pk, message, sig), _)| (pk.0, *message, sig.0)).collect();
    let verified = batch::verify_sigs::<Basic<P>, R>(&points, rng)?;
    for (result, holds) in results.iter_mut().filter(|result| result.is_ok()).zip(verified) {
      if !holds {
        *result = Err(Error::VerifyFailed);
      }
    }
    Ok(results)
  }
}

#[cfg(all(test, feature = "p509"))]
mod tests {
  use super::*;
  use crate::scheme::SecretKey;
  use crate::tests::{key, per_curve};

  use dash_dev::rng::RngSeeded;

  use core::cell::RefCell;

  /// A batch gives each item the result of Verify, with or without items
  /// that fail, and weighs the signatures apart.
  fn assert_batches<P: Bls24Params>()
  where
    G1<P>: MultiScalarMul<Scalar = P::Fr>,
    G2<P>: MultiScalarMul<Scalar = P::Fr>,
  {
    let mut rng = RngSeeded(11);
    let sks: Vec<SecretKey<P>> = (1..=4).map(key::<P>).collect();
    let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
    let messages: [&[u8]; 4] = [b"a", b"b", b"a", b""];
    let sigs: Vec<Signature<P>> = sks.iter().zip(messages).map(|(sk, m)| sk.sign(m)).collect();
    let items = |sigs: &[Signature<P>], pks: &[PublicKey<P>]| -> Vec<Result<(), Error>> {
      let items: Vec<_> = (0..4).map(|i| (&pks[i], messages[i], &sigs[i])).collect();
      Signature::verify_batch(&items, &mut RngSeeded(12)).unwrap()
    };
    assert_eq!(items(&sigs, &pks), [Ok(()); 4]);
    assert_eq!(Signature::<P>::verify_batch(&[], &mut rng), Ok(vec![]));
    assert_eq!(
      Signature::verify_batch(&[(&pks[0], messages[0], &sigs[0])], &mut rng),
      Ok(vec![Ok(())])
    );

    // The sum of the signatures stays, so a batch without weights passes.
    let shift = sigs[3].0;
    let mut shifted = sigs.clone();
    shifted[0] = Signature(sigs[0].0 + shift);
    shifted[1] = Signature(sigs[1].0 - shift);
    let failed = Err(Error::VerifyFailed);
    assert_eq!(items(&shifted, &pks), [failed, failed, Ok(()), Ok(())]);

    let mut keys = pks.clone();
    keys[2] = PublicKey(G2::infinity());
    keys[3] = pks[0];
    assert_eq!(
      items(&sigs, &keys),
      [Ok(()), Ok(()), Err(Error::PointAtInfinity), failed]
    );
  }

  per_curve!(batches, assert_batches);

  /// A batch sums over the items of one key or of one message, and halves
  /// find the items that fail in either shape.
  fn assert_batch_groups<P: Bls24Params>()
  where
    G1<P>: MultiScalarMul<Scalar = P::Fr>,
    G2<P>: MultiScalarMul<Scalar = P::Fr>,
  {
    let sks: Vec<SecretKey<P>> = (1..=3).map(key::<P>).collect();
    let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
    let messages: Vec<[u8; 1]> = (0..9).map(|byte| [byte]).collect();
    // Nine items of three keys and nine messages, then of nine uses of three
    // keys and one message.
    for one_message in [false, true] {
      let signed: Vec<(usize, &[u8])> = (0..9)
        .map(|item| (item % 3, messages[if one_message { 0 } else { item }].as_slice()))
        .collect();
      let sigs: Vec<Signature<P>> = signed.iter().map(|(signer, m)| sks[*signer].sign(m)).collect();
      for failing in [vec![], vec![5], vec![0, 1], vec![2, 7], (0..9).collect()] {
        let mut altered = sigs.clone();
        for index in &failing {
          altered[*index] = sks[signed[*index].0].sign(b"another");
        }
        let items: Vec<_> = (0..9).map(|i| (&pks[signed[i].0], signed[i].1, &altered[i])).collect();
        let expected: Vec<Result<(), Error>> = (0..9)
          .map(|index| {
            if failing.contains(&index) {
              Err(Error::VerifyFailed)
            } else {
              Ok(())
            }
          })
          .collect();
        assert_eq!(
          Signature::verify_batch(&items, &mut RngSeeded(13)).unwrap(),
          expected,
          "{failing:?}"
        );
      }
    }
  }

  per_curve!(batch_groups, assert_batch_groups);

  /// Batches whose items share keys and messages give each item the result of
  /// Verify, for failures that cancel apart from their weights, repeated
  /// items and keys at infinity.
  fn assert_grouped_batches<P: Bls24Params>()
  where
    G1<P>: MultiScalarMul<Scalar = P::Fr>,
    G2<P>: MultiScalarMul<Scalar = P::Fr>,
  {
    let sks: Vec<SecretKey<P>> = (1..=7).map(key::<P>).collect();
    let mut pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
    // Keys of one item each over one message, and keys over many messages.
    let layout: [(usize, &[u8]); 12] = [
      (0, b"a"),
      (0, b"b"),
      (0, b"c"),
      (0, b"d"),
      (1, b"e"),
      (1, b"e"),
      (2, b"m"),
      (3, b"m"),
      (4, b"m"),
      (5, b"m"),
      (6, b"f"),
      (0, b"m"),
    ];
    let sign = |(key, message): &(usize, &[u8])| sks[*key].sign(message);
    let sigs: Vec<Signature<P>> = layout.iter().map(sign).collect();
    let shift = sks[6].sign(b"z").0;
    let shifted = |sigs: &mut [Signature<P>], a: usize, b: usize| {
      sigs[a] = Signature(sigs[a].0 + shift);
      sigs[b] = Signature(sigs[b].0 - shift);
    };
    let mut cases = vec![sigs.clone()];
    for (a, b) in [(0, 1), (6, 7), (3, 8), (4, 5)] {
      let mut case = sigs.clone();
      shifted(&mut case, a, b);
      cases.push(case);
    }
    let mut forged = sigs.clone();
    forged[8] = sks[4].sign(b"n");
    forged[4] = sks[0].sign(b"e");
    forged[5] = forged[4];
    forged[10] = Signature(G1::infinity());
    cases.push(forged);
    let mut all = sigs.clone();
    all.iter_mut().for_each(|sig| *sig = Signature(-sig.0));
    cases.push(all);
    let mut rng = RngSeeded(13);
    for round in 0..2 {
      if round == 1 {
        pks[3] = PublicKey(G2::infinity());
      }
      for case in &cases {
        let items: Vec<_> = layout
          .iter()
          .zip(case)
          .map(|((key, message), sig)| (&pks[*key], *message, sig))
          .collect();
        let alone: Vec<_> = items.iter().map(|(pk, message, sig)| pk.verify(message, sig)).collect();
        assert_eq!(Signature::verify_batch(&items, &mut rng).unwrap(), alone, "{round}");
      }
    }
  }

  per_curve!(grouped_batches, assert_grouped_batches);

  std::thread_local! {
    /// Number of pairs in each pairing check of the test.
    static CHECKS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
  }

  /// [`Basic`] with its pairing checks counted.
  #[derive(Clone, Debug, Eq, Hash, PartialEq)]
  struct Counted<P>(PhantomData<P>);

  impl<P: Bls24Params> PairingScheme for Counted<P>
  where
    G1<P>: MultiScalarMul<Scalar = P::Fr>,
    G2<P>: MultiScalarMul<Scalar = P::Fr>,
  {
    type Key = G2<P>;
    type Sig = G1<P>;

    fn key_bytes(key: &G2<P>) -> Vec<u8> {
      Basic::<P>::key_bytes(key)
    }

    fn hash(message: &[u8]) -> G1<P> {
      Basic::<P>::hash(message)
    }

    fn holds(sig: &G1<P>, pairs: &[(G1<P>, G2<P>)]) -> bool {
      CHECKS.with_borrow_mut(|checks| checks.push(pairs.len()));
      Basic::<P>::holds(sig, pairs)
    }
  }

  /// An honest batch takes one check, with a pair for the key of many items,
  /// for the message of many keys and for the item that shares neither.
  fn assert_one_check<P: Bls24Params>()
  where
    G1<P>: MultiScalarMul<Scalar = P::Fr>,
    G2<P>: MultiScalarMul<Scalar = P::Fr>,
  {
    let layout: [(u8, &[u8]); 6] = [(1, b"a"), (2, b"m"), (1, b"b"), (3, b"m"), (4, b"c"), (1, b"m")];
    let items: Vec<(G2<P>, &[u8], G1<P>)> = layout
      .iter()
      .map(|(signer, message)| {
        let sk = key::<P>(*signer);
        (sk.public_key().0, *message, sk.sign(message).0)
      })
      .collect();
    CHECKS.take();
    let verified = batch::verify_sigs::<Counted<P>, _>(&items, &mut RngSeeded(5));
    assert_eq!((verified, CHECKS.take()), (Ok(vec![true; 6]), vec![3]));
  }

  per_curve!(one_check, assert_one_check);

  /// Signatures that only pass under the weights of other items fail, as do
  /// signatures handed in under the negated key.
  fn assert_forgeries<P: Bls24Params>()
  where
    G1<P>: MultiScalarMul<Scalar = P::Fr>,
    G2<P>: MultiScalarMul<Scalar = P::Fr>,
  {
    let sks: Vec<SecretKey<P>> = (1..=4).map(key::<P>).collect();
    let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
    let messages: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
    let both = |a: (usize, usize), b: (usize, usize)| {
      Signature::<P>(sks[a.0].sign(messages[a.1]).0 + sks[b.0].sign(messages[b.1]).0)
    };
    let infinity = Signature::<P>(G1::infinity());
    let failed = Err(Error::VerifyFailed);

    // Two keys of two items, where the first carries what the second owes.
    let forged = [both((0, 0), (1, 2)), both((0, 1), (1, 3))];
    let by_key = [
      (&pks[0], messages[0], &forged[0]),
      (&pks[0], messages[1], &forged[1]),
      (&pks[1], messages[2], &infinity),
      (&pks[1], messages[3], &infinity),
    ];
    // Two lone items carry what two keys owe over one message.
    let forged = [both((0, 0), (2, 3)), both((1, 1), (3, 3))];
    let by_message = [
      (&pks[0], messages[0], &forged[0]),
      (&pks[1], messages[1], &forged[1]),
      (&pks[2], messages[3], &infinity),
      (&pks[3], messages[3], &infinity),
    ];
    for items in [by_key, by_message] {
      assert_eq!(Signature::verify_batch(&items, &mut RngSeeded(3)), Ok(vec![failed; 4]));
    }

    let negated = PublicKey::<P>(-pks[0].0);
    let sigs = [sks[0].sign(messages[0]), sks[0].sign(messages[1])];
    let items = [(&pks[0], messages[0], &sigs[0]), (&negated, messages[1], &sigs[1])];
    assert_eq!(
      Signature::verify_batch(&items, &mut RngSeeded(3)),
      Ok(vec![Ok(()), failed])
    );
  }

  per_curve!(forgeries, assert_forgeries);
}
