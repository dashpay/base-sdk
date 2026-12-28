//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Operations over any `BlsCurve`.

use super::{BlsCurve, BlsError, BlsShareId};
use crate::prelude::*;
use crate::sealed::Sealed;

use rand_core::TryCryptoRng;

use core::fmt::Debug;
use core::hash::Hash;

/// A public key type, which names the operations of its curve and scheme.
///
/// Bytes that decode are `canonical` when they encode back to themselves.
pub trait BlsKey: Sealed + Clone + Copy + Debug + Eq + Hash + 'static {
  /// Curve that the key is on.
  type Curve: BlsCurve;

  /// Secret key of the curve.
  type SecretKey;

  /// Signature of the curve.
  type Signature: Clone + Copy + Debug + Eq + Hash + 'static;

  /// Order of the group, the least scalar that is not reduced.
  const ORDER: <Self::Curve as BlsCurve>::Scalar;

  /// Decodes a public key.
  ///
  /// # Errors
  ///
  /// Returns `InvalidPublicKey` when the bytes hold no key.
  fn decode_pk(bytes: &<Self::Curve as BlsCurve>::PkBytes) -> Result<Self, BlsError>;

  /// Encodes the public key.
  fn encode_pk(&self) -> <Self::Curve as BlsCurve>::PkBytes;

  /// Whether the bytes are canonical or null.
  fn is_pk_canonical(bytes: &<Self::Curve as BlsCurve>::PkBytes) -> bool;

  /// Decodes a signature.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` when the bytes hold no signature.
  fn decode_sig(bytes: &<Self::Curve as BlsCurve>::SigBytes) -> Result<Self::Signature, BlsError>;

  /// Encodes a signature.
  fn encode_sig(sig: &Self::Signature) -> <Self::Curve as BlsCurve>::SigBytes;

  /// Whether the bytes are canonical or null.
  fn is_sig_canonical(bytes: &<Self::Curve as BlsCurve>::SigBytes) -> bool;

  /// Decodes a secret key.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` for zero and for a scalar that is not reduced.
  fn decode_sk(bytes: &<Self::Curve as BlsCurve>::SkBytes) -> Result<Self::SecretKey, BlsError>;

  /// The public key of a secret key.
  fn from_sk(sk: &Self::SecretKey) -> Self;

  /// Verifies a signature over a 32-byte hashed message.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` on mismatch.
  fn verify(&self, digest: &[u8; 32], sig: &Self::Signature) -> Result<(), BlsError>;

  /// Verifies each item of a key, a 32-byte hashed message and its signature
  /// in one batch.
  ///
  /// The output of `rng` must be unpredictable to whoever made the items, as a
  /// maker who knows the weights of a batch can have it accept failing items.
  ///
  /// # Errors
  ///
  /// Returns the failure of `rng`.
  fn verify_digests<R: TryCryptoRng + ?Sized>(
    items: &[(&Self, &[u8; 32], &Self::Signature)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), BlsError>>, R::Error>;

  /// Verifies a proof of possession of this key.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` on mismatch.
  fn verify_pop(&self, pop: &Self::Signature) -> Result<(), BlsError>;

  /// Adds public keys up.
  ///
  /// The sum admits rogue keys, so each key needs a proof of possession.
  ///
  /// # Errors
  ///
  /// Returns `EmptyAggregation` when no keys are given, or `InvalidPublicKey`
  /// when a key or the sum is no key.
  fn sum(keys: &[&Self]) -> Result<Self, BlsError>;

  /// Aggregates the signatures that `pks` made over one message.
  ///
  /// BLS12-381 weighs each signature, which defeats rogue keys. BLS24-509 adds
  /// them up, so verify the proof of possession of each key first.
  ///
  /// # Errors
  ///
  /// Returns `CountMismatch` when the signature and key counts differ,
  /// `EmptyAggregation` when nothing is given, or `InvalidSignature` when the
  /// result is no signature.
  fn aggregate_sigs(sigs: &[&Self::Signature], pks: &[&Self]) -> Result<Self::Signature, BlsError>;

  /// Verifies what [`Self::aggregate_sigs`] returns over a 32-byte hashed
  /// message. On BLS24-509, verify the proof of possession of each key first.
  ///
  /// # Errors
  ///
  /// Returns `EmptyAggregation` when no keys are given, `InvalidPublicKey` when
  /// the weighted sum of BLS12-381 is no key, or `VerifyFailed` on mismatch.
  fn verify_aggregate(sig: &Self::Signature, digest: &[u8; 32], pks: &[&Self]) -> Result<(), BlsError>;

  /// The public key share of `id` under the master public keys of a dealer.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientCoefficients` for fewer than two master keys,
  /// `ZeroScalar` on an id that is zero in the scalar field, or
  /// `InvalidPublicKey` when a master key or the share is no key.
  fn share_of(master_pks: &[&Self], id: &BlsShareId) -> Result<Self, BlsError>;

  /// Verifies secret key shares made for `id` in one batch, each against the
  /// master public keys of its dealer.
  ///
  /// The output of `rng` must be unpredictable to the dealers.
  ///
  /// # Errors
  ///
  /// Returns `ZeroScalar` on an id that is zero in the scalar field, or
  /// `EntropyUnavailable` when `rng` fails.
  fn verify_shares<R: TryCryptoRng + ?Sized>(
    id: &BlsShareId,
    items: &[(&[Self], &Self::SecretKey)],
    rng: &mut R,
  ) -> Result<Vec<Result<(), BlsError>>, BlsError>;

  /// Recovers a signature from a threshold of signature shares.
  ///
  /// Fewer shares than the threshold recover a wrong signature without an
  /// error, so verify the result.
  ///
  /// # Errors
  ///
  /// Returns `InsufficientShares` for fewer than two shares, `ZeroScalar` or
  /// `DuplicateShareId` on bad ids, or `InvalidSignature` when a share or the
  /// result is no signature.
  fn recover_sig(shares: &[(BlsShareId, Self::Signature)]) -> Result<Self::Signature, BlsError>;
}

/// The number that `hex` spells after its `0x` prefix, in `N` bytes.
pub(crate) const fn scalar_from_hex<const N: usize>(hex: &str) -> [u8; N] {
  let hex = hex.as_bytes();
  assert!(matches!(hex, [b'0', b'x', ..]), "no 0x prefix");
  let mut out = [0; N];
  let mut i = 0;
  while i < hex.len() - 2 {
    let c = hex[hex.len() - 1 - i];
    let digit = if c.is_ascii_digit() {
      c - b'0'
    } else {
      assert!(matches!(c, b'a'..=b'f'), "not a lowercase hex digit");
      c - b'a' + 10
    };
    if i < 2 * N {
      out[N - 1 - i / 2] |= digit << (4 * (i % 2));
    } else {
      assert!(digit == 0, "number does not fit");
    }
    i += 1;
  }
  out
}

/// Implements [`BlsKey`] for a public key over the methods of its curve.
macro_rules! impl_key {
  (
    $pk:ty, $sk:ty, $sig:ty, $share:ident, $curve:ident, $order:expr,
    |$sigs:ident, $pks:ident| $aggregate:expr, $verify_aggregate:ident,
    is_canonical $($scheme:tt)*
  ) => {
    impl $crate::sealed::Sealed for $pk {}

    impl $crate::bls::BlsKey for $pk {
      type Curve = $crate::bls::$curve;
      type SecretKey = $sk;
      type Signature = $sig;

      const ORDER: <$crate::bls::$curve as $crate::bls::BlsCurve>::Scalar = $crate::bls::scalar_from_hex($order);

      delegate::delegate! {
        to Self {
          #[call(try_from)]
          fn decode_pk(bytes: &<Self::Curve as $crate::bls::BlsCurve>::PkBytes) -> Result<Self, $crate::bls::BlsError>;
          #[call(aggregate)]
          fn sum(keys: &[&Self]) -> Result<Self, $crate::bls::BlsError>;
          #[call(derive_share)]
          fn share_of(master_pks: &[&Self], id: &$crate::bls::BlsShareId) -> Result<Self, $crate::bls::BlsError>;
          #[call(verify_batch_shares)]
          fn verify_shares<R: $crate::__deps::rand_core::TryCryptoRng + ?Sized>(
            id: &$crate::bls::BlsShareId,
            items: &[(&[Self], &$sk)],
            rng: &mut R,
          ) -> Result<$crate::prelude::Vec<Result<(), $crate::bls::BlsError>>, $crate::bls::BlsError>;
        }
        to self {
          #[call(into)]
          fn encode_pk(&self) -> <Self::Curve as $crate::bls::BlsCurve>::PkBytes;
          #[call(verify_digest)]
          fn verify(&self, digest: &[u8; 32], sig: &$sig) -> Result<(), $crate::bls::BlsError>;
          #[call(verify_possession)]
          fn verify_pop(&self, pop: &$sig) -> Result<(), $crate::bls::BlsError>;
        }
        to Self::SecretKey {
          #[call(public_key)]
          fn from_sk(sk: &$sk) -> Self;
        }
        to Self::Signature {
          #[call(try_from)]
          fn decode_sig(bytes: &<Self::Curve as $crate::bls::BlsCurve>::SigBytes) -> Result<$sig, $crate::bls::BlsError>;
          #[call(verify_batch_digests)]
          fn verify_digests<R: $crate::__deps::rand_core::TryCryptoRng + ?Sized>(
            items: &[(&Self, &[u8; 32], &$sig)],
            rng: &mut R,
          ) -> Result<$crate::prelude::Vec<Result<(), $crate::bls::BlsError>>, R::Error>;
          #[call($verify_aggregate)]
          fn verify_aggregate(sig: &$sig, digest: &[u8; 32], pks: &[&Self]) -> Result<(), $crate::bls::BlsError>;
        }
        to <Self::Curve as $crate::bls::BlsCurve>::SigBytes {
          #[call(from)]
          fn encode_sig(sig: &$sig) -> <Self::Curve as $crate::bls::BlsCurve>::SigBytes;
        }
      }

      fn decode_sk(bytes: &<Self::Curve as $crate::bls::BlsCurve>::SkBytes) -> Result<$sk, $crate::bls::BlsError> {
        <$sk>::from_bytes(bytes.as_bytes())
      }

      fn is_pk_canonical(bytes: &<Self::Curve as $crate::bls::BlsCurve>::PkBytes) -> bool {
        bytes.is_canonical$($scheme)*()
      }

      fn is_sig_canonical(bytes: &<Self::Curve as $crate::bls::BlsCurve>::SigBytes) -> bool {
        bytes.is_canonical$($scheme)*()
      }

      fn aggregate_sigs($sigs: &[&$sig], $pks: &[&Self]) -> Result<$sig, $crate::bls::BlsError> {
        $aggregate
      }

      fn recover_sig(shares: &[($crate::bls::BlsShareId, $sig)]) -> Result<$sig, $crate::bls::BlsError> {
        let shares = shares.iter().map(|(id, sig)| $share::new(*id, *sig));
        let shares = shares.collect::<$crate::prelude::Vec<_>>();
        <$sig>::recover_shares(&shares.iter().collect::<$crate::prelude::Vec<_>>())
      }
    }
  };
}

pub(crate) use impl_key;

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  #[cfg(feature = "bls24")]
  use crate::bls24::{Bls24PublicKey, Bls24SecretKey};
  use crate::tests::bls::{make_id, sequential_ids, test_ikm};
  #[cfg(feature = "bls12")]
  use crate::{
    bls::BlsScIetf,
    bls12::{Bls12PublicKey, Bls12SecretKey, Bls12Signature},
  };

  use dash_dev::rng::RngSeeded;
  use rstest::rstest;

  type BlsKeyScalar<K> = <<K as BlsKey>::Curve as BlsCurve>::Scalar;

  const DIGEST: [u8; 32] = [7; 32];

  /// What two signers of one curve and scheme make over [`DIGEST`].
  struct BlsKeyFixture<K: BlsKey> {
    pks: [K; 2],
    sigs: [K::Signature; 2],
    pops: [K::Signature; 2],
    /// Signature shares of the first signer, two of which recover its own.
    shares: Vec<(BlsShareId, K::Signature)>,
  }

  macro_rules! fixture {
    ($sk:ty) => {{
      let sks = [0, 1].map(|i| <$sk>::from_ikm(&test_ikm(i)).unwrap());
      let shares = sks[0].split(2, &sequential_ids(3), &mut RngSeeded(1)).unwrap();
      BlsKeyFixture {
        pks: sks.each_ref().map(<$sk>::public_key),
        sigs: sks.each_ref().map(|sk| sk.sign_digest(&DIGEST)),
        pops: sks.each_ref().map(<$sk>::prove_possession),
        shares: shares
          .iter()
          .map(|share| (*share.id(), *share.sign_digest(&DIGEST).signature()))
          .collect(),
      }
    }};
  }

  /// A number without its prefix would lose its two leading digits.
  #[test]
  #[should_panic(expected = "no 0x prefix")]
  fn hex_without_its_prefix_is_refused() {
    assert_eq!(scalar_from_hex::<2>("0x1ff"), [0x01, 0xff]);
    let _: [u8; 2] = scalar_from_hex("01ff");
  }

  /// The order is the least scalar that is refused, so one less is a key.
  fn assert_order<K: BlsKey>() {
    assert_eq!(K::decode_sk(&K::ORDER.into()).err(), Some(BlsError::InvalidSecretKey));
    let mut largest = K::ORDER.as_ref().to_vec();
    *largest.last_mut().unwrap() -= 1;
    let largest = BlsKeyScalar::<K>::try_from(&largest).ok().unwrap();
    assert!(K::decode_sk(&largest.into()).is_ok());
  }

  /// The keys of the scalars one and minus one cancel, and their sum is no key.
  fn assert_sum<K: BlsKey>() {
    let mut one = vec![0; K::ORDER.as_ref().len()];
    *one.last_mut().unwrap() = 1;
    let mut minus_one = K::ORDER.as_ref().to_vec();
    *minus_one.last_mut().unwrap() -= 1;
    let [one, minus_one] = [one, minus_one].map(|scalar| {
      let scalar = BlsKeyScalar::<K>::try_from(&scalar).ok().unwrap();
      K::from_sk(&K::decode_sk(&scalar.into()).ok().unwrap())
    });
    assert_eq!(K::sum(&[&one, &minus_one]), Err(BlsError::InvalidPublicKey));
    assert_eq!(K::sum(&[&one, &minus_one, &one]), Ok(one));
  }

  /// Bytes read back to the values they came from, and null bytes are
  /// canonical but hold nothing.
  fn assert_bytes<K: BlsKey>(made: &BlsKeyFixture<K>) {
    let (pk, sig) = (made.pks[0].encode_pk(), K::encode_sig(&made.sigs[0]));
    assert_eq!(K::decode_pk(&pk), Ok(made.pks[0]));
    assert_eq!(K::decode_sig(&sig), Ok(made.sigs[0]));
    assert!(K::is_pk_canonical(&pk) && K::is_sig_canonical(&sig));

    let (pk, sig) = (Default::default(), Default::default());
    assert!(K::is_pk_canonical(&pk) && K::is_sig_canonical(&sig));
    assert_eq!(K::decode_pk(&pk), Err(BlsError::InvalidPublicKey));
    assert_eq!(K::decode_sig(&sig), Err(BlsError::InvalidSignature));
  }

  fn assert_shares<K: BlsKey>(made: &BlsKeyFixture<K>) {
    let [first, second] = &made.pks;
    assert_eq!(first.verify(&DIGEST, &made.sigs[0]), Ok(()));
    assert_eq!(second.verify(&DIGEST, &made.sigs[0]), Err(BlsError::VerifyFailed));
    assert_eq!(K::recover_sig(&made.shares[1..]), Ok(made.sigs[0]));
    // A line at the id one is the sum of its two coefficients.
    assert_eq!(K::share_of(&[first, second], &make_id(1)), K::sum(&[first, second]));
  }

  /// A proof holds for its own key alone, and a signature is no proof.
  fn assert_pop<K: BlsKey>(made: &BlsKeyFixture<K>) {
    let [first, second] = &made.pks;
    assert_eq!(first.verify_pop(&made.pops[0]), Ok(()));
    for not_pop in [&made.pops[1], &made.sigs[0]] {
      assert_eq!(first.verify_pop(not_pop), Err(BlsError::VerifyFailed));
    }
    assert_eq!(second.verify_pop(&made.pops[1]), Ok(()));
  }

  /// Each of the signatures and keys counts toward the aggregate.
  fn assert_aggregate<K: BlsKey>(made: &BlsKeyFixture<K>) {
    let (pks, sigs) = (made.pks.each_ref(), made.sigs.each_ref());
    let sig = K::aggregate_sigs(&sigs, &pks).unwrap();
    assert_eq!(K::verify_aggregate(&sig, &DIGEST, &pks), Ok(()));
    assert_eq!(
      K::verify_aggregate(&sig, &DIGEST, &pks[..1]),
      Err(BlsError::VerifyFailed)
    );
    assert_eq!(K::aggregate_sigs(&sigs[..1], &pks), Err(BlsError::CountMismatch));
  }

  #[cfg(feature = "bls12")]
  #[rstest]
  fn bls12_keys() {
    let made = fixture!(Bls12SecretKey<BlsScIetf>);
    assert_order::<Bls12PublicKey<BlsScIetf>>();
    assert_sum::<Bls12PublicKey<BlsScIetf>>();
    assert_bytes(&made);
    assert_pop(&made);
    assert_shares(&made);
    assert_aggregate(&made);
  }

  /// A plain sum of signatures is refused, as it admits rogue keys.
  #[cfg(feature = "bls12")]
  #[rstest]
  fn bls12_aggregates_are_weighed() {
    let made = fixture!(Bls12SecretKey<BlsScIetf>);
    let (pks, sigs) = (made.pks.each_ref(), made.sigs.each_ref());
    let plain = Bls12Signature::aggregate(&sigs).unwrap();
    assert_eq!(plain.fast_verify_aggregates_digest(&DIGEST, &pks), Ok(()));
    let res = Bls12PublicKey::verify_aggregate(&plain, &DIGEST, &pks);
    assert_eq!(res, Err(BlsError::VerifyFailed));
  }

  #[cfg(feature = "bls24")]
  #[rstest]
  fn bls24_keys() {
    let made = fixture!(Bls24SecretKey);
    assert_order::<Bls24PublicKey>();
    assert_sum::<Bls24PublicKey>();
    assert_bytes(&made);
    assert_pop(&made);
    assert_shares(&made);
    assert_aggregate(&made);
  }
}
