//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Blind signatures over any `BlsCurve`.

use super::{wiped, BlsCurve, BlsError};

use ff::Field;
use rand_core::TryCryptoRng;
use zeroize::{Zeroize, Zeroizing};

use core::fmt;

/// A public key whose curve signs blinded messages.
///
/// A blinded message is `H(pk || msg) * r` for a factor `r` of the user, the
/// signer answers it times its secret `k`, and the user divides the answer by
/// `r`. The result `H(pk || msg) * k` holds for `pk` and the tag of `H` alone.
///
/// The key in the hash is load-bearing. Over the message alone, a signature
/// under `q * pk` divided by `q` is one under `pk`. A signer that claims
/// `q * pk` then spends against `pk` what `pk` signed for its own users.
///
/// # References
///
/// - Section 3.2, "Message augmentation", which signs the encoded key before the message, draft-irtf-cfrg-bls-signature-07 <https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/>
/// - Section 5.2 and Figure 2, the theft by a signer that claims a multiple of an honest key and divides out the multiple, "Blind Spots in Blind Signatures: A Security Analysis of Keyset-Claim Attacks in Deployed Chaumian Ecash", IACR ePrint 2026/2174 <https://eprint.iacr.org/2026/2174>
/// - Section 5 and Figure 3, tBlindBLS-1 with one issuer, "Stronger Security for Threshold Blind Signatures", IACR ePrint 2025/353 <https://eprint.iacr.org/2025/353>
pub trait BlsBlind: ops::BlsBlindOps {}

impl<K: ops::BlsBlindOps> BlsBlind for K {}

pub(crate) mod ops {
  use super::super::{BlsCurve, BlsError, BlsKey};

  use ff::PrimeField;
  use group::Group;
  use rand_core::TryCryptoRng;
  use zeroize::{Zeroize, Zeroizing};

  /// The curve operations behind [`BlsBlind`](super::BlsBlind).
  pub trait BlsBlindOps: BlsKey {
    /// A point of the group of signatures.
    type Point: Group<Scalar = Self::Factor>;

    /// A scalar of the group of signatures.
    type Factor: PrimeField + Zeroize;

    /// `hash_to_curve` of the encoded key and `msg` into the group of
    /// signatures under `dst`.
    fn hash_to_point(&self, dst: &[u8], msg: &[u8]) -> Self::Point;

    /// The point of a signature.
    ///
    /// # Errors
    ///
    /// Returns `InvalidSignature` for a point off the curve, for the point at
    /// infinity and for a point outside the prime-order subgroup.
    fn to_point(sig: &Self::Signature) -> Result<Self::Point, BlsError>;

    /// The signature of a point.
    ///
    /// # Errors
    ///
    /// Returns `InvalidSignature` for the point at infinity and for a point
    /// outside the prime-order subgroup.
    fn from_point(point: Self::Point) -> Result<Self::Signature, BlsError>;

    /// The scalar of a secret key.
    ///
    /// # Errors
    ///
    /// Returns `InvalidSecretKey` for a key of zero.
    fn secret_factor(sk: &Self::SecretKey) -> Result<Zeroizing<Self::Factor>, BlsError>;

    /// The big-endian bytes of a scalar.
    fn factor_to_bytes(factor: &Self::Factor) -> Zeroizing<<Self::Curve as BlsCurve>::Scalar>;

    /// Draws a secret key.
    ///
    /// # Errors
    ///
    /// Returns the failure of `rng`.
    fn generate_sk<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self::SecretKey, R::Error>;

    /// Verifies a signature over the encoded key and `msg` under `dst`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidPublicKey` for a key at infinity, and `VerifyFailed` on
    /// mismatch.
    fn verify_blind(&self, dst: &[u8], msg: &[u8], sig: &Self::Signature) -> Result<(), BlsError>;

    /// Overwrites the stack that the secret products of the curve use.
    fn wipe_stack();
  }
}

/// A key that signs blinded messages.
///
/// It multiplies any point of the group by its secret, so it serves one tag
/// and one period alone. A key is drawn for this role and kept apart from the
/// keys of every other role.
///
/// # References
///
/// - Theorem 1, one-more unforgeability of tBlindBLS-1 under T-BOMDH in the random oracle model for every type of pairing, which for one issuer is BOMDH (Definition 9), "Stronger Security for Threshold Blind Signatures", IACR ePrint 2025/353 <https://eprint.iacr.org/2025/353>
/// - Lemma 9, under which OMUF-0, OMUF-1 and OMUF-SB are equivalent for one issuer, as OMUF-2 and OMUF-3 are, "Stronger Security for Threshold Blind Signatures", IACR ePrint 2025/353 <https://eprint.iacr.org/2025/353>
pub struct BlsBlindSk<K: BlsBlind> {
  sk: K::SecretKey,
  pk: K,
}

impl<K: BlsBlind> BlsBlindSk<K> {
  /// Draws a key.
  ///
  /// # Errors
  ///
  /// Returns the failure of `rng`.
  pub fn generate<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
    K::generate_sk(rng).map(Self::from_sk)
  }

  /// Wraps a secret key, which signs nothing else from then on.
  pub(crate) fn from_sk(sk: K::SecretKey) -> Self {
    let pk = K::from_sk(&sk);
    Self { sk, pk }
  }

  /// Reads a key that [`Self::to_bytes`] wrote, to sign on for its tag and
  /// period.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` for zero and for a number not below the order
  /// of the group.
  pub fn from_bytes(bytes: &<K::Curve as BlsCurve>::Scalar) -> Result<Self, BlsError> {
    wiped(K::wipe_stack, || K::decode_sk(bytes).map(Self::from_sk))
  }

  /// Writes the scalar of the key, wiped when the returned value drops.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` for a key of zero.
  pub fn to_bytes(&self) -> Result<Zeroizing<<K::Curve as BlsCurve>::Scalar>, BlsError> {
    wiped(K::wipe_stack, || {
      K::secret_factor(&self.sk).map(|k| K::factor_to_bytes(&k))
    })
  }

  /// The public key.
  pub fn public_key(&self) -> K {
    self.pk
  }

  /// Signs a blinded message, in constant time.
  ///
  /// The point is checked before the secret multiplies it. Whether a product
  /// of a point of small order stays in the subgroup tells of the secret.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` for a point outside the prime-order subgroup,
  /// and `InvalidSecretKey` for a key of zero.
  pub fn sign(&self, msg: &BlsBlindedMsg<K>) -> Result<BlsBlindedSig<K>, BlsError> {
    wiped(K::wipe_stack, || {
      let point = K::to_point(&msg.0)?;
      let k = K::secret_factor(&self.sk)?;
      let k: &K::Factor = &k;
      K::from_point(point * k).map(BlsBlindedSig)
    })
  }
}

impl<K: BlsBlind> fmt::Debug for BlsBlindSk<K> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("BlsBlindSk")
      .field("pk", &self.pk)
      .finish_non_exhaustive()
  }
}

/// The secret factor that hides one message from the signer.
///
/// It is uniform and non-zero, so a blinded message is a uniform point of the
/// group whatever the message is. It is wiped on drop.
///
/// # References
///
/// - Theorem 6, blindness of tBlindBLS in the random oracle model, "Stronger Security for Threshold Blind Signatures", IACR ePrint 2025/353 <https://eprint.iacr.org/2025/353>
pub struct BlsBlinding<K: BlsBlind>(Zeroizing<K::Factor>);

impl<K: BlsBlind> BlsBlinding<K> {
  /// Draws a factor and blinds `msg` for `pk` under `dst` with it.
  ///
  /// # Errors
  ///
  /// Returns `EntropyUnavailable` when `rng` fails, and `InvalidSignature`
  /// in the negligible case that `msg` hashes to the point at infinity.
  pub fn blind<R: TryCryptoRng + ?Sized>(
    pk: &K,
    dst: &[u8],
    msg: &[u8],
    rng: &mut R,
  ) -> Result<(Self, BlsBlindedMsg<K>), BlsError> {
    // The factor moves from here to the caller, and the copy that the move
    // leaves in this frame is wiped with it.
    wiped(K::wipe_stack, || {
      let blinding = loop {
        let factor = Zeroizing::new(K::Factor::try_random(&mut *rng).map_err(|_| BlsError::EntropyUnavailable)?);
        if !bool::from(factor.is_zero()) {
          break Self(factor);
        }
      };
      let blinded = blinding.apply(pk, dst, msg)?;
      Ok((blinding, blinded))
    })
  }

  /// Blinds `msg` for `pk` under `dst` again, which checks a revealed factor
  /// against the blinded message that it made.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` in the negligible case that `msg` hashes to
  /// the point at infinity.
  pub fn apply(&self, pk: &K, dst: &[u8], msg: &[u8]) -> Result<BlsBlindedMsg<K>, BlsError> {
    let point = pk.hash_to_point(dst, msg);
    let factor: &K::Factor = &self.0;
    wiped(K::wipe_stack, || K::from_point(point * factor)).map(BlsBlindedMsg)
  }

  /// Divides the signer's answer by the factor, then verifies the result
  /// under `pk` over `msg` and `dst`.
  ///
  /// Only a verified result leaves. Whether the check passes follows from the
  /// blinded message, the answer and `pk`, so a failure tells the signer
  /// nothing of `msg`.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSignature` for an answer outside the prime-order subgroup,
  /// and `VerifyFailed` when the answer is not the blinded message times the
  /// secret of `pk`.
  ///
  /// # References
  ///
  /// - Section 7 and Definition 3, the signature-derivation check that blind BLS allows, under which aborts tell the signer nothing more, "Failure Is Not Silent: Attacks on Blind Signatures", IACR ePrint 2026/2043 <https://eprint.iacr.org/2026/2043>
  pub fn unblind(&self, pk: &K, dst: &[u8], msg: &[u8], answer: &BlsBlindedSig<K>) -> Result<BlsBlindSig<K>, BlsError> {
    let point = K::to_point(&answer.0)?;
    let sig = wiped(K::wipe_stack, || {
      let inverse = Zeroizing::new(Option::<K::Factor>::from(self.0.invert()).ok_or(BlsError::InvalidSecretKey)?);
      let inverse: &K::Factor = &inverse;
      K::from_point(point * inverse)
    })?;
    pk.verify_blind(dst, msg, &sig)?;
    Ok(BlsBlindSig(sig))
  }

  /// Reads a factor that a user revealed.
  ///
  /// # Errors
  ///
  /// Returns `InvalidSecretKey` for zero and for a number not below the order
  /// of the group.
  pub fn from_bytes(bytes: &<K::Curve as BlsCurve>::Scalar) -> Result<Self, BlsError> {
    wiped(K::wipe_stack, || {
      let sk = K::decode_sk(bytes)?;
      K::secret_factor(&sk).map(Self)
    })
  }

  /// Reveals the factor, after which the message it hid is spent.
  pub fn to_bytes(&self) -> Zeroizing<<K::Curve as BlsCurve>::Scalar> {
    K::factor_to_bytes(&self.0)
  }
}

impl<K: BlsBlind> fmt::Debug for BlsBlinding<K> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("BlsBlinding(..)")
  }
}

impl<K: BlsBlind> Drop for BlsBlinding<K> {
  fn drop(&mut self) {
    self.0.zeroize();
  }
}

/// Generates a point of the group of signatures that encodes as a signature.
macro_rules! blind_point {
  ($(#[$attr:meta])* $name:ident) => {
    $(#[$attr])*
    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    pub struct $name<K: BlsBlind>(K::Signature);

    impl<K: BlsBlind> $name<K> {
      /// Decodes the point.
      ///
      /// # Errors
      ///
      /// Returns `InvalidSignature` for a malformed point, one outside the
      /// prime-order subgroup and the point at infinity.
      pub fn from_bytes(bytes: &<K::Curve as BlsCurve>::SigBytes) -> Result<Self, BlsError> {
        K::decode_sig(bytes).map(Self)
      }

      /// Encodes the point.
      pub fn to_bytes(&self) -> <K::Curve as BlsCurve>::SigBytes {
        K::encode_sig(&self.0)
      }
    }
  };
}

blind_point! {
  /// `H(pk || msg) * r`, which says nothing of `msg`.
  BlsBlindedMsg
}

blind_point! {
  /// `H(pk || msg) * r * k`, the signer's answer to a [`BlsBlindedMsg`].
  BlsBlindedSig
}

blind_point! {
  /// `H(pk || msg) * k`, the signature that unblinding yields.
  BlsBlindSig
}

impl<K: BlsBlind> BlsBlindSig<K> {
  /// Verifies the signature under `pk` over `msg` and `dst`.
  ///
  /// # Errors
  ///
  /// Returns `InvalidPublicKey` for a key at infinity, and `VerifyFailed` on
  /// mismatch.
  pub fn verify(&self, pk: &K, dst: &[u8], msg: &[u8]) -> Result<(), BlsError> {
    pk.verify_blind(dst, msg, &self.0)
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  #[cfg(feature = "bls24")]
  use crate::bls24::{Bls24PublicKey, Bls24SecretKey};
  use crate::prelude::*;
  use crate::rng::RngPattern;
  use crate::tests::bls::test_ikm;
  #[cfg(feature = "bls")]
  use crate::{
    bls::BlsScIetf,
    bls12::{Bls12PublicKey, Bls12SecretKey},
  };

  use dash_dev::rng::RngSeeded;
  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use rstest::rstest;
  use serde::Deserialize;

  const TAG: &[u8] = b"DASH_PKC_TEST_BLIND_";
  const MSG: &[u8] = b"message";

  /// A message blinded by a fresh user and the signer's answer.
  fn round<K: BlsBlind>(
    signer: &BlsBlindSk<K>,
    rng: &mut RngSeeded,
  ) -> (BlsBlinding<K>, BlsBlindedMsg<K>, BlsBlindedSig<K>) {
    let (blinding, blinded) = BlsBlinding::<K>::blind(&signer.public_key(), TAG, MSG, rng).unwrap();
    let answer = signer.sign(&blinded).unwrap();
    (blinding, blinded, answer)
  }

  /// Under the tag of ordinary signatures, unblinding yields the signature
  /// that the key makes over its encoding and the message, whatever the
  /// factor.
  fn assert_signs_as<K: BlsBlind>(sk: K::SecretKey, tag: &[u8], ordinary: K::Signature) {
    let pk = K::from_sk(&sk);
    let signer = BlsBlindSk::from_sk(sk);
    let mut rng = RngSeeded(1);
    let mut blinded = Vec::new();
    for _ in 0..2 {
      let (blinding, msg) = BlsBlinding::<K>::blind(&pk, tag, MSG, &mut rng).unwrap();
      let sig = blinding.unblind(&pk, tag, MSG, &signer.sign(&msg).unwrap()).unwrap();
      assert_eq!(sig.0, ordinary);
      sig.verify(&pk, tag, MSG).unwrap();
      blinded.push(msg);
    }
    assert_ne!(blinded[0], blinded[1]);
  }

  /// Unblinding refuses an answer that is not the blinded message times the
  /// secret of the key, and a signature holds for its tag, message and key.
  fn assert_refusals<K: BlsBlind>() {
    let mut rng = RngSeeded(2);
    let [signer, other] = [(); 2].map(|()| BlsBlindSk::<K>::generate(&mut rng).unwrap());
    let pk = signer.public_key();
    let (blinding, blinded, answer) = round(&signer, &mut rng);
    let (_, _, unrelated) = round(&signer, &mut rng);
    for wrong in [other.sign(&blinded).unwrap(), unrelated, BlsBlindedSig(blinded.0)] {
      assert_eq!(
        blinding.unblind(&pk, TAG, MSG, &wrong).err(),
        Some(BlsError::VerifyFailed)
      );
    }
    assert_eq!(
      blinding.unblind(&pk, b"DASH_PKC_TEST_OTHER_", MSG, &answer).err(),
      Some(BlsError::VerifyFailed)
    );

    let sig = blinding.unblind(&pk, TAG, MSG, &answer).unwrap();
    sig.verify(&pk, TAG, MSG).unwrap();
    for (key, tag, msg) in [
      (&other.public_key(), TAG, MSG),
      (&pk, b"DASH_PKC_TEST_OTHER_".as_slice(), MSG),
      (&pk, TAG, b"other".as_slice()),
    ] {
      assert_eq!(sig.verify(key, tag, msg).err(), Some(BlsError::VerifyFailed));
    }
  }

  /// A signer that claims `q * pk` and relays the answers of `pk` times `q`
  /// passes unblinding, but the result divided by `q` is no signature under
  /// `pk`, as each key is hashed with the message.
  fn assert_related_keys<K: BlsBlind>() {
    let mut rng = RngSeeded(4);
    let honest = BlsBlindSk::<K>::generate(&mut rng).unwrap();
    let q = K::Factor::from(7);
    let k = K::secret_factor(&honest.sk).unwrap();
    let claimed = K::from_sk(&K::decode_sk(&K::factor_to_bytes(&(*k * q))).unwrap());
    let (blinding, blinded) = BlsBlinding::<K>::blind(&claimed, TAG, MSG, &mut rng).unwrap();
    let relayed = K::to_point(&honest.sign(&blinded).unwrap().0).unwrap() * q;
    let answer = BlsBlindedSig(K::from_point(relayed).unwrap());
    let sig = blinding.unblind(&claimed, TAG, MSG, &answer).unwrap();
    let inverse = Option::<K::Factor>::from(q.invert()).unwrap();
    let laundered = BlsBlindSig(K::from_point(K::to_point(&sig.0).unwrap() * inverse).unwrap());
    assert_eq!(
      laundered.verify(&honest.public_key(), TAG, MSG).err(),
      Some(BlsError::VerifyFailed)
    );
  }

  /// A revealed factor blinds the message again, the points encode and
  /// decode, and factors are non-zero scalars below the order.
  fn assert_factors<K: BlsBlind>() {
    let mut rng = RngSeeded(3);
    let signer = BlsBlindSk::<K>::generate(&mut rng).unwrap();
    let (blinding, blinded, answer) = round(&signer, &mut rng);
    let revealed = BlsBlinding::<K>::from_bytes(&blinding.to_bytes()).unwrap();
    assert_eq!(revealed.apply(&signer.public_key(), TAG, MSG).unwrap(), blinded);
    let restored = BlsBlindSk::<K>::from_bytes(&signer.to_bytes().unwrap()).unwrap();
    assert_eq!(restored.public_key(), signer.public_key());
    assert_eq!(restored.sign(&blinded).unwrap(), answer);
    assert_eq!(BlsBlindedMsg::<K>::from_bytes(&blinded.to_bytes()).unwrap(), blinded);
    assert_eq!(BlsBlindedSig::<K>::from_bytes(&answer.to_bytes()).unwrap(), answer);
    let sig = blinding.unblind(&signer.public_key(), TAG, MSG, &answer).unwrap();
    assert_eq!(BlsBlindSig::<K>::from_bytes(&sig.to_bytes()).unwrap(), sig);

    let zero = vec![0; K::ORDER.as_ref().len()];
    let zero = <K::Curve as BlsCurve>::Scalar::try_from(&zero).ok().unwrap();
    for refused in [zero, K::ORDER] {
      assert_eq!(
        BlsBlinding::<K>::from_bytes(&refused).err(),
        Some(BlsError::InvalidSecretKey)
      );
      assert_eq!(
        BlsBlindSk::<K>::from_bytes(&refused).err(),
        Some(BlsError::InvalidSecretKey)
      );
    }
    assert_eq!(
      BlsBlinding::<K>::blind(&signer.public_key(), TAG, MSG, &mut RngPattern::new(&[])).err(),
      Some(BlsError::EntropyUnavailable)
    );
  }

  /// Blinding, signing and unblinding give the points of SageMath for a key,
  /// a factor, a tag and a message. The answer of another key is refused, as
  /// is the encoding of a point that SageMath moved out of the subgroup.
  fn assert_vector<K: BlsBlind>(
    sk: K::SecretKey,
    factor: &<K::Curve as BlsCurve>::Scalar,
    (dst, msg): (&[u8], &[u8]),
    pk: K,
    [blinded, answer, sig, other]: [K::Signature; 4],
    moved: [Option<BlsError>; 2],
  ) {
    let signer = BlsBlindSk::from_sk(sk);
    let blinding = BlsBlinding::<K>::from_bytes(factor).unwrap();
    assert_eq!(signer.public_key(), pk);
    let made = blinding.apply(&pk, dst, msg).unwrap();
    assert_eq!(made.0, blinded);
    let answered = signer.sign(&made).unwrap();
    assert_eq!(answered.0, answer);
    assert_eq!(blinding.unblind(&pk, dst, msg, &answered).unwrap().0, sig);
    assert_eq!(
      blinding.unblind(&pk, dst, msg, &BlsBlindedSig(other)).err(),
      Some(BlsError::VerifyFailed)
    );
    assert_eq!(moved, [Some(BlsError::InvalidSignature); 2]);
  }

  #[derive(Deserialize)]
  struct BlsBlindVector {
    sk: Option<String>,
    factor: Option<String>,
    msg: String,
    dst: String,
    pk: String,
    blinded: String,
    answer: String,
    sig: String,
    moved_blinded: String,
    moved_answer: String,
    other_answer: String,
  }

  impl BlsBlindVector {
    /// The key, the factor and the points of the group, each in hex. A row
    /// without `sk` or `factor` is keyed by its value.
    fn hex<'a>(&'a self, key: &'a str, name: &'a str) -> (&'a str, &'a str, [&'a str; 4]) {
      let sk = self.sk.as_deref().unwrap_or(key);
      let factor = self.factor.as_deref().unwrap_or(name);
      let points = [&self.blinded, &self.answer, &self.sig, &self.other_answer];
      (sk, factor, points.map(String::as_str))
    }

    /// The points outside the group, each in hex.
    fn moved(&self) -> [&str; 2] {
      [&self.moved_blinded, &self.moved_answer]
    }
  }

  #[cfg(feature = "bls")]
  #[rstest]
  fn bls12_blinds() {
    type K = Bls12PublicKey<BlsScIetf>;
    let sk = Bls12SecretKey::<BlsScIetf>::from_ikm(&test_ikm(0)).unwrap();
    let ordinary = sk.sign_message(&[&sk.public_key().to_bytes()[..], MSG].concat());
    assert_signs_as::<K>(sk, b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_", ordinary);
    assert_refusals::<K>();
    assert_related_keys::<K>();
    assert_factors::<K>();
  }

  /// Blinding against SageMath over BLS12-381.
  #[cfg(feature = "bls")]
  #[rstest]
  fn bls12_blinding_matches_vectors() {
    use crate::bls12::{Bls12Signature, G2Affine};

    use blst::blst_p2_affine;
    use blst::min_pk::Signature;

    type K = Bls12PublicKey<BlsScIetf>;
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_blind");
    let rows = corpus.nested_rows::<BlsBlindVector>("blind");
    assert!(!rows.is_empty());
    for (key, name, v) in rows {
      let (sk, factor, points) = v.hex(&key, &name);
      let (dst, msg) = (v.dst.as_bytes(), vec_from_hex(&v.msg));
      let pk = Bls12PublicKey::from_bytes(&arr_from_hex(&v.pk)).unwrap();
      assert_vector::<K>(
        Bls12SecretKey::from_bytes(&arr_from_hex(sk)).unwrap(),
        &arr_from_hex(factor),
        (dst, &msg),
        pk,
        points.map(|hex| Bls12Signature::from_bytes(&arr_from_hex(hex)).unwrap()),
        v.moved()
          .map(|hex| Bls12Signature::<BlsScIetf>::from_bytes(&arr_from_hex(hex)).err()),
      );

      // A point that skips decoding meets the signer and the user as it is.
      let [moved_blinded, moved_answer] = v.moved().map(|hex| {
        let point = G2Affine::uncompress(&arr_from_hex(hex)).unwrap();
        Bls12Signature::<BlsScIetf>::from_inner(Signature::from(blst_p2_affine::from(point)))
      });
      let signer = BlsBlindSk::<K>::from_sk(Bls12SecretKey::from_bytes(&arr_from_hex(sk)).unwrap());
      let blinding = BlsBlinding::<K>::from_bytes(&arr_from_hex(factor)).unwrap();
      assert_eq!(
        signer.sign(&BlsBlindedMsg(moved_blinded)).err(),
        Some(BlsError::InvalidSignature)
      );
      assert_eq!(
        blinding.unblind(&pk, dst, &msg, &BlsBlindedSig(moved_answer)).err(),
        Some(BlsError::InvalidSignature)
      );
    }
  }

  /// Blinding against SageMath over BLS24-509.
  #[cfg(feature = "bls24")]
  #[rstest]
  fn bls24_blinding_matches_vectors() {
    use crate::bls24::Bls24Signature;
    use crate::tests::bls24::nested_rows;

    let rows = nested_rows::<BlsBlindVector>("blind");
    assert!(!rows.is_empty());
    for (key, name, v) in rows {
      let (sk, factor, points) = v.hex(&key, &name);
      assert_vector::<Bls24PublicKey>(
        Bls24SecretKey::from_bytes(&arr_from_hex(sk)).unwrap(),
        &arr_from_hex(factor),
        (v.dst.as_bytes(), &vec_from_hex(&v.msg)),
        Bls24PublicKey::from_bytes(&arr_from_hex(&v.pk)).unwrap(),
        points.map(|hex| Bls24Signature::from_bytes(&arr_from_hex(hex)).unwrap()),
        v.moved()
          .map(|hex| Bls24Signature::from_bytes(&arr_from_hex(hex)).err()),
      );
    }
  }

  #[cfg(feature = "bls24")]
  #[rstest]
  fn bls24_blinds() {
    use bells::p509::Params;
    use bells::Bls24Params;

    let sk = Bls24SecretKey::from_ikm(&test_ikm(0)).unwrap();
    let ordinary = sk.sign_message(&[&sk.public_key().to_bytes()[..], MSG].concat());
    assert_signs_as::<Bls24PublicKey>(sk, Params::SIG_DST, ordinary);
    assert_refusals::<Bls24PublicKey>();
    assert_related_keys::<Bls24PublicKey>();
    assert_factors::<Bls24PublicKey>();
  }

  /// A key or the inverse of a factor that 13 divides takes a point of order
  /// 13 to infinity, so the product of a point moved by one is in the subgroup
  /// again. The point is refused before either multiplies it.
  #[cfg(feature = "bls")]
  #[rstest]
  fn bls12_points_outside_the_subgroup_are_refused() {
    use super::ops::BlsBlindOps;
    use crate::bls::BlsKey;
    use crate::bls12::{Bls12Signature, Fr};
    use crate::tests::bls12::g2_of_order_13;

    use blst::blst_p2_affine;
    use blst::min_pk::Signature;

    type K = Bls12PublicKey<BlsScIetf>;
    let moved = |sig: &Bls12Signature<BlsScIetf>| {
      let point = K::to_point(sig).unwrap() + g2_of_order_13();
      Bls12Signature::from_inner(Signature::from(blst_p2_affine::from(point.to_affine())))
    };
    let thirteen = Fr::from(13);
    let signer = BlsBlindSk::<K>::from_sk(K::decode_sk(&K::factor_to_bytes(&thirteen)).unwrap());
    let pk = signer.public_key();
    let inverse = Option::<Fr>::from(thirteen.invert()).unwrap();
    let blinding = BlsBlinding::<K>::from_bytes(&K::factor_to_bytes(&inverse)).unwrap();
    let blinded = blinding.apply(&pk, TAG, MSG).unwrap();
    let answer = signer.sign(&blinded).unwrap();
    blinding.unblind(&pk, TAG, MSG, &answer).unwrap();

    assert_eq!(
      signer.sign(&BlsBlindedMsg(moved(&blinded.0))).err(),
      Some(BlsError::InvalidSignature)
    );
    assert_eq!(
      blinding.unblind(&pk, TAG, MSG, &BlsBlindedSig(moved(&answer.0))).err(),
      Some(BlsError::InvalidSignature)
    );
  }

  /// The pairing of any point with the key at infinity is one, as that of the
  /// signature at infinity with any key is.
  #[cfg(feature = "bls24")]
  #[rstest]
  fn bls24_keys_at_infinity_verify_nothing() {
    use crate::bls24::Bls24Signature;

    use bells::p509::{B24509PublicKey, B24509Signature, B24509G1, B24509G2};

    let pk = Bls24PublicKey(B24509PublicKey::from(B24509G2::infinity()));
    let sig = BlsBlindSig::<Bls24PublicKey>(Bls24Signature(B24509Signature::from(B24509G1::infinity())));
    assert_eq!(sig.verify(&pk, TAG, MSG).err(), Some(BlsError::InvalidPublicKey));
  }
}
