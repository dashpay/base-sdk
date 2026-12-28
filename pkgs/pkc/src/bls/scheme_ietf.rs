//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Basic BLS scheme implementation.

use super::error::BlsError;
use super::scheme_ops::{verify_ok, BlsScheme};
use super::schemes::BlsScIetf;
use super::sig_id::BlsSigId;
use crate::bls12::blst_ffi;
use crate::bls12::group::{G1Affine, G2Affine, G1, G2};
use crate::bls12::scalar::Fr;
use crate::prelude::*;
use crate::sealed::Sealed;

use bells::util::threshold::{self, ThresholdError};
use bells::util::MultiScalarMul;
use blst::min_pk::{AggregatePublicKey, AggregateSignature, PublicKey, SecretKey, Signature};
use blst::{blst_p1_affine, blst_p2_affine};
use zeroize::Zeroizing;

/// Domain separation tag for the basic (NUL) signature scheme.
const DST_BASIC: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";
/// Domain separation tag for signatures in the proof-of-possession scheme.
const DST_POP: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
/// Domain separation tag for proofs of possession.
const DST_POP_PROVE: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

impl Sealed for BlsScIetf {}

impl BlsScheme for BlsScIetf {
  const PRIME_ORDER: bool = true;

  type InnerSk = SecretKey;
  type InnerPk = PublicKey;
  type InnerSig = Signature;
  type Msg<'a> = &'a [u8];

  /// Derive via draft-03 keygen.
  fn sk_from_ikm(ikm: &[u8]) -> Result<Self::InnerSk, BlsError> {
    SecretKey::key_gen_v3(ikm, &[]).map_err(|_| BlsError::InvalidKeyMaterial)
  }

  /// Parse the 32-byte scalar through blst.
  fn sk_from_bytes(b: &[u8; 32]) -> Result<Self::InnerSk, BlsError> {
    SecretKey::from_bytes(b).map_err(|_| BlsError::InvalidSecretKey)
  }

  /// Emit the scalar as big-endian bytes.
  fn sk_to_bytes(sk: &Self::InnerSk) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(sk.to_bytes())
  }

  /// Map the secret key to its G1 public key.
  fn derive_pk(sk: &Self::InnerSk) -> Self::InnerPk {
    sk.sk_to_pk()
  }

  /// Wipe the scalar limbs.
  fn zeroize_sk(sk: &mut Self::InnerSk) {
    // blst's SecretKey wipes itself on drop but exposes no in-place wipe,
    // so assign over it. The old value drops, dropping is the wipe.
    *sk = SecretKey::default();
  }

  /// Takes one sum of products, as decoding validates every point.
  fn interpolate<G: MultiScalarMul<Scalar = Fr>>(ids: &[Fr], points: &[G]) -> Result<G, ThresholdError> {
    threshold::interpolate_vartime(ids, points)
  }

  /// Takes one sum of products, as decoding validates every point.
  fn eval_poly<G: MultiScalarMul<Scalar = Fr>>(coeffs: &[G], x: &Fr) -> G {
    threshold::eval_poly_vartime(coeffs, x)
  }

  /// Decode the compressed G1 point and run `validate`.
  fn pk_from_bytes(b: &[u8; 48]) -> Result<Self::InnerPk, BlsError> {
    let pk = PublicKey::from_bytes(b).map_err(|_| BlsError::InvalidPublicKey)?;
    // blst `from_bytes` checks only encoding and curve; validate also
    // rejects the identity and non-prime-order points before use.
    pk.validate().map_err(|_| BlsError::InvalidPublicKey)?;
    Ok(pk)
  }

  /// Compress the G1 point to 48 bytes.
  fn pk_to_bytes(pk: &Self::InnerPk) -> [u8; 48] {
    pk.compress()
  }

  /// Compress the G1 point to 48 bytes.
  fn g1_bytes(point: &G1Affine) -> [u8; 48] {
    point.compress()
  }

  /// The bytes are already in the IETF compressed form.
  fn pk_ietf_bytes(b: &[u8; 48]) -> [u8; 48] {
    *b
  }

  /// Decode `b` and require it to encode back to the same bytes.
  fn is_canonical_pk(b: &[u8; 48]) -> bool {
    Self::pk_from_bytes(b).is_ok_and(|pk| Self::pk_to_bytes(&pk) == *b)
  }

  /// Lift the blst public key into a projective G1 point.
  ///
  /// A key lifts where its encoding decodes, so the points of order 3, which
  /// have no encoding, are refused.
  fn pk_to_g1(pk: &Self::InnerPk) -> Result<G1, BlsError> {
    let point = G1Affine::from(*<&blst_p1_affine>::from(pk));
    if !point.on_curve() || point.has_order_3() {
      return Err(BlsError::InvalidPublicKey);
    }
    Ok(point.to_projective())
  }

  /// Check the curve equation, which `validate` takes for granted, and run
  /// `validate`, which refuses the identity and points of another order.
  fn g1_to_pk(point: G1) -> Result<Self::InnerPk, BlsError> {
    let point = point.to_affine();
    if !point.on_curve() {
      return Err(BlsError::InvalidPublicKey);
    }
    let pk = PublicKey::from(blst_p1_affine::from(point));
    pk.validate().map_err(|_| BlsError::InvalidPublicKey)?;
    Ok(pk)
  }

  /// Lift the key, whose order the weighted sum checks.
  fn secure_agg_point(pk: &Self::InnerPk) -> Result<G1, BlsError> {
    Self::pk_to_g1(pk)
  }

  /// Decode the compressed G2 point and run `validate`.
  fn sig_from_bytes(b: &[u8; 96]) -> Result<Self::InnerSig, BlsError> {
    let sig = Signature::from_bytes(b).map_err(|_| BlsError::InvalidSignature)?;
    // blst `from_bytes` checks only encoding and curve; validate also
    // rejects the identity and non-prime-order points before use.
    sig.validate(true).map_err(|_| BlsError::InvalidSignature)?;
    Ok(sig)
  }

  /// Compress the G2 point to 96 bytes.
  fn sig_to_bytes(sig: &Self::InnerSig) -> [u8; 96] {
    sig.compress()
  }

  /// Compress the G2 point to 96 bytes.
  fn g2_bytes(point: &G2Affine) -> [u8; 96] {
    point.compress()
  }

  /// The `x` of the encoding, with the sign bit, bit 5 of byte 0, clear.
  fn sig_ietf_x_bytes(b: &[u8; 96]) -> [u8; 96] {
    let mut ietf = *b;
    ietf[0] &= !0x20;
    ietf
  }

  /// Decode `b` and require it to encode back to the same bytes.
  fn is_canonical_sig(b: &[u8; 96]) -> bool {
    Self::sig_from_bytes(b).is_ok_and(|sig| Self::sig_to_bytes(&sig) == *b)
  }

  /// Lift the blst signature into a projective G2 point.
  fn sig_to_g2(sig: &Self::InnerSig) -> Result<G2, BlsError> {
    let point = G2Affine::from(*<&blst_p2_affine>::from(sig));
    if !point.on_curve() {
      return Err(BlsError::InvalidSignature);
    }
    Ok(point.to_projective())
  }

  /// Check the curve equation, which `validate` takes for granted, and run
  /// `validate`, which refuses the identity and points of another order.
  fn g2_to_sig(point: G2) -> Result<Self::InnerSig, BlsError> {
    let point = point.to_affine();
    if !point.on_curve() {
      return Err(BlsError::InvalidSignature);
    }
    let sig = Signature::from(blst_p2_affine::from(point));
    sig.validate(true).map_err(|_| BlsError::InvalidSignature)?;
    Ok(sig)
  }

  /// Sign with the basic-scheme DST.
  fn sign(sk: &Self::InnerSk, msg: Self::Msg<'_>) -> Self::InnerSig {
    sk.sign(msg, DST_BASIC, &[])
  }

  /// Verify against the basic-scheme DST.
  fn verify(sig: &Self::InnerSig, msg: Self::Msg<'_>, pk: &Self::InnerPk) -> Result<(), BlsError> {
    verify_ok(sig.verify(true, msg, DST_BASIC, &[], pk, true))
  }

  /// A digest is hashed to the curve like any other message.
  fn digest_msg(digest: &[u8; 32]) -> Self::Msg<'_> {
    digest
  }

  /// The message is hashed to the curve directly.
  fn plaintext_msg(msg: &[u8]) -> Self::Msg<'_> {
    msg
  }

  /// Aggregate the public keys via blst, which returns a sum at infinity that
  /// decoding refuses.
  fn aggregate_pk(pks: &[&Self::InnerPk]) -> Result<Self::InnerPk, BlsError> {
    if pks.is_empty() {
      return Err(BlsError::EmptyAggregation);
    }
    let agg = AggregatePublicKey::aggregate(pks, true).map_err(|_| BlsError::InvalidPublicKey)?;
    let pk = agg.to_public_key();
    if G1Affine::from(*<&blst_p1_affine>::from(&pk)).is_inf() {
      return Err(BlsError::InvalidPublicKey);
    }
    Ok(pk)
  }

  /// Aggregate the signatures via blst, which returns a sum at infinity that
  /// decoding refuses.
  fn aggregate_sig(sigs: &[&Self::InnerSig]) -> Result<Self::InnerSig, BlsError> {
    if sigs.is_empty() {
      return Err(BlsError::EmptyAggregation);
    }
    let agg = AggregateSignature::aggregate(sigs, true).map_err(|_| BlsError::InvalidSignature)?;
    let sig = agg.to_signature();
    if G2Affine::from(*<&blst_p2_affine>::from(&sig)).is_inf() {
      return Err(BlsError::InvalidSignature);
    }
    Ok(sig)
  }

  /// Aggregate-verify one shared message against many keys.
  fn fast_verify_aggregates(sig: &Self::InnerSig, msg: Self::Msg<'_>, pks: &[&Self::InnerPk]) -> Result<(), BlsError> {
    if pks.is_empty() {
      return Err(BlsError::EmptyAggregation);
    }
    verify_ok(sig.fast_aggregate_verify(true, msg, DST_BASIC, pks))
  }

  fn verify_aggregates(sig: &Self::InnerSig, msgs: &[Self::Msg<'_>], pks: &[&Self::InnerPk]) -> Result<(), BlsError> {
    if pks.len() != msgs.len() {
      return Err(BlsError::CountMismatch);
    }
    if pks.is_empty() {
      return Err(BlsError::EmptyAggregation);
    }

    // Two equal messages collapse to `e(H(m), pk_a + pk_b)`, proving only
    // that someone holds the sum. Absent a proof of possession, one signer
    // can pick `pk_b` to cancel `pk_a` and verify without them.
    let mut sorted: Vec<&[u8]> = msgs.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
      return Err(BlsError::DuplicateMessage);
    }
    verify_ok(sig.aggregate_verify(true, msgs, DST_BASIC, pks, true))
  }
}

impl BlsScIetf {
  /// Hashes `msg` to G2 as the basic scheme does.
  pub(crate) fn hash_to_g2(msg: &[u8]) -> G2 {
    blst_ffi::hash_to_g2(msg, DST_BASIC)
  }

  /// The domain separation tag `id` signs and verifies under.
  const fn dst_of(id: BlsSigId) -> &'static [u8] {
    match id {
      BlsSigId::Basic => DST_BASIC,
      BlsSigId::ProofOfPossession => DST_POP,
    }
  }

  /// Sign under the DST selected by `id`.
  pub(crate) fn sign_with(sk: &SecretKey, msg: &[u8], id: BlsSigId) -> Signature {
    sk.sign(msg, Self::dst_of(id), &[])
  }

  /// Verify under the DST selected by `id`.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when the pairing check does not hold.
  pub(crate) fn verify_with(sig: &Signature, msg: &[u8], pk: &PublicKey, id: BlsSigId) -> Result<(), BlsError> {
    verify_ok(sig.verify(true, msg, Self::dst_of(id), &[], pk, true))
  }

  /// Prove possession by signing the public key under the PoP-prove DST.
  pub(crate) fn prove_possession(sk: &SecretKey, pk: &PublicKey) -> Signature {
    sk.sign(&pk.compress(), DST_POP_PROVE, &[])
  }

  /// Verify a proof of possession under the PoP-prove DST.
  ///
  /// # Errors
  ///
  /// Returns `VerifyFailed` when the proof does not match the key.
  pub(crate) fn verify_possession(pk: &PublicKey, pop: &Signature) -> Result<(), BlsError> {
    verify_ok(pop.verify(true, &pk.compress(), DST_POP_PROVE, &[], pk, true))
  }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::tests::bls12::{G1_OFF_SUBGROUP_IETF, G2_OFF_SUBGROUP_IETF, MSG_DEADBEEF, RSEED};

  use blst::{blst_p1, blst_p2};
  use dash_dev::{arr_from_hex, vec_from_hex, Corpus};
  use hex_conservative::hex;
  use hex_conservative::DisplayHex;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct DhVector {
    sk: String,
    peer_pk: String,
    shared: String,
  }

  #[derive(Deserialize)]
  struct SignVector {
    sk: String,
    msg: String,
    sig: String,
  }

  #[test]
  fn dh_exchange_matches_vectors() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_dh").scope("ietf");
    let vecs: Vec<DhVector> = corpus.vectors("dh");

    for v in &vecs {
      let sk = BlsScIetf::sk_from_bytes(&arr_from_hex(&v.sk)).unwrap();
      let peer = BlsScIetf::pk_from_bytes(&arr_from_hex(&v.peer_pk)).unwrap();
      let shared = BlsScIetf::dh_exchange(&sk, &peer).unwrap();
      assert_eq!(BlsScIetf::pk_to_bytes(&shared).to_lower_hex_string(), v.shared);
    }
  }

  /// The lifts skip decompression, so they have to land on the point that
  /// decompressing the compressed encoding yields, inclusive of identity.
  /// A cancelled aggregate serializes to the infinity marker on both paths.
  #[test]
  fn lifts_agree_with_decompression() {
    let sk = BlsScIetf::sk_from_ikm(&RSEED[0]).unwrap();
    let pk = BlsScIetf::derive_pk(&sk);
    let sig = BlsScIetf::sign(&sk, &MSG_DEADBEEF);

    let decompressed = G1Affine::uncompress(&pk.compress()).unwrap().to_projective();
    assert_eq!(BlsScIetf::pk_to_g1(&pk).unwrap(), decompressed);
    let decompressed = G2Affine::uncompress(&sig.compress()).unwrap().to_projective();
    assert_eq!(BlsScIetf::sig_to_g2(&sig).unwrap(), decompressed);

    let mut negated = pk.compress();
    negated[0] ^= 0x20;
    let negated = PublicKey::from_bytes(&negated).unwrap();
    let cancelled = AggregatePublicKey::aggregate(&[&pk, &negated], true)
      .unwrap()
      .to_public_key();
    let decompressed = G1Affine::uncompress(&cancelled.compress()).unwrap().to_projective();
    assert!(decompressed.is_inf());
    assert_eq!(BlsScIetf::pk_to_g1(&cancelled).unwrap(), decompressed);

    let mut negated = sig.compress();
    negated[0] ^= 0x20;
    let negated = Signature::from_bytes(&negated).unwrap();
    let cancelled = AggregateSignature::aggregate(&[&sig, &negated], true)
      .unwrap()
      .to_signature();
    let decompressed = G2Affine::uncompress(&cancelled.compress()).unwrap().to_projective();
    assert!(decompressed.is_inf());
    assert_eq!(BlsScIetf::sig_to_g2(&cancelled).unwrap(), decompressed);
  }

  /// The points of order 3 are on the curve, and blst reads neither their
  /// compressed nor their serialized encodings.
  #[test]
  fn keys_of_order_3_are_not_lifted() {
    let mut encoding = [0u8; 48];
    encoding[0] = 0xa0;
    let point = G1Affine::uncompress_on_curve(&encoding).unwrap().to_projective();
    for point in [point, -point] {
      assert!(!point.is_inf() && (point + point + point).is_inf());
      let pk = PublicKey::from(blst_p1_affine::from(point.to_affine()));
      assert!(PublicKey::deserialize(&pk.serialize()).is_err());
      assert!(PublicKey::uncompress(&pk.compress()).is_err());
      assert_eq!(BlsScIetf::pk_to_g1(&pk), Err(BlsError::InvalidPublicKey));
    }
    assert!(!G1Affine::generator().has_order_3() && !G1::default().to_affine().has_order_3());
  }

  /// A key and a signature cancel their negations, and the point at infinity
  /// is neither a key nor a signature.
  #[test]
  fn sums_at_infinity_are_refused() {
    let sk = BlsScIetf::sk_from_ikm(&RSEED[0]).unwrap();
    let pk = BlsScIetf::derive_pk(&sk);
    let sig = BlsScIetf::sign(&sk, &MSG_DEADBEEF);
    let (mut negated_pk, mut negated_sig) = (pk.compress(), sig.compress());
    negated_pk[0] ^= 0x20;
    negated_sig[0] ^= 0x20;
    let negated_pk = BlsScIetf::pk_from_bytes(&negated_pk).unwrap();
    let negated_sig = BlsScIetf::sig_from_bytes(&negated_sig).unwrap();

    assert_eq!(
      BlsScIetf::aggregate_pk(&[&pk, &negated_pk]),
      Err(BlsError::InvalidPublicKey)
    );
    assert_eq!(
      BlsScIetf::aggregate_sig(&[&sig, &negated_sig]),
      Err(BlsError::InvalidSignature)
    );
    assert!(BlsScIetf::aggregate_pk(&[&pk, &pk]).is_ok());
    assert!(BlsScIetf::aggregate_sig(&[&sig, &sig]).is_ok());
  }

  /// The signature at infinity verifies under no key, nor under the key at
  /// infinity, which is also the sum of keys that cancel.
  #[test]
  fn points_at_infinity_verify_nothing() {
    let pk = BlsScIetf::derive_pk(&BlsScIetf::sk_from_ikm(&RSEED[0]).unwrap());
    let mut negated = pk.compress();
    negated[0] ^= 0x20;
    let negated = BlsScIetf::pk_from_bytes(&negated).unwrap();
    let inf_pk = PublicKey::from(blst_p1_affine::from(G1::default().to_affine()));
    let inf_sig = Signature::from(blst_p2_affine::from(G2::default().to_affine()));

    for key in [&pk, &inf_pk] {
      let res = BlsScIetf::verify(&inf_sig, &MSG_DEADBEEF, key);
      assert_eq!(res, Err(BlsError::VerifyFailed));
      let res = BlsScIetf::verify_aggregates(&inf_sig, &[&MSG_DEADBEEF], &[key]);
      assert_eq!(res, Err(BlsError::VerifyFailed));
    }
    let res = BlsScIetf::fast_verify_aggregates(&inf_sig, &MSG_DEADBEEF, &[&pk, &negated]);
    assert_eq!(res, Err(BlsError::VerifyFailed));
  }

  #[test]
  fn pyecc_signature_matches() {
    let sk = BlsScIetf::sk_from_bytes(&hex!(
      "0101010101010101010101010101010101010101010101010101010101010101"
    ))
    .unwrap();
    let msg = hex!("030104010509");
    let expected = hex!(concat!(
      "96ba34fac33c7f129d602a0bc8a3d43f9abc014eceaab7359146b4b150e57b808645738f35671e9e10e0d862a30cab70",
      "074eb5831d13e6a5b162d01eebe687d0164adbd0a864370a7c222a2768d7704da254f1bf1823665bc2361f9dd8c00e99"
    ));
    let sig = BlsScIetf::sign(&sk, &msg);
    assert_eq!(BlsScIetf::sig_to_bytes(&sig), expected);
    assert!(BlsScIetf::verify(&sig, &msg, &BlsScIetf::derive_pk(&sk)).is_ok());
  }

  #[test]
  fn signing_matches_vectors() {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), "bls12_sign").scope("ietf");
    let vecs: Vec<SignVector> = corpus.vectors("sign");

    for v in &vecs {
      let sk = BlsScIetf::sk_from_bytes(&arr_from_hex(&v.sk)).unwrap();
      let sig = BlsScIetf::sign(&sk, &vec_from_hex(&v.msg));
      assert_eq!(BlsScIetf::sig_to_bytes(&sig).to_lower_hex_string(), v.sig);
    }
  }

  #[test]
  fn signing_verifies_and_rejects_mismatches() {
    let sk0 = BlsScIetf::sk_from_ikm(&RSEED[0]).unwrap();
    let sk1 = BlsScIetf::sk_from_ikm(&RSEED[1]).unwrap();
    let pk0 = BlsScIetf::derive_pk(&sk0);
    let pk1 = BlsScIetf::derive_pk(&sk1);
    let sig = BlsScIetf::sign(&sk0, &MSG_DEADBEEF);

    assert!(BlsScIetf::verify(&sig, &MSG_DEADBEEF, &pk0).is_ok());
    assert!(BlsScIetf::verify(&sig, b"wrong", &pk0).is_err());
    assert!(BlsScIetf::verify(&sig, &MSG_DEADBEEF, &pk1).is_err());
    assert_eq!(BlsScIetf::sign(&sk0, &MSG_DEADBEEF), sig);
  }

  /// A point becomes a key or a signature exactly where its encoding decodes
  /// to one. The identity and a point outside the subgroup are refused.
  #[test]
  fn points_convert_where_their_encodings_decode() {
    let sk = BlsScIetf::sk_from_ikm(&RSEED[0]).unwrap();
    let pk = BlsScIetf::derive_pk(&sk);
    let sig = BlsScIetf::sign(&sk, &MSG_DEADBEEF);
    let (g1, g2) = (BlsScIetf::pk_to_g1(&pk).unwrap(), BlsScIetf::sig_to_g2(&sig).unwrap());
    let odd_g1 = G1Affine::uncompress(&G1_OFF_SUBGROUP_IETF).unwrap().to_projective();
    let odd_g2 = G2Affine::uncompress(&G2_OFF_SUBGROUP_IETF).unwrap().to_projective();
    assert_eq!(BlsScIetf::g1_to_pk(g1), Ok(pk));
    assert_eq!(BlsScIetf::g2_to_sig(g2), Ok(sig));
    for point in [g1, g1 + g1, G1::default(), odd_g1, g1 + odd_g1] {
      let decoded = BlsScIetf::pk_from_bytes(&BlsScIetf::g1_bytes(&point.to_affine()));
      assert_eq!(BlsScIetf::g1_to_pk(point), decoded);
    }
    for point in [g2, g2 + g2, G2::default(), odd_g2, g2 + odd_g2] {
      let decoded = BlsScIetf::sig_from_bytes(&BlsScIetf::g2_bytes(&point.to_affine()));
      assert_eq!(BlsScIetf::g2_to_sig(point), decoded);
    }
    assert_eq!(BlsScIetf::g1_to_pk(odd_g1), Err(BlsError::InvalidPublicKey));
    assert_eq!(BlsScIetf::g2_to_sig(odd_g2), Err(BlsError::InvalidSignature));
  }

  /// Another `z` moves a point to an isomorphic curve, where the subgroup
  /// check of `validate` still holds. Only the curve equation refuses it.
  #[test]
  fn points_off_the_curve_are_refused() {
    let sk = BlsScIetf::sk_from_ikm(&RSEED[0]).unwrap();
    let mut g1 = blst_p1::from(BlsScIetf::pk_to_g1(&BlsScIetf::derive_pk(&sk)).unwrap());
    g1.z = g1.x;
    let pk = PublicKey::from(blst_p1_affine::from(G1::from(g1).to_affine()));
    assert!(pk.validate().is_ok());
    assert_eq!(BlsScIetf::g1_to_pk(G1::from(g1)), Err(BlsError::InvalidPublicKey));
    assert!(BlsScIetf::pk_to_g1(&pk).is_err());

    let mut g2 = blst_p2::from(BlsScIetf::sig_to_g2(&BlsScIetf::sign(&sk, &MSG_DEADBEEF)).unwrap());
    g2.z.fp[0] = g2.x.fp[0];
    let sig = Signature::from(blst_p2_affine::from(G2::from(g2).to_affine()));
    assert!(sig.validate(true).is_ok());
    assert_eq!(BlsScIetf::g2_to_sig(G2::from(g2)), Err(BlsError::InvalidSignature));
    assert!(BlsScIetf::sig_to_g2(&sig).is_err());
  }
}
