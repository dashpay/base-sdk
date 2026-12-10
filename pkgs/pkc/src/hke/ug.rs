//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! UG framework of draft-irtf-cfrg-hybrid-kems, a PQ KEM with a nominal group.

use crate::prelude::*;
use crate::sealed::Sealed;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use zeroize::Zeroizing;

use core::marker::PhantomData;

/// Length of every shared secret, of each component and of the combiner.
pub(crate) const SS_LEN: usize = 32;

/// The traditional component, a prime-order group with Diffie-Hellman.
pub(crate) trait UgGroup: Sealed {
  /// Encoded element length, `Nelem`.
  const ELEM_LEN: usize;

  type Scalar;
  type Element: Clone;

  /// `RandomScalar`, or `None` for the zero scalar.
  fn random_scalar(seed: &[u8]) -> Option<Self::Scalar>;

  /// `Exp(g, scalar)`.
  fn exp_base(scalar: &Self::Scalar) -> Self::Element;

  /// The `ELEM_LEN`-byte encoding of an element.
  fn encode(element: &Self::Element) -> Vec<u8>;

  /// Parses an encoding, or `None` unless it is a canonical element.
  fn decode(bytes: &[u8]) -> Option<Self::Element>;
}

/// The post-quantum component, a KEM with seeded key generation.
pub(crate) trait UgKem: Sealed {
  /// Seed length `DeriveKeyPair` reads, `Nseed`.
  const SEED_LEN: usize;

  /// Encapsulation key length, `Nek`.
  const EK_LEN: usize;

  type DecapKey;
  type EncapKey: Clone;

  /// `DeriveKeyPair` from a `SEED_LEN`-byte seed.
  fn derive_key_pair(seed: &[u8]) -> (Self::DecapKey, Self::EncapKey);

  /// The `EK_LEN`-byte encoding of an encapsulation key.
  fn encode_ek(ek: &Self::EncapKey) -> Vec<u8>;

  /// Parses an encoding, or `None` unless it is a valid encapsulation key.
  fn decode_ek(bytes: &[u8]) -> Option<Self::EncapKey>;
}

/// The functions an instance of UG fixes.
pub(crate) trait UgParams: Sealed {
  /// `PRG(seed)`, the post-quantum seed followed by the traditional seed.
  fn prg(seed: &[u8]) -> Zeroizing<Vec<u8>>;
}

/// The UG combiner over a group `G`, a KEM `K` and parameters `P`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
pub(crate) struct Ug<G, K, P>(PhantomData<(G, K, P)>);

/// The component keys a seed expands to: `dk_PQ`, `ek_PQ`, `dk_T`, `ek_T`.
pub(crate) type Expanded<G, K> = (
  <K as UgKem>::DecapKey,
  <K as UgKem>::EncapKey,
  <G as UgGroup>::Scalar,
  <G as UgGroup>::Element,
);

impl<G: UgGroup, K: UgKem, P: UgParams> Ug<G, K, P> {
  /// Length of a hybrid encapsulation key, `ek_PQ || ek_T`.
  pub(crate) const EK_LEN: usize = K::EK_LEN + G::ELEM_LEN;

  /// `expandDecapsKeyG`, or `None` when the seed gives the zero scalar.
  pub(crate) fn expand(seed: &[u8]) -> Option<Expanded<G, K>> {
    let full = P::prg(seed);
    let (seed_pq, seed_t) = full.split_at(K::SEED_LEN);
    let (dk_pq, ek_pq) = K::derive_key_pair(seed_pq);
    let dk_t = G::random_scalar(seed_t)?;
    let ek_t = G::exp_base(&dk_t);
    Some((dk_pq, ek_pq, dk_t, ek_t))
  }

  /// `ek_PQ || ek_T`.
  pub(crate) fn encode_ek(ek_pq: &K::EncapKey, ek_t: &G::Element) -> Vec<u8> {
    let mut out = K::encode_ek(ek_pq);
    out.extend_from_slice(&G::encode(ek_t)); // nosemgrep: codec-no-raw-extend
    out
  }

  /// Parses `ek_PQ || ek_T`, or `None` unless both parts are valid.
  pub(crate) fn decode_ek(bytes: &[u8]) -> Option<(K::EncapKey, G::Element)> {
    if bytes.len() != Self::EK_LEN {
      return None;
    }
    let (ek_pq, ek_t) = bytes.split_at(K::EK_LEN);
    Some((K::decode_ek(ek_pq)?, G::decode(ek_t)?))
  }
}
