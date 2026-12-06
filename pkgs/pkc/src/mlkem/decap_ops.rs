//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-KEM-768 decapsulation key.

use super::decap_bytes::{MlKemDkBytes, MLKEM_DK_LEN};
use super::encap_ops::MlKemEncapKey;
use super::error::MlKemError;
use crate::prelude::*;

use dash_types::{qtypestr, type_cvrt};
use ml_kem::array::Array;
use ml_kem::{DecapsulationKey, KeyInit, MlKem768};
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// Expands a seed, wiping the array built for the backend.
fn expand(seed: &[u8; MLKEM_DK_LEN]) -> DecapsulationKey<MlKem768> {
  let seed = Zeroizing::new(Array::from(*seed));
  DecapsulationKey::new(&seed)
}

/// An ML-KEM-768 decapsulation key, held as its seed `d || z`.
pub struct MlKemDecapKey {
  // The backend returns its seed as an `Option`, so `to_bytes` reads this
  // copy. The box keeps moves to a pointer copy.
  seed: Box<[u8; MLKEM_DK_LEN]>,
  inner: DecapsulationKey<MlKem768>,
}

impl MlKemDecapKey {
  /// Expands a key from its seed.
  pub fn from_bytes(seed: &[u8; MLKEM_DK_LEN]) -> Self {
    Self {
      seed: Box::new(*seed),
      inner: expand(seed),
    }
  }

  /// Generates a new random decapsulation key.
  pub fn generate(rng: &mut impl CryptoRng) -> Self {
    let mut seed = Zeroizing::new([0u8; MLKEM_DK_LEN]);
    rng.fill_bytes(&mut *seed);
    Self::from_bytes(&seed)
  }

  /// Emits the seed the key expands from.
  pub fn to_bytes(&self) -> Zeroizing<[u8; MLKEM_DK_LEN]> {
    Zeroizing::new(*self.seed)
  }

  /// Derives the corresponding encapsulation key.
  pub fn encap_key(&self) -> MlKemEncapKey {
    MlKemEncapKey::from_inner(self.inner.encapsulation_key().clone())
  }

  /// Verifies that an encapsulation key matches this decapsulation key.
  pub fn verify_encap_key(&self, encap_key: &MlKemEncapKey) -> bool {
    self.encap_key() == *encap_key
  }
}

impl Clone for MlKemDecapKey {
  fn clone(&self) -> Self {
    Self {
      seed: self.seed.clone(),
      inner: self.inner.clone(),
    }
  }
}

impl Debug for MlKemDecapKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

impl Eq for MlKemDecapKey {}

impl PartialEq for MlKemDecapKey {
  fn eq(&self, other: &Self) -> bool {
    self.seed.ct_eq(&*other.seed).into()
  }
}

impl Zeroize for MlKemDecapKey {
  /// Zeroes the seed and re-expands the key from it, dropping the old key.
  fn zeroize(&mut self) {
    self.seed.zeroize();
    self.inner = expand(&self.seed);
  }
}

impl ZeroizeOnDrop for MlKemDecapKey {}

impl Drop for MlKemDecapKey {
  fn drop(&mut self) {
    self.seed.zeroize();
  }
}

type_cvrt!(From<MlKemDecapKey> for MlKemDkBytes, |dk| {
  Self::from_bytes(*dk.to_bytes())
});

type_cvrt!(From<MlKemDkBytes> for MlKemDecapKey, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<MlKemDecapKey> for DecapsulationKey<MlKem768>, |dk| {
  dk.inner.clone()
});

type_cvrt!(TryFrom<DecapsulationKey<MlKem768>> for MlKemDecapKey, MlKemError, |inner| {
  let seed = Zeroizing::new(inner.to_seed().ok_or(MlKemError::MissingSeed)?);
  Ok(Self::from_bytes((*seed).as_ref()))
});

#[cfg(test)]
mod tests {
  use super::*;
  use crate::mlkem::MLKEM_EK_LEN;
  use crate::tests::mlkem::*;

  use dash_dev::{arr_from_hex, Corpus};
  use getrandom::SysRng;
  use rand_core::UnwrapErr;
  use rstest::rstest;
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct Group<T> {
    tests: Vec<T>,
  }

  #[derive(Deserialize)]
  struct KeygenCase {
    #[serde(rename = "tcId")]
    tc_id: u32,
    seed: String,
    ek: String,
  }

  fn cases<T: serde::de::DeserializeOwned>(name: &str) -> Vec<T> {
    let corpus = Corpus::open(env!("CARGO_MANIFEST_DIR"), name);
    corpus
      .vectors::<Group<T>>("testGroups")
      .into_iter()
      .flat_map(|g| g.tests)
      .collect()
  }

  #[rstest]
  fn wycheproof_derive_encap_key() {
    for case in cases::<KeygenCase>("mlkem_768_keygen_seed") {
      let dk = MlKemDecapKey::from_bytes(&arr_from_hex(&case.seed));
      let ek = arr_from_hex::<MLKEM_EK_LEN>(&case.ek);
      assert_eq!(dk.encap_key().to_bytes(), ek, "tcId {}", case.tc_id);
      assert_eq!(
        MlKemEncapKey::from_bytes(&ek).map(|ek| dk.verify_encap_key(&ek)),
        Ok(true),
        "tcId {}",
        case.tc_id
      );
    }
  }

  #[rstest]
  fn reference_key_round_trips(alice_dk: MlKemDecapKey) {
    assert_eq!(MlKemDecapKey::from(MlKemDkBytes::from(alice_dk.clone())), alice_dk);
  }

  #[rstest]
  fn generate_yields_a_fresh_key() {
    let dk = MlKemDecapKey::generate(&mut UnwrapErr(SysRng));
    assert_eq!(MlKemDecapKey::from_bytes(&dk.to_bytes()), dk);
    assert_ne!(dk, MlKemDecapKey::generate(&mut UnwrapErr(SysRng)));
  }

  #[rstest]
  fn verify_encap_key_refuses_another_key(alice_dk: MlKemDecapKey, bob_dk: MlKemDecapKey) {
    assert!(!alice_dk.verify_encap_key(&bob_dk.encap_key()));
  }

  #[rstest]
  fn zeroize_clears_seed(alice_dk: MlKemDecapKey) {
    let mut dk = alice_dk;
    dk.zeroize();
    assert_eq!(*dk.to_bytes(), [0u8; MLKEM_DK_LEN]);
    assert_eq!(
      dk.encap_key(),
      MlKemDecapKey::from_bytes(&[0u8; MLKEM_DK_LEN]).encap_key()
    );
  }

  #[rstest]
  fn backend_roundtrip(alice_dk: MlKemDecapKey) {
    let inner = DecapsulationKey::from(&alice_dk);
    assert_eq!(
      inner.to_seed().map(<[u8; MLKEM_DK_LEN]>::from),
      Some(*alice_dk.to_bytes())
    );
    assert_eq!(MlKemDecapKey::try_from(inner), Ok(alice_dk));
  }

  #[rstest]
  #[expect(deprecated, reason = "the expanded form is the only seedless key")]
  fn backend_conversion_refuses_seedless_keys(alice_dk: MlKemDecapKey) {
    use ml_kem::ExpandedKeyEncoding;

    let expanded = DecapsulationKey::from(&alice_dk).to_expanded_bytes();
    let seedless = DecapsulationKey::<MlKem768>::from_expanded_bytes(&expanded);
    assert_eq!(seedless.map(MlKemDecapKey::try_from), Ok(Err(MlKemError::MissingSeed)));
  }
}
