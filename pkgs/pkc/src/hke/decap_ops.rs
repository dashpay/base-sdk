//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! HKE decapsulation key.

use super::decap_bytes::{HkeDkBytes, HKE_DK_LEN};
use super::elip::Hke;
use super::encap_ops::HkeEncapKey;
use super::error::HkeError;
use crate::ecdsa::{EcdsaPublicKey, EcdsaSecretKey};
use crate::mlkem::{MlKemDecapKey, MlKemEncapKey};

use dash_types::{qtypestr, type_cvrt};
use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use core::fmt::{Debug, Formatter, Result as FmtResult};

/// An HKE decapsulation key, the 32-byte master secret `msk`.
///
/// Holds `msk` beside the ML-KEM-768 and secp256k1 keys it expands to. Only
/// `msk` is ever emitted, so every key enters through it.
pub struct HkeDecapKey {
  seed: [u8; HKE_DK_LEN],
  dk_pq: MlKemDecapKey,
  ek_pq: MlKemEncapKey,
  dk_t: EcdsaSecretKey,
  ek_t: EcdsaPublicKey,
}

impl HkeDecapKey {
  /// Expands a master secret, as `expandDecapsulationKey`.
  ///
  /// `msk` keys both components, so a seed reused as a secp256k1 signing key
  /// falls with that key even while ML-KEM holds. Take it fresh from
  /// `generate`, or from a PRF under a dedicated quantum-secure secret.
  ///
  /// # Errors
  ///
  /// Returns `InvalidDecapKey` when `msk` expands to the zero scalar, which
  /// a uniform `msk` does with probability `2^-255`.
  pub fn from_bytes(seed: &[u8; HKE_DK_LEN]) -> Result<Self, HkeError> {
    let (dk_pq, ek_pq, dk_t, ek_t) = Hke::expand(seed).ok_or(HkeError::InvalidDecapKey)?;
    Ok(Self {
      seed: *seed,
      dk_pq,
      ek_pq,
      dk_t,
      ek_t,
    })
  }

  /// Generates a new random decapsulation key.
  pub fn generate(rng: &mut impl CryptoRng) -> Self {
    loop {
      let mut seed = Zeroizing::new([0u8; HKE_DK_LEN]);
      rng.fill_bytes(&mut *seed);
      if let Ok(dk) = Self::from_bytes(&seed) {
        return dk;
      }
    }
  }

  /// Emits the master secret.
  pub fn to_bytes(&self) -> Zeroizing<[u8; HKE_DK_LEN]> {
    Zeroizing::new(self.seed)
  }

  /// Derives the corresponding encapsulation key.
  pub fn encap_key(&self) -> HkeEncapKey {
    HkeEncapKey::from_parts(self.ek_pq.clone(), self.ek_t)
  }

  /// Verify that an encapsulation key matches this decapsulation key.
  pub fn verify_encap_key(&self, encap_key: &HkeEncapKey) -> bool {
    self.ek_pq == encap_key.ek_pq && self.ek_t == encap_key.ek_t
  }
}

impl Clone for HkeDecapKey {
  fn clone(&self) -> Self {
    Self {
      seed: self.seed,
      dk_pq: self.dk_pq.clone(),
      ek_pq: self.ek_pq.clone(),
      dk_t: self.dk_t.clone(),
      ek_t: self.ek_t,
    }
  }
}

impl Debug for HkeDecapKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    f.write_str("(..)")
  }
}

impl Eq for HkeDecapKey {}

impl PartialEq for HkeDecapKey {
  fn eq(&self, other: &Self) -> bool {
    self.seed.ct_eq(&other.seed).into()
  }
}

impl ZeroizeOnDrop for HkeDecapKey {}

impl Drop for HkeDecapKey {
  /// Overwrites the master secret; the component keys wipe their own.
  fn drop(&mut self) {
    self.seed.zeroize();
  }
}

type_cvrt!(From<HkeDecapKey> for HkeDkBytes, |dk| {
  Self::from_bytes(*dk.to_bytes())
});

type_cvrt!(TryFrom<HkeDkBytes> for HkeDecapKey, HkeError, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::tests::hke::*;

  use dash_dev::arr_from_hex;
  use getrandom::SysRng;
  use rand_core::UnwrapErr;
  use rstest::rstest;

  /// Every valid vector's master secret expands to its public key.
  #[rstest]
  fn elip_valid() {
    for v in vectors::<KeyGiven>("valid") {
      let expected = v.expected.unwrap();
      let dk = HkeDecapKey::from_bytes(&arr_from_hex(&v.given.msk)).unwrap();
      let ek = concat(expected.ek.as_ref().unwrap(), expected.b.as_ref().unwrap());
      assert_eq!(dk.encap_key().to_bytes().as_slice(), ek, "{}", v.comment);
    }
  }

  #[rstest]
  fn generate_yields_a_working_key() {
    let dk = HkeDecapKey::generate(&mut UnwrapErr(SysRng));
    assert_eq!(HkeDecapKey::from_bytes(&dk.to_bytes()).unwrap(), dk);
  }

  #[rstest]
  fn key_round_trips(alice_dk: HkeDecapKey) {
    assert_eq!(*alice_dk.to_bytes(), ALICE_DK);
    assert_eq!(
      HkeDecapKey::try_from(HkeDkBytes::from(alice_dk.clone())).unwrap(),
      alice_dk
    );
  }

  #[rstest]
  fn verify_encap_key_matches(alice_dk: HkeDecapKey, bob_dk: HkeDecapKey) {
    assert!(alice_dk.verify_encap_key(&alice_dk.encap_key()));
    assert!(!alice_dk.verify_encap_key(&bob_dk.encap_key()));
  }
}
