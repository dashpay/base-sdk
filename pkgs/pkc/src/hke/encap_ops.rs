//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! HKE encapsulation key.

use super::elip::Hke;
use super::encap_bytes::{HkeEkBytes, HKE_EK_LEN};
use super::error::HkeError;
use crate::ecdsa::EcdsaPublicKey;
use crate::mlkem::MlKemEncapKey;

use dash_types::type_cvrt;
#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;

use core::hash::{Hash, Hasher};

/// An HKE encapsulation key, an ML-KEM-768 key `ek` and a point `B`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "HkeEkBytes", try_from = "HkeEkBytes"))]
pub struct HkeEncapKey {
  pub(super) ek_pq: MlKemEncapKey,
  pub(super) ek_t: EcdsaPublicKey,
}

impl HkeEncapKey {
  pub(super) fn from_parts(ek_pq: MlKemEncapKey, ek_t: EcdsaPublicKey) -> Self {
    Self { ek_pq, ek_t }
  }

  /// Parses `ek || B` from its 1217-byte encoding.
  ///
  /// # Errors
  ///
  /// Returns `InvalidEncapKey` when a coefficient of `ek` is not below the
  /// modulus, or `B` is not a compressed point.
  pub fn from_bytes(bytes: &[u8; HKE_EK_LEN]) -> Result<Self, HkeError> {
    let (ek_pq, ek_t) = Hke::decode_ek(bytes).ok_or(HkeError::InvalidEncapKey)?;
    Ok(Self { ek_pq, ek_t })
  }

  /// Emits the 1217-byte encoding, `ek || B`.
  pub fn to_bytes(&self) -> [u8; HKE_EK_LEN] {
    let mut out = [0u8; HKE_EK_LEN];
    out.copy_from_slice(&Hke::encode_ek(&self.ek_pq, &self.ek_t));
    out
  }
}

impl Eq for HkeEncapKey {}

impl Hash for HkeEncapKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

impl PartialEq for HkeEncapKey {
  fn eq(&self, other: &Self) -> bool {
    self.ek_pq == other.ek_pq && self.ek_t == other.ek_t
  }
}

type_cvrt!(From<HkeEncapKey> for HkeEkBytes, |ek| {
  Self::from_bytes(ek.to_bytes())
});

type_cvrt!(TryFrom<HkeEkBytes> for HkeEncapKey, HkeError, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::tests::hke::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use rstest::rstest;

  #[rstest]
  fn encap_key_round_trips(alice_ek: HkeEncapKey) {
    assert_eq!(HkeEncapKey::from_bytes(&alice_ek.to_bytes()).unwrap(), alice_ek);
    assert_eq!(
      HkeEncapKey::try_from(HkeEkBytes::from(alice_ek.clone())).unwrap(),
      alice_ek
    );

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_ek);
  }
}
