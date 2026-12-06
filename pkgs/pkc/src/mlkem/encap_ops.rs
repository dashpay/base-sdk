//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! ML-KEM-768 encapsulation key.

use super::encap_bytes::{MlKemEkBytes, MLKEM_EK_LEN};
use super::error::MlKemError;

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use dash_types::{qtypestr, type_cvrt};
use hex_conservative::DisplayHex;
use ml_kem::array::Array;
use ml_kem::{EncapsulationKey, KeyExport, MlKem768};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::hash::{Hash, Hasher};

/// An ML-KEM-768 encapsulation key.
#[derive(Clone)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "MlKemEkBytes", try_from = "MlKemEkBytes"))]
pub struct MlKemEncapKey(EncapsulationKey<MlKem768>);

impl MlKemEncapKey {
  pub(super) fn from_inner(inner: EncapsulationKey<MlKem768>) -> Self {
    Self(inner)
  }

  /// Parses a key from its encoding.
  ///
  /// # Errors
  ///
  /// Returns `InvalidEncapKey` when a coefficient reaches the modulus.
  pub fn from_bytes(bytes: &[u8; MLKEM_EK_LEN]) -> Result<Self, MlKemError> {
    EncapsulationKey::new(&Array::from(*bytes))
      .map(Self)
      .map_err(|_| MlKemError::InvalidEncapKey)
  }

  /// Emits the encoding.
  pub fn to_bytes(&self) -> [u8; MLKEM_EK_LEN] {
    self.0.to_bytes().0
  }
}

impl Debug for MlKemEncapKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "({})", self.to_bytes().as_hex())
  }
}

impl Eq for MlKemEncapKey {}

impl Hash for MlKemEncapKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

impl PartialEq for MlKemEncapKey {
  fn eq(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}

type_cvrt!(From<MlKemEncapKey> for MlKemEkBytes, |ek| {
  Self::from_bytes(ek.to_bytes())
});

type_cvrt!(TryFrom<MlKemEkBytes> for MlKemEncapKey, MlKemError, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<MlKemEncapKey> for EncapsulationKey<MlKem768>, |ek| {
  ek.0.clone()
});

type_cvrt!(From<EncapsulationKey<MlKem768>> for MlKemEncapKey, |inner| {
  Self(inner.clone())
});

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test code")]
mod tests {
  use super::*;
  use crate::tests::mlkem::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use rstest::rstest;

  #[rstest]
  fn encap_key_round_trips(alice_ek: MlKemEncapKey) {
    assert_eq!(MlKemEncapKey::from_bytes(&alice_ek.to_bytes()).unwrap(), alice_ek);
    assert_eq!(
      MlKemEncapKey::try_from(MlKemEkBytes::from(alice_ek.clone())).unwrap(),
      alice_ek
    );

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_ek);
  }

  #[rstest]
  fn backend_roundtrip(alice_ek: MlKemEncapKey) {
    let inner = EncapsulationKey::from(&alice_ek);
    assert_eq!(inner.to_bytes().as_slice(), alice_ek.to_bytes());
    assert_eq!(MlKemEncapKey::from(inner), alice_ek);
  }
}
