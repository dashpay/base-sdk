//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! SLH-DSA-SHA2-192s public key.

use super::public_bytes::{SlhDsaPkBytes, SLHDSA_PK_LEN};

#[cfg(feature = "codec")]
use dash_types::type_id::Unencodable;
use dash_types::{qtypestr, type_cvrt};
use hex_conservative::DisplayHex;
use hybrid_array::Array;
use slh_dsa::{Sha2_192s, VerifyingKey};

use core::fmt::{Debug, Formatter, Result as FmtResult};
use core::hash::{Hash, Hasher};

/// An SLH-DSA-SHA2-192s public key.
#[derive(Clone)]
#[cfg_attr(feature = "codec", derive(Unencodable))]
#[cfg_attr(feature = "serde", derive(::serde::Serialize, ::serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(into = "SlhDsaPkBytes", from = "SlhDsaPkBytes"))]
pub struct SlhDsaPublicKey(VerifyingKey<Sha2_192s>);

impl SlhDsaPublicKey {
  pub(super) fn from_inner(inner: VerifyingKey<Sha2_192s>) -> Self {
    Self(inner)
  }

  /// Parses a key from its encoding. Every encoding is a key.
  pub fn from_bytes(bytes: &[u8; SLHDSA_PK_LEN]) -> Self {
    Self(VerifyingKey::from(Array::from(*bytes)))
  }

  /// Emits the encoding.
  pub fn to_bytes(&self) -> [u8; SLHDSA_PK_LEN] {
    self.0.to_bytes().into()
  }
}

impl Debug for SlhDsaPublicKey {
  fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
    qtypestr(f, core::any::type_name::<Self>())?;
    write!(f, "({})", self.to_bytes().as_hex())
  }
}

impl Eq for SlhDsaPublicKey {}

impl Hash for SlhDsaPublicKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.to_bytes().hash(state);
  }
}

impl PartialEq for SlhDsaPublicKey {
  fn eq(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}

type_cvrt!(From<SlhDsaPublicKey> for SlhDsaPkBytes, |pk| {
  Self::from_bytes(pk.to_bytes())
});

type_cvrt!(From<SlhDsaPkBytes> for SlhDsaPublicKey, |bytes| {
  Self::from_bytes(bytes.as_bytes())
});

type_cvrt!(From<SlhDsaPublicKey> for VerifyingKey<Sha2_192s>, |pk| {
  pk.0.clone()
});

type_cvrt!(From<VerifyingKey<Sha2_192s>> for SlhDsaPublicKey, |inner| {
  Self(inner.clone())
});

#[cfg(test)]
mod tests {
  use super::*;
  use crate::tests::slhdsa::*;

  #[cfg(feature = "serde")]
  use dash_dev::assert_json_rt;
  use rstest::rstest;

  #[rstest]
  fn pk_round_trip(alice_pk: SlhDsaPublicKey) {
    assert_eq!(SlhDsaPublicKey::from_bytes(&alice_pk.to_bytes()), alice_pk);
    assert_eq!(SlhDsaPublicKey::from(SlhDsaPkBytes::from(alice_pk.clone())), alice_pk);

    #[cfg(feature = "serde")]
    assert_json_rt(&alice_pk);
  }

  #[rstest]
  fn backend_roundtrip(alice_pk: SlhDsaPublicKey) {
    let inner = VerifyingKey::from(&alice_pk);
    assert_eq!(inner.to_bytes().as_slice(), alice_pk.to_bytes());
    assert_eq!(SlhDsaPublicKey::from(inner), alice_pk);
  }
}
