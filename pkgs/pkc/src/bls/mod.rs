//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Shared definitions between BLS curves.

mod curve;
mod error;
mod schemes;
mod share_id;
mod sig_id;

#[doc(hidden)]
pub use alias::*;
pub use curve::{Bls12, Bls24, BlsBytes, BlsCurve, BlsEnvelopes};
pub use error::BlsError;
pub use schemes::{BlsScChia, BlsScIetf, BlsSchemeId};
pub use share_id::{BlsShareId, BLS_ID_LEN};
pub use sig_id::BlsSigId;

cfg_if::cfg_if! {
  if #[cfg(any(feature = "bls12", feature = "bls24"))] {
    mod batch;
    mod key;
    mod wipe;

    pub(crate) use batch::{admit_share, verify_admitted, SharePoints};
    pub(crate) use key::{impl_key, scalar_from_hex};
    pub(crate) use wipe::wiped;

    pub use key::BlsKey;
  }
}

cfg_if::cfg_if! {
  if #[cfg(feature = "bls12")] {
    mod scheme_chia;
    mod scheme_ietf;
    pub(crate) mod scheme_ops;

    pub use scheme_ops::BlsScheme;
  }
}

#[doc(hidden)]
mod alias {
  // TODO(kwvg): retire aliases after downstream migration.
  pub use crate::bls12::{
    Bls12PkBytes as BlsPkBytes, Bls12PkHash as BlsPkHash, Bls12SigBytes as BlsSigBytes, Bls12SkBytes as BlsSkBytes,
    BLS12_PK_HASH_LEN as BLS_PK_HASH_LEN, BLS12_PK_LEN as BLS_PK_LEN, BLS12_SIG_LEN as BLS_SIG_LEN,
    BLS12_SK_LEN as BLS_SK_LEN,
  };
  #[cfg(feature = "bls12")]
  pub use crate::bls12::{
    Bls12PkShare as BlsPkShare, Bls12PointRepr as BlsPointRepr, Bls12PublicKey as BlsPublicKey,
    Bls12SecretKey as BlsSecretKey, Bls12SigShare as BlsSigShare, Bls12Signature as BlsSignature,
    Bls12SkShare as BlsSkShare, Fr, G1Affine, G2Affine, G1, G2,
  };
}
