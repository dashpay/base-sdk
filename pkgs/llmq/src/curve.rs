//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Curves that quorums sign over.

#[cfg(feature = "bls")]
use crate::commitment::{QrCommitment, QrCommitmentInvalid};
#[cfg(feature = "bls")]
use crate::prelude::*;

#[cfg(feature = "bls")]
use dash_params::LlmqParams;
#[cfg(feature = "bls")]
use dash_pkc::bls::{Bls12, BlsCurve, BlsError, BlsKey, BlsScChia, BlsScIetf};
#[cfg(feature = "bls")]
use dash_pkc::bls12::Bls12PublicKey;
#[cfg(feature = "bls24")]
use dash_pkc::{bls::Bls24, bls24::Bls24PublicKey};
use dash_types::type_id::Unencodable;

/// Encoding of keys and signatures on the wire.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Unencodable)]
pub enum QrEncoding {
  /// Encoding of commitments before version 3.
  Legacy,
  /// Encoding of commitments from version 3 on.
  Current,
}

cfg_if::cfg_if! {
  if #[cfg(feature = "bls")] {
    /// A curve that quorums use.
    ///
    /// The members of a quorum sign its commitment together. On `Bls24`, verify
    /// the proof of possession of each member's key before that signature.
    ///
    /// Only a curve with quorums from before [`QrEncoding::Current`] needs more
    /// than its key type, to read and verify what they left behind.
    pub trait QrCurve: BlsCurve {
      /// Public key that quorums form and sign with.
      type Key: BlsKey<Curve = Self>;

      /// Decodes a key that `encoding` wrote.
      ///
      /// # Errors
      ///
      /// Returns `InvalidPublicKey` when the bytes hold no key.
      fn decode_key(encoding: QrEncoding, bytes: &Self::PkBytes) -> Result<Self::Key, BlsError> {
        match encoding {
          QrEncoding::Legacy => Err(BlsError::InvalidPublicKey),
          QrEncoding::Current => Self::Key::decode_pk(bytes),
        }
      }

      /// Whether the bytes are a key of [`QrEncoding::Legacy`], or null.
      fn is_legacy_pk(_: &Self::PkBytes) -> bool {
        false
      }

      /// Whether the bytes are a signature of [`QrEncoding::Legacy`], or null.
      fn is_legacy_sig(_: &Self::SigBytes) -> bool {
        false
      }

      /// Verifies the signatures of a commitment in [`QrEncoding::Legacy`],
      /// which the members with `keys` signed.
      ///
      /// # Errors
      ///
      /// Returns the key or signature that fails, or `BadVersion` on a curve
      /// without the encoding.
      fn verify_legacy(
        commitment: &QrCommitment<Self>,
        _: &LlmqParams,
        _: &[Self::Key],
      ) -> Result<(), QrCommitmentInvalid> {
        Err(QrCommitmentInvalid::BadVersion {
          version: commitment.version(),
        })
      }
    }

    impl QrCurve for Bls12 {
      type Key = Bls12PublicKey<BlsScIetf>;

      fn decode_key(encoding: QrEncoding, bytes: &Self::PkBytes) -> Result<Self::Key, BlsError> {
        match encoding {
          QrEncoding::Legacy => bytes.to::<BlsScChia>()?.to_scheme(),
          QrEncoding::Current => bytes.to(),
        }
      }

      fn is_legacy_pk(bytes: &Self::PkBytes) -> bool {
        bytes.is_canonical::<BlsScChia>()
      }

      fn is_legacy_sig(bytes: &Self::SigBytes) -> bool {
        bytes.is_canonical::<BlsScChia>()
      }

      fn verify_legacy(
        commitment: &QrCommitment<Self>,
        params: &LlmqParams,
        keys: &[Self::Key],
      ) -> Result<(), QrCommitmentInvalid> {
        use QrCommitmentInvalid as E;

        commitment.check_points()?;
        let digest = commitment.digest();
        let quorum_key = commitment.quorum_public_key().to::<BlsScChia>().map_err(E::BadPublicKey)?;
        let members_sig = commitment.members_sig().to::<BlsScChia>().map_err(E::BadMembersSig)?;
        let quorum_sig = commitment.quorum_sig().to().map_err(E::BadQuorumSig)?;

        let keys = keys.iter().map(Bls12PublicKey::to_scheme);
        let keys = keys.collect::<Result<Vec<Bls12PublicKey<BlsScChia>>, _>>().map_err(E::BadMemberKey)?;
        match (params.size, keys.as_slice()) {
          (1, [key]) => key.verify_digest(digest.as_bytes(), &members_sig),
          _ => members_sig.secure_verify_aggregates_digest(digest.as_bytes(), &keys.iter().collect::<Vec<_>>()),
        }
        .map_err(E::BadMembersSig)?;
        quorum_key.verify_digest(digest.as_bytes(), &quorum_sig).map_err(E::BadQuorumSig)
      }
    }
  }
}

#[cfg(feature = "bls24")]
impl QrCurve for Bls24 {
  type Key = Bls24PublicKey;
}
