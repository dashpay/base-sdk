//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Byte types of each BLS curve.

use crate::bls12::{Bls12PkBytes, Bls12SigBytes, Bls12SkBytes, BLS12_SK_LEN};
use crate::bls24::{Bls24PkBytes, Bls24SigBytes, Bls24SkBytes, BLS24_SK_LEN};
use crate::dh::{Bls12EsEnvelopeBytes, Bls12EsMultiEnvelopeBytes, Bls24EsEnvelopeBytes, Bls24EsMultiEnvelopeBytes};
use crate::sealed::Sealed;

#[cfg(feature = "codec")]
use dash_types::codec::{BaseCodec, SerBound};
#[cfg(feature = "codec")]
use dash_types::type_id::{TypeId, Unencodable};
use zeroize::ZeroizeOnDrop;

use core::fmt::Debug;
use core::hash::Hash;

/// Bytes that hold a value of a curve, which may or may not decode.
///
/// They encode under the `codec` feature, and serialize when `serde` is on
/// too.
pub trait BlsBytes: Clone + Debug + Eq + Hash + BlsWire + 'static {}

impl<T: Clone + Debug + Eq + Hash + BlsWire + 'static> BlsBytes for T {}

/// A multi-recipient envelope of the curve whose public keys are `K`.
pub trait BlsEnvelopes<K>: BlsBytes {
  /// The key that the sender encrypted under.
  fn sender_key(&self) -> &K;

  /// Replaces the key that the sender encrypted under.
  #[must_use]
  fn with_sender_key(self, key: K) -> Self;

  /// Number of recipients.
  fn recipients(&self) -> usize;
}

/// A BLS curve, named by its byte types.
pub trait BlsCurve: BlsMarker + Sealed + Clone + Copy + Debug + Eq + Hash + 'static {
  /// Compressed public key, null by default.
  type PkBytes: BlsBytes + Copy + Default + Ord;

  /// Compressed signature, null by default.
  type SigBytes: BlsBytes + Copy + Default;

  /// Big-endian public scalar.
  type Scalar: AsRef<[u8]> + for<'a> TryFrom<&'a [u8]> + Clone + Copy + Debug + Eq + Hash + BlsScalar + 'static;

  /// Big-endian secret scalar, wiped on drop.
  type SkBytes: AsRef<[u8]> + From<Self::Scalar> + Clone + Debug + Eq + ZeroizeOnDrop + 'static;

  /// Envelope to one recipient.
  type EsEnvelopeBytes: BlsBytes;

  /// Envelope to many recipients.
  type EsMultiEnvelopeBytes: BlsEnvelopes<Self::PkBytes>;
}

/// The BLS12-381 curve.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(TypeId, Unencodable))]
pub enum Bls12 {}

impl Sealed for Bls12 {}

impl BlsCurve for Bls12 {
  type PkBytes = Bls12PkBytes;
  type SigBytes = Bls12SigBytes;
  type Scalar = [u8; BLS12_SK_LEN];
  type SkBytes = Bls12SkBytes;
  type EsEnvelopeBytes = Bls12EsEnvelopeBytes;
  type EsMultiEnvelopeBytes = Bls12EsMultiEnvelopeBytes;
}

/// The BLS24-509 curve.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "codec", derive(TypeId, Unencodable))]
pub enum Bls24 {}

impl Sealed for Bls24 {}

impl BlsCurve for Bls24 {
  type PkBytes = Bls24PkBytes;
  type SigBytes = Bls24SigBytes;
  type Scalar = [u8; BLS24_SK_LEN];
  type SkBytes = Bls24SkBytes;
  type EsEnvelopeBytes = Bls24EsEnvelopeBytes;
  type EsMultiEnvelopeBytes = Bls24EsMultiEnvelopeBytes;
}

cfg_if::cfg_if! {
  if #[cfg(all(feature = "codec", feature = "serde"))] {
    /// Traits that the enabled features ask of [`BlsBytes`].
    #[doc(hidden)]
    pub trait BlsWire: BaseCodec + SerBound + TypeId + serde::Serialize + serde::de::DeserializeOwned {}

    impl<T: BaseCodec + SerBound + TypeId + serde::Serialize + serde::de::DeserializeOwned> BlsWire for T {}
  } else if #[cfg(feature = "codec")] {
    /// Traits that the enabled features ask of [`BlsBytes`].
    #[doc(hidden)]
    pub trait BlsWire: BaseCodec + SerBound + TypeId {}

    impl<T: BaseCodec + SerBound + TypeId> BlsWire for T {}
  } else {
    /// Traits that the enabled features ask of [`BlsBytes`].
    #[doc(hidden)]
    pub trait BlsWire {}

    impl<T> BlsWire for T {}
  }
}

cfg_if::cfg_if! {
  if #[cfg(feature = "codec")] {
    /// Traits that the enabled features ask of [`BlsCurve`].
    #[doc(hidden)]
    pub trait BlsMarker: TypeId {}

    impl<T: TypeId> BlsMarker for T {}

    /// Traits that the enabled features ask of [`BlsCurve::Scalar`].
    #[doc(hidden)]
    pub trait BlsScalar: BaseCodec {}

    impl<T: BaseCodec> BlsScalar for T {}
  } else {
    /// Traits that the enabled features ask of [`BlsCurve`].
    #[doc(hidden)]
    pub trait BlsMarker {}

    impl<T> BlsMarker for T {}

    /// Traits that the enabled features ask of [`BlsCurve::Scalar`].
    #[doc(hidden)]
    pub trait BlsScalar {}

    impl<T> BlsScalar for T {}
  }
}
