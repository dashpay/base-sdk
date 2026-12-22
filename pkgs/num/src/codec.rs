//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Codec and hashing macros for wire types.

/// Blanket `Hashable<Hash = Hash256>` via SHA256d of wire encoding.
///
/// Also asserts that the type implements `TypeId`, producing a
/// compile error if `#[derive(TypeId)]` was omitted.
#[macro_export]
macro_rules! hash_impl {
  ($($ty:ty),* $(,)?) => { $(
    impl $crate::__deps::dash_types::Hashable for $ty {
      type Hash = $crate::Hash256;

      fn hash(&self) -> Self::Hash {
        use $crate::__deps::dash_types::codec::BaseCodec;
        let mut buf = $crate::__private::alloc::vec::Vec::new();
        self.encode(&mut buf);
        <$crate::Hash256 as $crate::__deps::dash_types::Numeric>::from_lendian(
          $crate::__private::bitcoin_hashes::sha256d::Hash::hash(&buf).to_byte_array(),
        )
      }
    }

    const _: () = {
      fn _assert<T>()
      where
        T: $crate::__deps::dash_types::codec::BaseCodec,
        T: $crate::__deps::dash_types::type_id::TypeId,
      {
      }
      fn _check() { _assert::<$ty>(); }
    };
  )* };
}

/// Declares a flat struct with `new` and generates `BaseCodec` + `Encode` +
/// `Decode` over its fields, without `Hashable`.
///
/// The `$ty, $max, { fields }` form generates the codec alone, for
/// `codec_type!` and `codec_payload!` to build on. A field written
/// `field: limit` reads at most `limit` entries.
#[macro_export]
macro_rules! codec_base {
  (
    $(#[$attr:meta])*
    $vis:vis struct $name:ident {
      $($(#[$fattr:meta])* $fvis:vis $field:ident: $fty:ty),+ $(,)?
    }
  ) => {
    $crate::__deps::dash_types::impl_new! {
      $(#[$attr])*
      $vis struct $name {
        $($(#[$fattr])* $fvis $field: $fty),+
      }
    }

    $crate::codec_base!($name, $crate::__deps::dash_types::MAX_SER_SIZE, { $($field),+ });
  };
  ($ty:ty, $max:expr, { $($field:ident $(: $limit:expr)?),+ $(,)? }) => {
    $crate::__deps::dash_types::impl_vec!($ty, { $($field $(: $limit)?),+ });
    $crate::__deps::dash_types::impl_type!($ty, $max);
  };
}

/// Declares a flat struct with `new` and generates `BaseCodec` + `Encode` +
/// `Decode` + `Hashable` over its fields.
///
/// The `$ty, $max, { fields }` form generates the codec alone, for callers
/// that declare the struct themselves.
#[macro_export]
macro_rules! codec_type {
  (
    $(#[$attr:meta])*
    $vis:vis struct $name:ident {
      $($(#[$fattr:meta])* $fvis:vis $field:ident: $fty:ty),+ $(,)?
    }
  ) => {
    $crate::codec_base! {
      $(#[$attr])*
      $vis struct $name {
        $($(#[$fattr])* $fvis $field: $fty),+
      }
    }

    $crate::hash_impl!($name);
  };
  ($ty:ty, $max:expr, { $($field:ident),+ $(,)? }) => {
    $crate::codec_base!($ty, $max, { $($field),+ });
    $crate::hash_impl!($ty);
  };
}

#[cfg(test)]
mod tests {
  use crate::prelude::*;

  use dash_types::codec::{BaseCodec, DecodeError};
  use rstest::rstest;

  #[derive(Debug, PartialEq)]
  struct Bounded {
    tag: u8,
    items: Vec<u8>,
  }

  codec_base!(Bounded, dash_types::MAX_SER_SIZE, { tag, items: 2 });

  /// A field written `field: limit` reads up to `limit` entries and encodes
  /// them back, and a count above it is refused before any entry is read.
  #[rstest]
  #[case::empty(&[7, 0], Ok(vec![]))]
  #[case::at_the_limit(&[7, 2, 1, 2], Ok(vec![1, 2]))]
  #[case::over_the_limit(&[7, 3], Err(DecodeError::CompactSizeExceedsLimit { limit: 2, value: 3 }))]
  fn codec_base_bounds_a_limited_field(#[case] wire: &[u8], #[case] items: Result<Vec<u8>, DecodeError>) {
    let expected = items.map(|items| Bounded { tag: 7, items });
    assert_eq!(Bounded::decode(&mut &wire[..]), expected);
    if let Ok(value) = expected {
      let mut buf = Vec::new();
      value.encode(&mut buf);
      assert_eq!(buf, wire);
    }
  }
}
