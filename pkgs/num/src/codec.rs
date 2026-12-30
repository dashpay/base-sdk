//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Codec and hashing macros for wire types.

/// Blanket `Hashable<Hash = Hash256>` via SHA256d of wire encoding.
///
/// Also asserts that the type implements `TypeId`, producing a
/// compile error if `#[derive(TypeId)]` was omitted. A leading `for[..]`
/// declares the parameters of a generic type.
#[macro_export]
macro_rules! hash_impl {
  (@impl [$($impl_generics:tt)*] $ty:ty) => {
    impl<$($impl_generics)*> $crate::__deps::dash_types::Hashable for $ty {
      type Hash = $crate::Hash256;

      fn hash(&self) -> Self::Hash {
        let mut buf = $crate::__private::alloc::vec::Vec::new();
        $crate::__deps::dash_types::codec::BaseCodec::encode(self, &mut buf);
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
      fn _check<$($impl_generics)*>() { _assert::<$ty>(); }
    };
  };
  (for[$($generic:tt)*] $ty:ty) => {
    $crate::hash_impl!(@impl [$($generic)*] $ty);
  };
  ($($ty:ty),* $(,)?) => {
    $($crate::hash_impl!(@impl [] $ty);)*
  };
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
    $vis:vis struct $name:ident $(<$($g:ident: $bound:path),+ $(,)?>)? {
      $($(#[$fattr:meta])* $fvis:vis $field:ident: $fty:ty),+ $(,)?
    }
  ) => {
    $crate::__deps::dash_types::impl_new! {
      $(#[$attr])*
      $vis struct $name $(<$($g: $bound),+>)? {
        $($(#[$fattr])* $fvis $field: $fty),+
      }
    }

    $crate::codec_base!(
      @impl [$($($g: $bound),+)?] $name $(<$($g),+>)?,
      $crate::__deps::dash_types::MAX_SER_SIZE,
      { $($field),+ }
    );
  };
  (@impl $generics:tt $ty:ty, $max:expr, { $($field:ident $(: $limit:expr)?),+ $(,)? }) => {
    $crate::__deps::dash_types::impl_vec!(for $generics $ty, { $($field $(: $limit)?),+ });
    $crate::__deps::dash_types::impl_type!(for $generics $ty, $max);
  };
  ($ty:ty, $max:expr, $fields:tt) => {
    $crate::codec_base!(@impl [] $ty, $max, $fields);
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
    $vis:vis struct $name:ident $(<$($g:ident: $bound:path),+ $(,)?>)? {
      $($(#[$fattr:meta])* $fvis:vis $field:ident: $fty:ty),+ $(,)?
    }
  ) => {
    $crate::codec_base! {
      $(#[$attr])*
      $vis struct $name $(<$($g: $bound),+>)? {
        $($(#[$fattr])* $fvis $field: $fty),+
      }
    }

    $crate::hash_impl!(@impl [$($($g: $bound),+)?] $name $(<$($g),+>)?);
  };
  ($ty:ty, $max:expr, { $($field:ident),+ $(,)? }) => {
    $crate::codec_base!($ty, $max, { $($field),+ });
    $crate::hash_impl!($ty);
  };
}

#[cfg(test)]
mod tests {
  use crate::prelude::*;
  use crate::Hash256;

  use dash_types::codec::{BaseCodec, DecodeError};
  use dash_types::type_id::TypeId;
  use dash_types::{Hashable, Numeric};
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

  #[derive(TypeId)]
  struct Shadowed {
    tag: u8,
  }

  codec_type!(Shadowed, dash_types::MAX_SER_SIZE, { tag });

  impl Shadowed {
    #[expect(clippy::same_name_method, reason = "shadows the trait method on purpose")]
    fn encode(&self, buf: &mut Vec<u8>) {
      buf.push(!self.tag);
    }
  }

  trait Payload: BaseCodec + TypeId + 'static {}

  codec_type! {
  #[derive(Debug, Eq, PartialEq, TypeId)]
  struct Inner {
    value: u16,
  }
  }

  impl Payload for Inner {}

  codec_type! {
  #[derive(Debug, Eq, PartialEq, TypeId)]
  struct Outer<P: Payload> {
    tag: u8,
    payload: P,
  }
  }

  #[rstest]
  fn codec_type_covers_generic_structs() {
    let outer = Outer::new(7, Inner::new(0x0201));
    let mut buf = Vec::new();
    outer.encode(&mut buf);
    assert_eq!(buf, [7, 1, 2]);
    assert_eq!(Outer::decode(&mut buf.as_slice()), Ok(outer));
  }

  /// `hash_impl!` hashes the wire encoding of a type that has an `encode`
  /// method of its own.
  #[rstest]
  fn hash_covers_wire_encoding() {
    let value = Shadowed { tag: 7 };
    let mut shadow = Vec::new();
    value.encode(&mut shadow);
    assert_eq!(shadow, [!7]);
    let expected = bitcoin_hashes::sha256d::Hash::hash(&[7]).to_byte_array();
    assert_eq!(value.hash(), Hash256::from_lendian(expected));
  }
}
