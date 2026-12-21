//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Secret-holding codec implementation.

/// Generates `Encode` + `Decode` for a `BaseCodec` implementor whose
/// wire image is secret.
///
/// Stages through the wiping [`ArrEncoder`](crate::ArrEncoder) and
/// [`ArrDecoder`](crate::ArrDecoder), both sized by `$n` and capped at
/// [`MAX_ARR_SIZE`](crate::MAX_ARR_SIZE). For public material use
/// [`impl_type!`](crate::impl_type), the same generator over the growable
/// pair.
#[cfg(feature = "codec")]
#[macro_export]
macro_rules! impl_stype {
  (@parse [$($impl_generics:tt)*] $ty:ty, $n:expr, $err:ty) => {
    impl<$($impl_generics)*> $crate::__private::bitcoin_consensus_encoding::Encode for $ty {
      type Encoder<'e> = $crate::ArrEncoder<{ $n }>;
      fn encoder(&self) -> Self::Encoder<'_> {
        let mut buf = $crate::ArrayBuf::<{ $n }>::new();
        <$ty as $crate::codec::BaseCodec<$err>>::encode(self, &mut buf);
        $crate::ArrEncoder::new(buf)
      }
    }

    impl<$($impl_generics)*> $crate::__private::bitcoin_consensus_encoding::Decode for $ty {
      type Decoder = $crate::ArrDecoder<$ty, { $n }, $err>;
      fn decoder() -> Self::Decoder {
        $crate::ArrDecoder::new(<$ty as $crate::codec::BaseCodec<$err>>::decode)
      }
    }
  };
  (@parse [$($impl_generics:tt)*] $ty:ty, $n:expr) => {
    $crate::impl_stype!(
      @parse [$($impl_generics)*] $ty,
      $n,
      ::core::convert::Infallible
    );
  };
  (@parse [$($impl_generics:tt)*] $ty:ty) => {
    ::core::compile_error!(concat!(
      "impl_stype! needs the fixed width of ", stringify!($ty), ": write impl_stype!(", stringify!($ty), ", N)"
    ));
  };
  (for[$($generic:tt)*] $($args:tt)*) => {
    $crate::impl_stype!(@parse [$($generic)*] $($args)*);
  };
  ($($args:tt)*) => {
    $crate::impl_stype!(@parse [] $($args)*);
  };
}

/// The secret counterpart to [`impl_bytes!`](crate::impl_bytes), for a
/// fixed-size byte newtype whose contents are key material.
///
/// Same `BaseCodec` and `From<[u8; N]>`, staged through the wiping
/// [`ArrEncoder`](crate::ArrEncoder) rather than the growable
/// [`VecEncoder`](crate::VecEncoder).
#[cfg(feature = "codec")]
#[macro_export]
macro_rules! impl_sbytes {
  (@wire [$($g:tt)*] $ty:ty, $n:expr) => {
    $crate::impl_bytes!(@codec [$($g)*] $ty, $n);

    $crate::impl_stype!(@parse [$($g)*] $ty, $n);
  };
  (@parse [$($g:tt)*] $ty:ty, $n:expr) => {
    $crate::impl_sbytes!(@wire [$($g)*] $ty, $n);

    impl<$($g)*> ::core::convert::From<[u8; $n]> for $ty {
      fn from(bytes: [u8; $n]) -> Self { Self::from_bytes(bytes) }
    }
  };
  (for[$($generic:tt)*] $($args:tt)*) => {
    $crate::impl_sbytes!(@parse [$($generic)*] $($args)*);
  };
  ($($args:tt)*) => {
    $crate::impl_sbytes!(@parse [] $($args)*);
  };
}

/// The secret counterpart to [`derive_bytes!`](crate::derive_bytes), for a
/// fixed-size byte newtype holding key material.
///
/// Emits `Drop`, `ZeroizeOnDrop`, `is_null`, the `AsRef` pair, and a redacting
/// `Debug`/`Display`. `Zeroize`, `Clone` and `Eq`/`PartialEq` are left to the
/// type: only it knows which fields are secret, and equality must be
/// constant-time.
///
/// Withholds `Copy`, `Default`, `Ord`/`PartialOrd`/`Hash`, `From<Self> for
/// [u8; N]` and the hex `serde` pair, each because it either escapes the wipe
/// or reads the plaintext. Do *not* implement them.
#[macro_export]
macro_rules! derive_sbytes {
  (@parse [$($g:tt)*] $ty:ty, $n:expr) => {
    impl<$($g)*> ::core::ops::Drop for $ty {
      fn drop(&mut self) {
        <Self as $crate::__deps::zeroize::Zeroize>::zeroize(self);
      }
    }

    impl<$($g)*> $crate::__deps::zeroize::ZeroizeOnDrop for $ty {}

    impl<$($g)*> $ty {
      /// Returns `true` when every byte is zero.
      pub fn is_null(&self) -> bool {
        use $crate::__private::subtle::ConstantTimeEq as _;
        self.as_bytes().ct_eq(&[0u8; $n]).into()
      }
    }

    impl<$($g)*> ::core::fmt::Debug for $ty {
      fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        // `type_name` rather than `stringify!`, which cannot see the generics
        $crate::qtypestr(f, ::core::any::type_name::<Self>())?;
        f.write_str("(..)")
      }
    }

    impl<$($g)*> ::core::fmt::Display for $ty {
      fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        ::core::fmt::Debug::fmt(self, f)
      }
    }

    impl<$($g)*> ::core::convert::AsRef<[u8]> for $ty {
      fn as_ref(&self) -> &[u8] { self.as_bytes() }
    }

    impl<$($g)*> ::core::convert::AsRef<[u8; $n]> for $ty {
      fn as_ref(&self) -> &[u8; $n] { self.as_bytes() }
    }
  };
  (for[$($generic:tt)*] $($args:tt)*) => {
    $crate::derive_sbytes!(@parse [$($generic)*] $($args)*);
  };
  ($($args:tt)*) => {
    $crate::derive_sbytes!(@parse [] $($args)*);
  };
}

/// Declares a fixed-size secret byte newtype over `[u8; N]`, the secret
/// counterpart to [`make_bytes!`](crate::make_bytes).
///
/// A `for[..]` prefix takes type parameters, held in a `PhantomData` beside
/// the bytes, for a type that utilizes parameters for tagging without mutating
/// the inner structure.
///
/// An optional trailing word follows the width. Whether the bag carries a
/// wire image, `codec` (the default) or `nocodec`.
///
/// Invokes `impl_sbytes!` and [`derive_sbytes!`](crate::derive_sbytes). A
/// newtype that needs a validating constructor or its own trait set should
/// define itself and invoke those macros manually.
#[macro_export]
macro_rules! make_sbytes {
  (@parse [$($g:tt)*] $attrs:tt $name:ident $(<$($param:ident),+>)?, $n:expr, $enc:ident) => {
    $crate::make_bytes!(@decl [$($g)*] $attrs $name $(<$($param),+>)?, $n, $enc, impl_sbytes);

    $crate::derive_sbytes!(@parse [$($g)*] $name $(<$($param),+>)?, $n);

    $crate::make_bytes!(@accessors [$($g)*] $name $(<$($param),+>)?, $n, {
      /// Copies out the inner byte array.
      pub fn to_bytes(&self) -> $crate::__deps::zeroize::Zeroizing<[u8; $n]> {
        $crate::__deps::zeroize::Zeroizing::new(self.inner)
      }
    });

    impl<$($g)*> ::core::convert::From<[u8; $n]> for $name $(<$($param),+>)? {
      fn from(bytes: [u8; $n]) -> Self {
        Self::from_bytes(bytes)
      }
    }

    impl<$($g)*> $crate::__deps::zeroize::Zeroize for $name $(<$($param),+>)? {
      fn zeroize(&mut self) {
        $crate::__deps::zeroize::Zeroize::zeroize(&mut self.inner);
      }
    }

    impl<$($g)*> ::core::clone::Clone for $name $(<$($param),+>)? {
      fn clone(&self) -> Self {
        Self::from_bytes(self.inner)
      }
    }

    impl<$($g)*> ::core::cmp::Eq for $name $(<$($param),+>)? {}

    impl<$($g)*> ::core::cmp::PartialEq for $name $(<$($param),+>)? {
      fn eq(&self, other: &Self) -> bool {
        $crate::__private::subtle::ConstantTimeEq::ct_eq(&self.inner[..], &other.inner[..]).into()
      }
    }
  };
  (@parse [$($g:tt)*] $attrs:tt $name:ident $(<$($param:ident),+>)?, $n:expr) => {
    $crate::make_sbytes!(@parse [$($g)*] $attrs $name $(<$($param),+>)?, $n, codec);
  };
  ($(#[$attr:meta])* for[$($generic:tt)*] $name:ident<$($param:ident),+>, $($args:tt)*) => {
    $crate::make_sbytes!(@parse [$($generic)*] {$(#[$attr])*} $name<$($param),+>, $($args)*);
  };
  ($(#[$attr:meta])* $name:ident, $($args:tt)*) => {
    $crate::make_sbytes!(@parse [] {$(#[$attr])*} $name, $($args)*);
  };
}

/// The secret counterpart to [`dlgt_codec!`](crate::dlgt_codec), for an
/// operational type whose wire image is key material.
///
/// Same delegation through `$bytes`, staged through
/// [`impl_stype!`](crate::impl_stype)'s wiping pair rather than the growable
/// one, which would strand the plaintext in a heap buffer nothing wipes.
///
/// `$n` bounds the encoded width rather than fixing it: the staging buffer is
/// an [`ArrayBuf<$n>`](crate::ArrayBuf), so a narrower image is emitted as
/// written and a wider one panics on the overflowing write.
#[cfg(feature = "codec")]
#[macro_export]
macro_rules! dlgt_scodec {
  (@parse [$($impl_generics:tt)*] $ops:ty => $bytes:ty, $hash:ty, $err:ty, $n:expr) => {
    $crate::dlgt_codec!(@delegate [$($impl_generics)*] $ops => $bytes, $hash, $err);

    $crate::impl_stype!(@parse [$($impl_generics)*] $ops, $n, $err);
  };
  (for[$($generic:tt)*] $($args:tt)*) => {
    $crate::dlgt_scodec!(@parse [$($generic)*] $($args)*);
  };
  ($($args:tt)*) => {
    $crate::dlgt_scodec!(@parse [] $($args)*);
  };
}
