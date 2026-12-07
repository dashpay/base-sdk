//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Operator macros shared by the groups and fields of any BLS curve.

/// Implements the reference and assigning forms of each by-value operator.
#[doc(hidden)]
#[macro_export]
macro_rules! __impl_ref_ops {
  ($name:ident: $($op:ident $method:ident $op_assign:ident $method_assign:ident),+ $(,)?) => {
    $(
      impl<'a> ::core::ops::$op<&'a Self> for $name {
        type Output = Self;

        fn $method(self, rhs: &'a Self) -> Self::Output {
          ::core::ops::$op::$method(self, *rhs)
        }
      }

      impl ::core::ops::$op_assign for $name {
        fn $method_assign(&mut self, rhs: Self) {
          *self = ::core::ops::$op::$method(*self, rhs);
        }
      }

      impl<'a> ::core::ops::$op_assign<&'a Self> for $name {
        fn $method_assign(&mut self, rhs: &'a Self) {
          *self = ::core::ops::$op::$method(*self, *rhs);
        }
      }
    )+
  };
}

/// Implements each iterator fold trait, by value and by reference, from an
/// operator and the value the fold starts at.
#[doc(hidden)]
#[macro_export]
macro_rules! __impl_folds {
  ($name:ident: $($fold:ident $method:ident $op:ident $op_method:ident $init:expr),+ $(,)?) => {
    $(
      impl<'a> ::core::iter::$fold<&'a Self> for $name {
        fn $method<I: ::core::iter::Iterator<Item = &'a Self>>(iter: I) -> Self {
          iter.fold($init, |acc, x| ::core::ops::$op::$op_method(acc, x))
        }
      }

      impl ::core::iter::$fold for $name {
        fn $method<I: ::core::iter::Iterator<Item = Self>>(iter: I) -> Self {
          iter.fold($init, |acc, x| ::core::ops::$op::$op_method(acc, x))
        }
      }
    )+
  };
}

/// Implements the reference, assigning, subtracting and summing operators of
/// a group from its by-value `Add` and `Neg`.
#[doc(hidden)]
#[macro_export]
macro_rules! __impl_group_ops {
  ($name:ident) => {
    impl ::core::ops::Sub for $name {
      type Output = Self;

      fn sub(self, rhs: Self) -> Self::Output {
        self + -rhs
      }
    }

    $crate::util::impl_ref_ops!($name: Add add AddAssign add_assign, Sub sub SubAssign sub_assign);
    $crate::util::impl_folds!($name: Sum sum Add add <Self as $crate::__private::group::Group>::identity());
  };
}
