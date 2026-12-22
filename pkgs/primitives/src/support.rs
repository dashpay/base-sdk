//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Protocol support types for special transaction payloads.

use crate::hash_impl;

use dash_types::type_id::TypeId;
use dash_types::{enum_map, impl_num};

enum_map! {
  /// Revocation reason for provider update revocation.
  #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, TypeId)]
  pub enum RevocationReason, u16, Unknown {
    /// No specific reason.
    NotSpecified = 0 => "not_specified",
    /// The operator is ending its service.
    TerminationOfService = 1 => "termination_of_service",
    /// Key material has been compromised.
    CompromisedKeys = 2 => "compromised_keys",
    /// The operator is changing keys.
    ChangeOfKeys = 3 => "change_of_keys",
  }
}

impl_num!(RevocationReason, u16);

hash_impl!(RevocationReason);
