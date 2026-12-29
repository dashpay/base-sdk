//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Scripting and addressing.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "codec")]
mod addrs;
mod collateral;
#[cfg(feature = "codec")]
mod error;
mod opcode;
#[cfg(feature = "codec")]
mod platform;
#[allow(unused_imports, reason = "ergonomic shim, exports may be unused")]
mod prelude;
mod sigops;

#[cfg(feature = "codec")]
pub use addrs::Recipient;
pub use collateral::{is_shared_collateral_script, SHARED_COLLATERAL_SCRIPT};
#[cfg(feature = "codec")]
pub use dash_pkc::__private::__EcdsaPkHash as PubKeyHash;
#[cfg(feature = "codec")]
pub use dash_types::__private::__ScriptHash as ScriptHash;
#[cfg(feature = "codec")]
pub use error::{ParseAddressError, ParsePlatformAddressError};
pub use opcode::Opcode;
pub use sigops::legacy_sigop_count;
