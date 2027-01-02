//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Long-living quorums that sign with a shared key.

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod bitset;
mod commitment;
#[allow(unused_imports, reason = "ergonomic shim, exports may be unused")]
mod prelude;
mod qr_type;
mod sign;

pub mod merkle;

pub use bitset::{DynBitset, DynBitsetError, DynBitsetIterator};
pub use commitment::{QrCommitment, QrHash, QrVvecHash};
pub use qr_type::QrType;
pub use sign::{llmq_sig_hash, request_id};
