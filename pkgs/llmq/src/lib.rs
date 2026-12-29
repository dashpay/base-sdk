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
mod curve;
mod data;
mod dkg;
mod member;
#[allow(unused_imports, reason = "ergonomic shim, exports may be unused")]
mod prelude;
mod qr_type;
mod relay;
mod rotation;
mod sign;
#[cfg(test)]
mod tests;
#[cfg(feature = "bls")]
mod vvec;

pub use bitset::{DynBitset, DynBitsetError, DynBitsetIterator};
pub use commitment::{QrBase, QrCommitment, QrCommitmentInvalid, QrHash, QrVvecHash};
#[cfg(feature = "bls")]
pub use curve::QrCurve;
pub use curve::QrEncoding;
pub use data::{QrDataInvalid, QrDataRequest, QrDataResponse, QrDataStatus};
pub use dkg::{DkgCommitment, DkgComplaint, DkgContribution, DkgJustification, DkgPhase, DkgReveal};
#[cfg(feature = "bls")]
pub use dkg::{DkgError, DkgMessage, DkgReceipt, DkgRecord, DkgTranscript};
pub use member::{select_members, QrMember, QrModifier};
pub use qr_type::QrType;
pub use relay::QrRecoveredSig;
pub use rotation::{rotated_members, QrCycle, QrQuarter, QrRemoved, QrRotationError, QrSkipMode, QrSnapshot, QrWalk};
pub use sign::{llmq_sig_hash, request_id, signing_quorum};
#[cfg(feature = "bls")]
pub use vvec::QrVvec;
