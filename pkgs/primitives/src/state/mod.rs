//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! State that a node derives from the blocks of a chain.

mod active;
mod commitment;
mod credit_pool;
mod deployment;
mod entry;
mod mn_list;
mod reward;
mod superblock;
#[cfg(all(test, feature = "serde"))]
#[expect(clippy::unwrap_used, reason = "test code")]
mod testing;

pub use commitment::{check_committed_state, CommittedStateInvalid};
pub use credit_pool::{CreditPool, CreditPoolInvalid};
pub use deployment::{
  deployment_threshold, deployment_window, is_signallable, is_signalling, DeploymentPeriod, DeploymentState,
  HardForkSignalInvalid, HardForkSignals,
};
pub use entry::SimplifiedMnListEntry;
pub use mn_list::SimplifiedMnList;
pub use reward::{is_superblock, masternode_share, platform_share, superblock_limit, BlockSubsidy};
pub use superblock::{check_superblock, SuperblockInvalid};
