//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Consensus rules that depend on the block.

use bitcoin_units::BlockHeight;
use dash_params::{BuriedDeployment, Network};
use dash_types::type_id::Unencodable;
use getset::CopyGetters;

/// The block that a transaction is checked for, which sets the rules that apply
/// to it. Deployments are active from the default heights of the network.
#[derive(Clone, Copy, CopyGetters, Debug, Eq, Hash, PartialEq, Unencodable)]
pub struct TxContext {
  /// Network of the block.
  #[getset(get_copy = "pub")]
  network: Network,
  /// Height of the block.
  #[getset(get_copy = "pub")]
  height: BlockHeight,
}

impl TxContext {
  /// The block at `height`.
  pub fn new(network: Network, height: BlockHeight) -> Self {
    Self { network, height }
  }

  /// Whether a deployment is active for the block.
  pub fn is_active(&self, deployment: BuriedDeployment) -> bool {
    self.height >= self.network.consensus().deployment_height(deployment)
  }

  /// Whether a deployment is active for the previous block.
  pub(crate) fn is_active_before(&self, deployment: BuriedDeployment) -> bool {
    self.height > self.network.consensus().deployment_height(deployment)
  }
}
