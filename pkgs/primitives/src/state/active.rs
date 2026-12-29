//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Activation of consensus rules by height.

use bitcoin_units::BlockHeight;
use dash_params::{BuriedDeployment, Network};

/// Whether the rules of `deployment` hold for the block at `height`.
pub(super) fn is_active(network: Network, deployment: BuriedDeployment, height: BlockHeight) -> bool {
  height >= network.consensus().deployment_height(deployment)
}
