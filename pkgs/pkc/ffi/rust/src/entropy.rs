//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Probe of the operating system's random source.

use crate::status::{code, Status};

use dash_pkc::rng::RngOs;
use rand_core::TryRng;

#[no_mangle]
pub extern "C" fn dashpkc_check_entropy() -> i32 {
  let mut probe = [0u8; 32];
  code(RngOs.try_fill_bytes(&mut probe).map_err(|_| Status::EntropyUnavailable))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_source_of_the_host_draws() {
    assert_eq!(dashpkc_check_entropy(), 0);
  }
}
