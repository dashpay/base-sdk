//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for the `hke` (ELIP-0222) feature

use crate::common::hke::ALICE_DK;

use dash_pkc::hke::HkeDecapKey;

#[divan::bench]
fn expand(bencher: divan::Bencher) {
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| HkeDecapKey::from_bytes(&ALICE_DK).unwrap());
}
