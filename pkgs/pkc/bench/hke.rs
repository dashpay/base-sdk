//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for the `hke` (ELIP-0222) feature

use crate::common::hke::ALICE_DK;

use dash_pkc::hke::HkeDecapKey;
use getrandom::SysRng;
use rand_core::UnwrapErr;

fn test_key() -> HkeDecapKey {
  HkeDecapKey::from_bytes(&ALICE_DK).unwrap()
}

#[divan::bench]
fn expand(bencher: divan::Bencher) {
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| HkeDecapKey::from_bytes(&ALICE_DK).unwrap());
}

#[divan::bench]
fn encapsulate(bencher: divan::Bencher) {
  let ek = test_key().encap_key();
  let mut rng = UnwrapErr(SysRng);
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench_local(|| ek.encapsulate(&mut rng));
}

#[divan::bench]
fn decapsulate(bencher: divan::Bencher) {
  let dk = test_key();
  let (_, capsule) = dk.encap_key().encapsulate(&mut UnwrapErr(SysRng));
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| dk.decapsulate(&capsule).unwrap());
}
