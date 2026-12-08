//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for the `slhdsa` (SLH-DSA-SHA2-192s) feature

use crate::common::slhdsa::ALICE_SK;

use dash_pkc::slhdsa::{SlhDsaPublicKey, SlhDsaSecretKey};

#[divan::bench]
fn keygen(bencher: divan::Bencher) {
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| SlhDsaSecretKey::from_bytes(&ALICE_SK));
}

#[divan::bench]
fn deser_public_key(bencher: divan::Bencher) {
  let bytes = SlhDsaSecretKey::from_bytes(&ALICE_SK).public_key().to_bytes();
  bencher
    .counter(divan::counter::ItemsCount::new(1u32))
    .bench(|| SlhDsaPublicKey::from_bytes(&bytes));
}
