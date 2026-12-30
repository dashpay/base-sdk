//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for blind signatures over both curves.

use crate::common::bls::test_msg;

use dash_pkc::bls::{BlsBlind, BlsBlindSk, BlsBlinding, BlsScIetf};
use dash_pkc::bls12::Bls12PublicKey;
use dash_pkc::bls24::Bls24PublicKey;
use divan::{counter::ItemsCount, Bencher};
use getrandom::SysRng;
use rand_core::UnwrapErr;

const DST: &[u8] = b"DASH-PKC-BENCH-BLIND";

/// Hashing of a message and its multiplication by a fresh factor.
#[divan::bench(types = [Bls12PublicKey<BlsScIetf>, Bls24PublicKey])]
fn blind<K: BlsBlind>(bencher: Bencher) {
  let pk = BlsBlindSk::<K>::generate(&mut UnwrapErr(SysRng)).unwrap().public_key();
  bencher
    .counter(ItemsCount::new(1u32))
    .bench_local(|| BlsBlinding::blind(&pk, DST, &test_msg(1), &mut UnwrapErr(SysRng)));
}

/// Answer of the signer to a blinded message.
#[divan::bench(types = [Bls12PublicKey<BlsScIetf>, Bls24PublicKey])]
fn sign_blinded<K: BlsBlind>(bencher: Bencher) {
  let sk = BlsBlindSk::<K>::generate(&mut UnwrapErr(SysRng)).unwrap();
  let (_, blinded) = BlsBlinding::blind(&sk.public_key(), DST, &test_msg(1), &mut UnwrapErr(SysRng)).unwrap();
  bencher.counter(ItemsCount::new(1u32)).bench_local(|| sk.sign(&blinded));
}

/// Unblinding of an answer, with the verification of its outcome.
#[divan::bench(types = [Bls12PublicKey<BlsScIetf>, Bls24PublicKey])]
fn unblind<K: BlsBlind>(bencher: Bencher) {
  let sk = BlsBlindSk::<K>::generate(&mut UnwrapErr(SysRng)).unwrap();
  let pk = sk.public_key();
  let (blinding, blinded) = BlsBlinding::blind(&pk, DST, &test_msg(1), &mut UnwrapErr(SysRng)).unwrap();
  let answer = sk.sign(&blinded).unwrap();
  bencher
    .counter(ItemsCount::new(1u32))
    .bench_local(|| blinding.unblind(&pk, DST, &test_msg(1), &answer));
}

/// Verification of an unblinded signature.
#[divan::bench(types = [Bls12PublicKey<BlsScIetf>, Bls24PublicKey])]
fn verify_unblinded<K: BlsBlind>(bencher: Bencher) {
  let sk = BlsBlindSk::<K>::generate(&mut UnwrapErr(SysRng)).unwrap();
  let pk = sk.public_key();
  let (blinding, blinded) = BlsBlinding::blind(&pk, DST, &test_msg(1), &mut UnwrapErr(SysRng)).unwrap();
  let sig = blinding
    .unblind(&pk, DST, &test_msg(1), &sk.sign(&blinded).unwrap())
    .unwrap();
  bencher
    .counter(ItemsCount::new(1u32))
    .bench_local(|| sig.verify(&pk, DST, &test_msg(1)));
}
