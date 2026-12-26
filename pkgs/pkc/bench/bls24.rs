//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks for BLS24-509, at the sizes the BLS12-381 benchmarks take.

use crate::common::bls::{sequential_ids, test_ikm, test_msg};

use dash_pkc::bls24::{Bls24PublicKey, Bls24SecretKey, Bls24SigShare, Bls24Signature};
use divan::{counter::ItemsCount, Bencher};
use getrandom::SysRng;
use rand_core::UnwrapErr;

/// Single signature creation.
#[divan::bench]
fn sign(bencher: Bencher) {
  let sk = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap();
  bencher
    .counter(ItemsCount::new(1u32))
    .bench(|| sk.sign_digest(&test_msg(42)));
}

/// Single signature verification.
#[divan::bench]
fn verify(bencher: Bencher) {
  let sk = Bls24SecretKey::from_ikm(&test_ikm(2)).unwrap();
  let msg = test_msg(99);
  let sig = sk.sign_digest(&msg);
  let pk = sk.public_key();
  bencher
    .counter(ItemsCount::new(1u32))
    .bench(|| pk.verify_digest(&msg, &sig));
}

/// Public key aggregation at various quorum sizes.
#[divan::bench(args = [2, 5, 25, 50, 100])]
fn aggregate_pk_n(bencher: Bencher, n: usize) {
  let pks: Vec<_> = (0..n)
    .map(|i| Bls24SecretKey::from_ikm(&test_ikm(i)).unwrap().public_key())
    .collect();
  let pk_refs: Vec<_> = pks.iter().collect();
  bencher
    .counter(ItemsCount::new(n))
    .bench(|| Bls24PublicKey::aggregate(&pk_refs));
}

/// Signature aggregation at various batch sizes.
#[divan::bench(args = [2, 10, 100])]
fn aggregate_sig_n(bencher: Bencher, n: usize) {
  let keys: Vec<_> = (0..n)
    .map(|i| Bls24SecretKey::from_ikm(&test_ikm(i)).unwrap())
    .collect();
  let sigs: Vec<_> = keys
    .iter()
    .enumerate()
    .map(|(i, key)| key.sign_digest(&test_msg(i)))
    .collect();
  let sig_refs: Vec<&Bls24Signature> = sigs.iter().collect();
  bencher
    .counter(ItemsCount::new(n))
    .bench(|| Bls24Signature::aggregate(&sig_refs));
}

/// N individual verifications in a loop.
#[divan::bench(args = [100, 1000])]
fn verify_n_individual(bencher: Bencher, n: usize) {
  let keys: Vec<_> = (0..n)
    .map(|i| Bls24SecretKey::from_ikm(&test_ikm(i)).unwrap())
    .collect();
  let msgs: Vec<[u8; 32]> = (0..n).map(test_msg).collect();
  let pks: Vec<_> = keys.iter().map(Bls24SecretKey::public_key).collect();
  let sigs: Vec<_> = keys.iter().zip(&msgs).map(|(key, msg)| key.sign_digest(msg)).collect();

  bencher.counter(ItemsCount::new(n)).bench(|| {
    for i in 0..n {
      let _ = pks[i].verify_digest(&msgs[i], &sigs[i]);
    }
  });
}

/// Fast aggregate verification over a shared message.
#[divan::bench(args = [10, 100, 1000])]
fn fast_verify_n(bencher: Bencher, n: usize) {
  let keys: Vec<_> = (0..n)
    .map(|i| Bls24SecretKey::from_ikm(&test_ikm(i)).unwrap())
    .collect();
  let msg = test_msg(42);
  let pks: Vec<_> = keys.iter().map(Bls24SecretKey::public_key).collect();
  let sigs: Vec<_> = keys.iter().map(|key| key.sign_digest(&msg)).collect();
  let sig_refs: Vec<&Bls24Signature> = sigs.iter().collect();
  let aggregate = Bls24Signature::aggregate(&sig_refs).unwrap();
  let pk_refs: Vec<_> = pks.iter().collect();

  bencher
    .counter(ItemsCount::new(n))
    .bench(|| aggregate.fast_verify_aggregates_digest(&msg, &pk_refs));
}

/// Public key serialization.
#[divan::bench]
fn ser_pk(bencher: Bencher) {
  let pk = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap().public_key();
  bencher.bench(|| pk.to_bytes());
}

/// Public key deserialization.
#[divan::bench]
fn deser_pk(bencher: Bencher) {
  let bytes = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap().public_key().to_bytes();
  bencher.bench(|| Bls24PublicKey::from_bytes(&bytes));
}

/// Signature serialization.
#[divan::bench]
fn ser_sig(bencher: Bencher) {
  let sig = Bls24SecretKey::from_ikm(&test_ikm(1))
    .unwrap()
    .sign_digest(&test_msg(0));
  bencher.bench(|| sig.to_bytes());
}

/// Signature deserialization.
#[divan::bench]
fn deser_sig(bencher: Bencher) {
  let bytes = Bls24SecretKey::from_ikm(&test_ikm(1))
    .unwrap()
    .sign_digest(&test_msg(0))
    .to_bytes();
  bencher.bench(|| Bls24Signature::from_bytes(&bytes));
}

/// Threshold secret key splitting at various quorum sizes.
#[divan::bench(args = [5, 10, 50])]
fn split_threshold(bencher: Bencher, n: usize) {
  let sk = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap();
  let threshold = n.div_ceil(2);
  let ids = sequential_ids(n);
  bencher
    .counter(ItemsCount::new(n))
    .bench(|| sk.split(threshold, &ids, &mut UnwrapErr(SysRng)));
}

/// Threshold signature recovery via Lagrange interpolation.
#[divan::bench(args = [3, 5, 10])]
fn recover_threshold(bencher: Bencher, threshold: usize) {
  let sk = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap();
  let ids = sequential_ids(threshold * 2);
  let shares = sk.split(threshold, &ids, &mut UnwrapErr(SysRng)).unwrap();
  let msg = test_msg(42);
  let sig_shares: Vec<_> = shares.iter().map(|share| share.sign_digest(&msg)).collect();
  let subset: Vec<&Bls24SigShare> = sig_shares.iter().take(threshold).collect();
  bencher
    .counter(ItemsCount::new(threshold))
    .bench(|| Bls24Signature::recover_shares(&subset));
}

/// Aggregate signatures over distinct messages, then verify.
#[divan::bench(args = [10, 100, 1000])]
fn verify_aggregated_block(bencher: Bencher, n: usize) {
  let keys: Vec<_> = (0..n)
    .map(|i| Bls24SecretKey::from_ikm(&test_ikm(i)).unwrap())
    .collect();
  let msgs: Vec<[u8; 32]> = (0..n).map(test_msg).collect();
  let pks: Vec<_> = keys.iter().map(Bls24SecretKey::public_key).collect();
  let sigs: Vec<_> = keys.iter().zip(&msgs).map(|(key, msg)| key.sign_digest(msg)).collect();
  let sig_refs: Vec<&Bls24Signature> = sigs.iter().collect();
  let aggregate = Bls24Signature::aggregate(&sig_refs).unwrap();
  let pk_refs: Vec<_> = pks.iter().collect();

  bencher
    .counter(ItemsCount::new(n))
    .bench(|| aggregate.verify_aggregates_digests(&msgs, &pk_refs));
}

/// Evaluating the master secret polynomial at a participant id, over a master
/// key of `n` coefficients.
#[divan::bench(args = [2, 5, 10])]
fn derive_share_n(bencher: Bencher, n: usize) {
  let master: Vec<_> = (0..n)
    .map(|i| Bls24SecretKey::from_ikm(&test_ikm(i)).unwrap())
    .collect();
  let master_refs: Vec<&Bls24SecretKey> = master.iter().collect();
  let id = sequential_ids(1)[0];

  bencher
    .counter(ItemsCount::new(n))
    .bench(|| Bls24SecretKey::derive_share(&master_refs, &id));
}

/// Verifying the shares of `n` dealers to one member against verification
/// vectors of `threshold` keys, apart for a batch of one and together above.
#[divan::bench(args = [(1, 67), (100, 67), (1, 240), (400, 240)], sample_count = 5)]
fn verify_batch_shares(bencher: Bencher, (n, threshold): (usize, usize)) {
  let sks: Vec<_> = (0..threshold)
    .map(|i| Bls24SecretKey::from_ikm(&test_ikm(i)).unwrap())
    .collect();
  let vvec: Vec<_> = sks.iter().map(Bls24SecretKey::public_key).collect();
  let id = sequential_ids(300)[299];
  let share = Bls24SecretKey::derive_share(&sks.iter().collect::<Vec<_>>(), &id).unwrap();
  let items = vec![(vvec.as_slice(), &share); n];
  bencher
    .counter(ItemsCount::new(n))
    .bench(|| Bls24PublicKey::verify_batch_shares(&id, &items, &mut UnwrapErr(SysRng)));
}

/// Verifying the signatures of `n` keys over one digest.
#[divan::bench(args = [1, 32, 100], sample_count = 10)]
fn verify_batch_digests(bencher: Bencher, n: usize) {
  let digest = test_msg(7);
  let signed: Vec<_> = (0..n)
    .map(|i| {
      let sk = Bls24SecretKey::from_ikm(&test_ikm(i)).unwrap();
      (sk.public_key(), sk.sign_digest(&digest))
    })
    .collect();
  let items: Vec<_> = signed.iter().map(|(pk, sig)| (pk, &digest, sig)).collect();
  bencher
    .counter(ItemsCount::new(n))
    .bench(|| Bls24Signature::verify_batch_digests(&items, &mut UnwrapErr(SysRng)));
}

/// Verifying the signatures of one key over `n` digests.
#[divan::bench(args = [32, 100], sample_count = 10)]
fn verify_batch_digests_one_key(bencher: Bencher, n: usize) {
  let sk = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap();
  let pk = sk.public_key();
  let digests: Vec<_> = (0..n).map(test_msg).collect();
  let sigs: Vec<_> = digests.iter().map(|digest| sk.sign_digest(digest)).collect();
  let items: Vec<_> = digests
    .iter()
    .zip(&sigs)
    .map(|(digest, sig)| (&pk, digest, sig))
    .collect();
  bencher
    .counter(ItemsCount::new(n))
    .bench(|| Bls24Signature::verify_batch_digests(&items, &mut UnwrapErr(SysRng)));
}

/// Sealing one envelope to one recipient, over a plaintext of `n` blocks.
#[divan::bench(args = [1, 2, 16])]
fn envelope_encrypt_n(bencher: Bencher, n: usize) {
  let pk = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap().public_key();
  let plaintext = vec![0x42u8; n * 16];
  let mut rng = UnwrapErr(SysRng);

  bencher
    .counter(ItemsCount::new(n))
    .bench_local(|| pk.encrypt_es_aes256gcm_hkdfsha256(&plaintext, b"", &mut rng));
}

/// Opening one envelope, paying for a DH exchange.
#[divan::bench(args = [1, 2, 16])]
fn envelope_decrypt_n(bencher: Bencher, n: usize) {
  let sk = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap();
  let plaintext = vec![0x42u8; n * 16];
  let envelope = sk
    .public_key()
    .encrypt_es_aes256gcm_hkdfsha256(&plaintext, b"", &mut UnwrapErr(SysRng))
    .unwrap();

  bencher
    .counter(ItemsCount::new(n))
    .bench(|| sk.decrypt_es_aes256gcm_hkdfsha256(&envelope, 0, b""));
}

/// Sealing one 32-byte share to each of `n` recipients.
#[divan::bench(args = [2, 10, 100])]
fn envelope_encrypt_multi_n(bencher: Bencher, n: usize) {
  let pks: Vec<_> = (0..n)
    .map(|i| Bls24SecretKey::from_ikm(&test_ikm(i)).unwrap().public_key())
    .collect();
  let pk_refs: Vec<&Bls24PublicKey> = pks.iter().collect();
  let plaintexts = vec![[0x42u8; 32]; n];
  let pt_refs: Vec<&[u8]> = plaintexts.iter().map(|p| p.as_slice()).collect();
  let mut rng = UnwrapErr(SysRng);

  bencher
    .counter(ItemsCount::new(n))
    .bench_local(|| Bls24PublicKey::encrypt_multi_es_aes256gcm_hkdfsha256(&pk_refs, &pt_refs, b"", &mut rng));
}

/// Proof of possession creation.
#[divan::bench]
fn prove_pop(bencher: Bencher) {
  let sk = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap();
  bencher.bench(|| sk.prove_possession());
}

/// Proof of possession verification.
#[divan::bench]
fn verify_pop(bencher: Bencher) {
  let sk = Bls24SecretKey::from_ikm(&test_ikm(1)).unwrap();
  let pop = sk.prove_possession();
  let pk = sk.public_key();
  bencher.bench(|| pk.verify_possession(&pop));
}
