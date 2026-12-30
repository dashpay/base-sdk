//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Benchmarks of each curve, from the base field to the scheme.

#![expect(clippy::unwrap_used, reason = "benchmark setup")]

use bells::__private::{
  final_exponentiation, hash_to_g1, miller_loop, miller_loop_prepared, BaseField, Element, Fp24, Fp4, G2Prepared,
};
use bells::scheme::{PublicKey, SecretKey, Signature, Verifier};
use bells::util::MultiScalarMul;
use bells::{Bls24Params, G1, G2};
use dash_dev::rng::RngSeeded;
use divan::{black_box, Bencher};
use ff::Field;

/// An element of the base field that depends on `seed` alone.
fn fp<P: Bls24Params>(seed: u8) -> P::Fp {
  P::Fp::from_be_bytes_reduced(&[seed; 96])
}

/// A scalar of full width that depends on `seed` alone.
fn scalar<P: Bls24Params>(seed: u64) -> P::Fr {
  P::Fr::from(seed).invert().unwrap()
}

/// A secret key that depends on `seed` alone.
fn key<P: Bls24Params>(seed: usize) -> SecretKey<P> {
  SecretKey::key_gen(&[seed as u8; 32], None, b"").unwrap()
}

/// A pair of multiples of the generators of G1 and G2.
fn pair<P: Bls24Params>() -> (G1<P>, G2<P>) {
  (
    G1::base_point().times(&scalar::<P>(3)),
    G2::base_point().times(&scalar::<P>(5)),
  )
}

/// A Miller function, an element outside the cyclotomic subgroup.
fn miller_function<P: Bls24Params>() -> Fp24<P> {
  miller_loop(&[pair::<P>()])
}

fn fp_mul<P: Bls24Params>(bencher: Bencher) {
  let (a, b) = (fp::<P>(1), fp::<P>(2));
  bencher.bench(|| black_box(a) * black_box(b));
}

fn fp_square<P: Bls24Params>(bencher: Bencher) {
  let a = fp::<P>(1);
  bencher.bench(|| black_box(a).square());
}

/// A sum of `N` products of the base field, the step under the towers.
fn fp_sum_of_products<P: Bls24Params, const N: usize>(bencher: Bencher) {
  let pairs: [(P::Fp, P::Fp); N] =
    core::array::from_fn(|index| (fp::<P>(2 * index as u8 + 1), fp::<P>(2 * index as u8 + 2)));
  bencher.bench(|| P::Fp::sum_of_products(black_box(&pairs), &[]));
}

/// Coefficients of a Miller function, elements of `Fp4`.
fn fp4<P: Bls24Params>() -> [Fp4<P>; 6] {
  miller_function::<P>().coefficients()
}

fn fp4_mul<P: Bls24Params>(bencher: Bencher) {
  let a = fp4::<P>();
  bencher.bench(|| black_box(a[0]) * black_box(a[1]));
}

fn fp4_square<P: Bls24Params>(bencher: Bencher) {
  let a = fp4::<P>();
  bencher.bench(|| black_box(a[0]).square());
}

fn fp4_sum_of_two_products<P: Bls24Params>(bencher: Bencher) {
  let a = fp4::<P>();
  bencher.bench(|| Fp4::<P>::sum_of_two_products(black_box(a[0]), black_box(a[1]), black_box(a[2]), black_box(a[3])));
}

fn fp_invert<P: Bls24Params>(bencher: Bencher) {
  let a = fp::<P>(1);
  bencher.bench(|| black_box(a).invert());
}

fn fp_is_square<P: Bls24Params>(bencher: Bencher) {
  let a = fp::<P>(1);
  bencher.bench(|| black_box(a).is_square());
}

fn fp_sqrt<P: Bls24Params>(bencher: Bencher) {
  let a = fp::<P>(1).square();
  bencher.bench(|| black_box(a).sqrt());
}

fn fp24_mul<P: Bls24Params>(bencher: Bencher) {
  let a = miller_function::<P>();
  let b = a.square();
  bencher.bench(|| black_box(a) * black_box(b));
}

fn fp24_square<P: Bls24Params>(bencher: Bencher) {
  let a = miller_function::<P>();
  bencher.bench(|| black_box(a).square());
}

fn fp24_cyclotomic_square<P: Bls24Params>(bencher: Bencher) {
  let a = final_exponentiation(miller_function::<P>());
  bencher.bench(|| black_box(a).cyclotomic_square());
}

fn g1_mul<P: Bls24Params>(bencher: Bencher) {
  let (point, k) = (pair::<P>().0, scalar::<P>(7));
  bencher.bench(|| black_box(point).times(black_box(&k)));
}

fn g2_mul<P: Bls24Params>(bencher: Bencher) {
  let (point, k) = (pair::<P>().1, scalar::<P>(7));
  bencher.bench(|| black_box(point).times(black_box(&k)));
}

fn g1_mul_vartime<P: Bls24Params>(bencher: Bencher) {
  let (point, k) = (pair::<P>().0, scalar::<P>(7));
  bencher.bench(|| black_box(point).times_vartime(black_box(&k)));
}

fn g2_mul_vartime<P: Bls24Params>(bencher: Bencher) {
  let (point, k) = (pair::<P>().1, scalar::<P>(7));
  bencher.bench(|| black_box(point).times_vartime(black_box(&k)));
}

fn g1_decode<P: Bls24Params>(bencher: Bencher) {
  let bytes = pair::<P>().0.encode();
  bencher.bench(|| G1::<P>::decode(black_box(&bytes)));
}

fn g2_decode<P: Bls24Params>(bencher: Bencher) {
  let bytes = pair::<P>().1.encode();
  bencher.bench(|| G2::<P>::decode(black_box(&bytes)));
}

fn hash<P: Bls24Params>(bencher: Bencher) {
  bencher.bench(|| hash_to_g1::<P>(black_box(b"bench"), P::SIG_DST));
}

fn miller<P: Bls24Params>(bencher: Bencher) {
  let pairs = [pair::<P>()];
  bencher.bench(|| miller_loop(black_box(&pairs)));
}

/// The lines of a point of G2, which a caller derives once.
fn g2_prepare<P: Bls24Params>(bencher: Bencher) {
  let g2 = pair::<P>().1;
  bencher.bench(|| G2Prepared::new(black_box(&g2)));
}

/// The loop of a pair whose point of G2 comes prepared.
fn miller_prepared<P: Bls24Params>(bencher: Bencher) {
  let (g1, g2) = pair::<P>();
  let lines = G2Prepared::new(&g2);
  bencher.bench(|| miller_loop_prepared(black_box(&[(g1, &lines)]), &[]));
}

fn final_exp<P: Bls24Params>(bencher: Bencher) {
  let f = miller_function::<P>();
  bencher.bench(|| final_exponentiation(black_box(f)));
}

fn pairing<P: Bls24Params>(bencher: Bencher) {
  let pairs = [pair::<P>()];
  bencher.bench(|| final_exponentiation(miller_loop(black_box(&pairs))));
}

fn public_key<P: Bls24Params>(bencher: Bencher) {
  let sk = key::<P>(1);
  bencher.bench(|| black_box(&sk).public_key());
}

fn sign<P: Bls24Params>(bencher: Bencher) {
  let sk = key::<P>(1);
  bencher.bench(|| black_box(&sk).sign(black_box(b"bench")));
}

fn verify<P: Bls24Params>(bencher: Bencher) {
  let sk = key::<P>(1);
  let (pk, sig) = (sk.public_key(), sk.sign(b"bench"));
  bencher.bench(|| black_box(&pk).verify(black_box(b"bench"), black_box(&sig)));
}

/// Verify over the prepared lines of the generator of G2.
fn verify_prepared<P: Bls24Params>(bencher: Bencher) {
  let sk = key::<P>(1);
  let (pk, sig) = (sk.public_key(), sk.sign(b"bench"));
  let verifier = Verifier::new();
  bencher.bench(|| verifier.verify(black_box(&pk), black_box(b"bench"), black_box(&sig)));
}

/// AggregateVerify over `n` keys, each with its own message.
fn aggregate_verify<P: Bls24Params>(bencher: Bencher, n: usize) {
  let sks: Vec<SecretKey<P>> = (0..n).map(key).collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let pks: Vec<&PublicKey<P>> = pks.iter().collect();
  let messages: Vec<[u8; 8]> = (0..n as u64).map(u64::to_be_bytes).collect();
  let messages: Vec<&[u8]> = messages.iter().map(<[u8; 8]>::as_slice).collect();
  let sigs: Vec<Signature<P>> = sks.iter().zip(&messages).map(|(sk, m)| sk.sign(m)).collect();
  let sig = Signature::aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
  bencher.bench(|| black_box(&sig).aggregate_verify(black_box(&messages), black_box(&pks)));
}

/// FastAggregateVerify over `n` keys of one message.
fn fast_aggregate_verify<P: Bls24Params>(bencher: Bencher, n: usize) {
  let sks: Vec<SecretKey<P>> = (0..n).map(key).collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let pks: Vec<&PublicKey<P>> = pks.iter().collect();
  let sigs: Vec<Signature<P>> = sks.iter().map(|sk| sk.sign(b"bench")).collect();
  let sig = Signature::aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
  bencher.bench(|| black_box(&sig).fast_aggregate_verify(black_box(b"bench"), black_box(&pks)));
}

/// A batch of `n` keys, each with its own message and signature.
fn verify_batch<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  let sks: Vec<SecretKey<P>> = (0..n).map(key).collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let messages: Vec<[u8; 8]> = (0..n as u64).map(u64::to_be_bytes).collect();
  let sigs: Vec<Signature<P>> = sks.iter().zip(&messages).map(|(sk, m)| sk.sign(m)).collect();
  let items: Vec<(&PublicKey<P>, &[u8], &Signature<P>)> =
    (0..n).map(|i| (&pks[i], messages[i].as_slice(), &sigs[i])).collect();
  let mut rng = RngSeeded(1);
  bencher.bench_local(|| Signature::verify_batch(black_box(&items), &mut rng));
}

/// A batch of `n` messages under one key, as one signer gives it.
fn verify_batch_one_key<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  let sk = key::<P>(1);
  let pk = sk.public_key();
  let messages: Vec<[u8; 8]> = (0..n as u64).map(u64::to_be_bytes).collect();
  let sigs: Vec<Signature<P>> = messages.iter().map(|m| sk.sign(m)).collect();
  let items: Vec<_> = (0..n).map(|i| (&pk, messages[i].as_slice(), &sigs[i])).collect();
  let mut rng = RngSeeded(1);
  bencher.bench_local(|| Signature::verify_batch(black_box(&items), &mut rng));
}

/// A batch of `n` messages under keys that sign two each.
fn verify_batch_two_per_key<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  let sks: Vec<SecretKey<P>> = (0..n / 2).map(key).collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let messages: Vec<[u8; 8]> = (0..n as u64).map(u64::to_be_bytes).collect();
  let sigs: Vec<Signature<P>> = (0..n).map(|i| sks[i / 2].sign(&messages[i])).collect();
  let items: Vec<_> = (0..n)
    .map(|i| (&pks[i / 2], messages[i].as_slice(), &sigs[i]))
    .collect();
  let mut rng = RngSeeded(1);
  bencher.bench_local(|| Signature::verify_batch(black_box(&items), &mut rng));
}

/// A batch of `n` keys over one message, as the shares of a signature give
/// it.
fn verify_batch_one_message<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  let sks: Vec<SecretKey<P>> = (0..n).map(key).collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let sigs: Vec<Signature<P>> = sks.iter().map(|sk| sk.sign(b"bench")).collect();
  let items: Vec<_> = (0..n).map(|i| (&pks[i], b"bench".as_slice(), &sigs[i])).collect();
  let mut rng = RngSeeded(1);
  bencher.bench_local(|| Signature::verify_batch(black_box(&items), &mut rng));
}

/// A batch of `n` items that holds one failing signature, which halves find.
fn verify_batch_one_failure<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  let sk = key::<P>(1);
  let pk = sk.public_key();
  let messages: Vec<[u8; 8]> = (0..n as u64).map(u64::to_be_bytes).collect();
  let mut sigs: Vec<Signature<P>> = messages.iter().map(|m| sk.sign(m)).collect();
  sigs[n / 3] = sk.sign(b"another");
  let items: Vec<_> = (0..n).map(|i| (&pk, messages[i].as_slice(), &sigs[i])).collect();
  let mut rng = RngSeeded(1);
  bencher.bench_local(|| Signature::verify_batch(black_box(&items), &mut rng));
}

/// A batch of `n` items over `keys` keys in turn and `messages` messages in
/// turn, with `forged` forged signatures from the middle on.
fn verify_batch_mix<P: Bls24Params>(bencher: Bencher, n: usize, keys: usize, messages: usize, forged: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  let sks: Vec<SecretKey<P>> = (0..keys as u64)
    .map(|i| {
      let mut ikm = [0; 32];
      ikm[..8].copy_from_slice(&i.to_be_bytes());
      SecretKey::key_gen(&ikm, None, b"").unwrap()
    })
    .collect();
  let pks: Vec<PublicKey<P>> = sks.iter().map(SecretKey::public_key).collect();
  let messages: Vec<[u8; 8]> = (0..messages as u64).map(u64::to_be_bytes).collect();
  let mut sigs: Vec<Signature<P>> = (0..n)
    .map(|i| sks[i % keys].sign(&messages[i % messages.len()]))
    .collect();
  for i in (n / 2..n / 2 + forged).map(|i| i % n) {
    sigs[i] = Signature::from(-*sigs[i].as_point());
  }
  let items: Vec<_> = (0..n)
    .map(|i| (&pks[i % keys], messages[i % messages.len()].as_slice(), &sigs[i]))
    .collect();
  let mut rng = RngSeeded(1);
  bencher.bench_local(|| Signature::verify_batch(black_box(&items), &mut rng));
}

/// A batch of distinct keys whose last item repeats the first message.
fn verify_batch_one_repeat<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  verify_batch_mix::<P>(bencher, n, n, n - 1, 0);
}

/// A batch of 32 keys, each over many messages.
fn verify_batch_keys32<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  verify_batch_mix::<P>(bencher, n, 32, n, 0);
}

/// A batch of 32 keys with one forged signature.
fn verify_batch_keys32_forged<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  verify_batch_mix::<P>(bencher, n, 32, n, 1);
}

/// A batch of 32 keys whose signatures are all forged.
fn verify_batch_keys32_all_forged<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  verify_batch_mix::<P>(bencher, n, 32, n, n);
}

/// Recovery from `n` signature shares at ids of full width.
fn recover<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
{
  let point = hash_to_g1::<P>(b"bench", P::SIG_DST);
  let shares: Vec<(P::Fr, Signature<P>)> = (1..=n as u64)
    .map(|index| {
      let id = scalar::<P>(index + 1);
      let sig = point.times(&scalar::<P>(index + 0x100)).encode();
      (id, Signature::from_bytes(&sig).unwrap())
    })
    .collect();
  bencher.bench(|| Signature::recover(black_box(&shares)));
}

/// The key share of an id of full width from `n` coefficients.
fn derive_share<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  let pks: Vec<PublicKey<P>> = (0..n).map(|seed| key(seed).public_key()).collect();
  let pks: Vec<&PublicKey<P>> = pks.iter().collect();
  let id = scalar::<P>(9);
  bencher.bench(|| PublicKey::derive_share(black_box(&pks), black_box(&id)));
}

/// Sums of `n` products of distinct points and scalars of full width.
fn msm<P: Bls24Params, G: MultiScalarMul<Scalar = P::Fr>>(bencher: Bencher, step: G, n: usize) {
  let points: Vec<G> = (0..n)
    .scan(step, |point, _| Some(core::mem::replace(point, *point + step)))
    .collect();
  let scalars: Vec<P::Fr> = (0..n as u64).map(|index| scalar::<P>(index + 2)).collect();
  bencher.bench(|| G::msm_vartime(black_box(&points), black_box(&scalars)));
}

/// Sums of products over G1.
fn g1_msm<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G1<P>: MultiScalarMul<Scalar = P::Fr>,
{
  msm::<P, G1<P>>(bencher, pair::<P>().0, n);
}

/// Sums of products over G2.
fn g2_msm<P: Bls24Params>(bencher: Bencher, n: usize)
where
  G2<P>: MultiScalarMul<Scalar = P::Fr>,
{
  msm::<P, G2<P>>(bencher, pair::<P>().1, n);
}

/// Declares the benchmarks of the curve of `$params`.
macro_rules! curve {
  ($params:ty) => {
    curve!(@plain $params: fp_mul fp_square fp_invert fp_is_square fp_sqrt fp24_mul fp24_square fp24_cyclotomic_square);
    curve!(@plain $params: fp4_mul fp4_square fp4_sum_of_two_products);
    curve!(@plain $params: g1_mul g2_mul g1_mul_vartime g2_mul_vartime g1_decode g2_decode);
    curve!(@plain $params: hash g2_prepare miller miller_prepared final_exp pairing);
    curve!(@plain $params: public_key sign verify verify_prepared);
    curve!(@counted $params: [2, 4, 8] fp_sum_of_products);
    curve!(@sized $params: [1, 8, 64] aggregate_verify verify_batch);
    curve!(@sized $params: [8, 64] verify_batch_one_key verify_batch_one_message verify_batch_one_failure);
    curve!(@sized $params: [8, 64] verify_batch_two_per_key);
    curve!(@sized $params: [64] verify_batch_one_repeat verify_batch_keys32 verify_batch_keys32_forged);
    curve!(@sized $params: [64] verify_batch_keys32_all_forged);
    curve!(@sized $params: [8, 64] fast_aggregate_verify recover derive_share);
    curve!(@sized $params: [64, 240, 4096] g1_msm g2_msm);
  };
  (@plain $params:ty: $($name:ident)+) => {
    $(
      #[divan::bench]
      fn $name(bencher: divan::Bencher) {
        super::$name::<$params>(bencher);
      }
    )+
  };
  (@counted $params:ty: $consts:tt $($name:ident)+) => {
    $(
      #[divan::bench(consts = $consts)]
      fn $name<const N: usize>(bencher: divan::Bencher) {
        super::$name::<$params, N>(bencher);
      }
    )+
  };
  (@sized $params:ty: $args:tt $($name:ident)+) => {
    $(
      #[divan::bench(args = $args)]
      fn $name(bencher: divan::Bencher, n: usize) {
        super::$name::<$params>(bencher, n);
      }
    )+
  };
}

#[cfg(feature = "p509")]
mod p509 {
  curve!(bells::p509::Params);
}

fn main() {
  divan::main();
}
