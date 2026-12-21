//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include "bench/util/bench.h"

#include <dashpay/pkc.hpp>
#include <nanobench.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <future>
#include <span>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#if defined(ENABLE_DASHPKC_STATEFUL)

using dashpay::pkc::Bls24Context;
using dashpay::pkc::BlsResult;

namespace {
/**
 * Fails the benchmark when a check does not hold.
 *
 * @param[in] holds The check.
 */
void require(bool holds)
{
  if (!holds) {
    throw std::logic_error{"a benchmark check failed"};
  }
}

/** @return The context, opened. */
Bls24Context& context()
{
  require(Bls24Context::init().has_value());
  return Bls24Context::get();
}

/**
 * Builds the keys of many signers and one signature of all on each of many
 * digests, by the sum of their secret keys.
 *
 * @param[in] signers The count of signers.
 * @param[in] digests The count of digests.
 * @param[in,out] rng The generator.
 * @param[out] pks    The keys of the signers.
 * @param[out] sums   The digests and their aggregate signatures.
 */
void sign_many_digests(
  size_t signers,
  size_t digests,
  ankerl::nanobench::Rng& rng,
  std::vector<Bls24PublicKey>& pks,
  std::vector<std::pair<Digest, Bls24Signature>>& sums
)
{
  std::vector<Bls24SecretKey> sks;
  for (size_t i{0}; i < signers; ++i) {
    sks.push_back(random_key(rng));
    pks.push_back(sks.back().public_key().value());
  }
  const Bls24SecretKey sum{Bls24SecretKey::aggregate(sks).value()};
  for (size_t i{0}; i < digests; ++i) {
    const Digest digest{random_bytes<kBls24DigestLen>(rng)};
    sums.emplace_back(digest, sum.sign_digest(digest).value());
  }
}

void verify_cached(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{30};
  const BenchVectors vectors{build_vectors(1, 0, rng)};
  bench.run([&] {
    require(ctx.verify_digest(vectors.pks[0], vectors.digests[0], vectors.sigs[0]).has_value());
  });
}

/**
 * Finds one cached verification from many threads at once.
 *
 * @param[in,out] bench The bench.
 */
void verify_cached_threads(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{30};
  const BenchVectors vectors{build_vectors(1, 0, rng)};
  constexpr size_t kLookups{20000};
  const size_t count{std::thread::hardware_concurrency()};
  bench.batch(kLookups * count).minEpochIterations(1).run([&] {
    std::vector<std::jthread> threads;
    for (size_t t{0}; t < count; ++t) {
      threads.emplace_back([&] {
        for (size_t i{0}; i < kLookups; ++i) {
          require(ctx.verify_digest(vectors.pks[0], vectors.digests[0], vectors.sigs[0]).has_value()
          );
        }
      });
    }
  });
}

/**
 * Verifies fresh digests under one key, which its decoded form serves from
 * the second on.
 *
 * @param[in,out] bench The bench.
 */
void verify_one_key_new_digest(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{36};
  std::vector<Bls24PublicKey> pks;
  std::vector<std::pair<Digest, Bls24Signature>> sums;
  sign_many_digests(1, 2048, rng, pks, sums);
  size_t i{0};
  bench.run([&] {
    const auto& [digest, sig]{sums[i++ % sums.size()]};
    require(ctx.verify_digest(pks[0], digest, sig).has_value());
  });
}

void fast_verify_aggregated_100_cached(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{31};
  std::vector<Bls24PublicKey> pks;
  std::vector<std::pair<Digest, Bls24Signature>> sums;
  sign_many_digests(100, 1, rng, pks, sums);
  bench.run([&] {
    require(ctx.fast_verify_aggregates_digest(sums[0].second, sums[0].first, pks).has_value());
  });
}

void fast_verify_aggregated_100_new_digest(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{32};
  std::vector<Bls24PublicKey> pks;
  std::vector<std::pair<Digest, Bls24Signature>> sums;
  sign_many_digests(100, 2048, rng, pks, sums);
  size_t i{0};
  bench.run([&] {
    const auto& [digest, sig]{sums[i++ % sums.size()]};
    require(ctx.fast_verify_aggregates_digest(sig, digest, pks).has_value());
  });
}

/**
 * Sums a new list of a hundred keys the context parsed before, as the
 * signers of a known set give it.
 *
 * @param[in,out] bench The bench.
 */
void aggregate_100_known_keys(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{37};
  std::vector<Bls24PublicKey> pks;
  for (size_t i{0}; i < 101; ++i) {
    pks.push_back(random_key(rng).public_key().value());
  }
  require(ctx.warm(pks).has_value());
  bench.run([&] {
    // Each order of the keys is a new list to the cache of sums.
    rng.shuffle(pks);
    require(ctx.aggregate(std::span{pks}.first(100)).has_value());
  });
}

/**
 * Verifies one weighted batch whose items share their key or their digest,
 * every one uncached and by a key the context parsed before.
 *
 * @param[in,out] bench  The bench.
 * @param[in] one_digest Whether every key signs one digest, or one key signs
 *                       every digest.
 */
void verify_batch_shared_64(ankerl::nanobench::Bench& bench, bool one_digest)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{38};
  constexpr size_t kBatchLen{64};
  constexpr size_t kBatches{32};
  BenchVectors vectors{build_vectors(kBatchLen, 0, rng)};
  std::vector<std::vector<Digest>> digests(kBatches);
  std::vector<std::vector<Bls24Signature>> sigs(kBatches);
  for (size_t batch{0}; batch < kBatches; ++batch) {
    const Digest shared{random_bytes<kBls24DigestLen>(rng)};
    for (size_t i{0}; i < kBatchLen; ++i) {
      digests[batch].push_back(one_digest ? shared : random_bytes<kBls24DigestLen>(rng));
      const Bls24SecretKey& signer{vectors.sks[one_digest ? i : 0]};
      sigs[batch].push_back(signer.sign_digest(digests[batch].back()).value());
    }
  }
  if (!one_digest) {
    vectors.pks.assign(kBatchLen, vectors.pks[0]);
  }
  require(ctx.warm(vectors.pks).has_value());
  size_t batch{0};
  bench.minEpochIterations(1).run([&] {
    const size_t at{batch++ % kBatches};
    const auto results{ctx.verify_batch_digests(vectors.pks, digests[at], sigs[at]).value()};
    require(std::ranges::all_of(results, [](const auto& item) { return item.has_value(); }));
  });
}

void verify_batch_one_key_64(ankerl::nanobench::Bench& bench)
{
  verify_batch_shared_64(bench, false);
}

/**
 * Verifies one weighted batch of sixty-four digests under thirty-two keys
 * the context parsed before, two digests to a key and every item uncached.
 *
 * @param[in,out] bench The bench.
 */
void verify_batch_two_per_key_64(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{40};
  constexpr size_t kBatchLen{64};
  constexpr size_t kBatches{32};
  const BenchVectors vectors{build_vectors(kBatchLen / 2, 0, rng)};
  std::vector<Bls24PublicKey> pks;
  std::vector<std::vector<Digest>> digests(kBatches);
  std::vector<std::vector<Bls24Signature>> sigs(kBatches);
  for (size_t i{0}; i < kBatchLen; ++i) {
    pks.push_back(vectors.pks[i / 2]);
    for (size_t batch{0}; batch < kBatches; ++batch) {
      digests[batch].push_back(random_bytes<kBls24DigestLen>(rng));
      sigs[batch].push_back(vectors.sks[i / 2].sign_digest(digests[batch].back()).value());
    }
  }
  require(ctx.warm(pks).has_value());
  size_t batch{0};
  bench.minEpochIterations(1).run([&] {
    const size_t at{batch++ % kBatches};
    const auto results{ctx.verify_batch_digests(pks, digests[at], sigs[at]).value()};
    require(std::ranges::all_of(results, [](const auto& item) { return item.has_value(); }));
  });
}

void verify_batch_one_digest_64(ankerl::nanobench::Bench& bench)
{
  verify_batch_shared_64(bench, true);
}

void verify_batch_1000(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{35};
  const BenchVectors vectors{build_vectors(1000, 0, rng)};
  bench.minEpochIterations(1).run([&] {
    ctx.clear_caches();
    const auto results{
      ctx.verify_batch_digests(vectors.pks, vectors.digests, vectors.sigs).value()
    };
    require(std::ranges::all_of(results, [](const auto& item) { return item.has_value(); }));
  });
}

/**
 * Verifies a thousand signatures through the worker, every one uncached.
 *
 * @param[in,out] bench The bench.
 * @param[in] one_key   Whether one key signs every digest, or each its own.
 */
void async_verify_1000(ankerl::nanobench::Bench& bench, bool one_key)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{33};
  BenchVectors vectors{build_vectors(1000, 0, rng)};
  if (one_key) {
    vectors.pks.assign(vectors.pks.size(), vectors.pks[0]);
    for (size_t i{0}; i < vectors.sigs.size(); ++i) {
      vectors.sigs[i] = vectors.sks[0].sign_digest(vectors.digests[i]).value();
    }
  }
  ctx.worker().start(std::thread::hardware_concurrency());
  bench.minEpochIterations(1).run([&] {
    ctx.clear_caches();
    std::vector<std::future<BlsResult<void>>> results;
    for (size_t i{0}; i < vectors.pks.size(); ++i) {
      results.push_back(
        ctx.worker().async_verify_digest(vectors.pks[i], vectors.digests[i], vectors.sigs[i])
      );
    }
    for (auto& result : results) {
      require(result.get().has_value());
    }
  });
  ctx.worker().stop();
}

void async_verify_1000_threads(ankerl::nanobench::Bench& bench)
{
  async_verify_1000(bench, false);
}

void async_verify_1000_one_key_threads(ankerl::nanobench::Bench& bench)
{
  async_verify_1000(bench, true);
}

/**
 * Builds a thousand public keys.
 *
 * @return The keys.
 */
std::vector<Bls24PublicKey> thousand_keys()
{
  ankerl::nanobench::Rng rng{34};
  std::vector<Bls24PublicKey> pks;
  for (size_t i{0}; i < 1000; ++i) {
    pks.push_back(random_key(rng).public_key().value());
  }
  return pks;
}

void aggregate_1000(ankerl::nanobench::Bench& bench)
{
  const std::vector<Bls24PublicKey> pks{thousand_keys()};
  bench.run([&] { require(Bls24PublicKey::aggregate(pks).has_value()); });
}

void async_aggregate_1000_threads(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  const std::vector<Bls24PublicKey> pks{thousand_keys()};
  ctx.worker().start(std::thread::hardware_concurrency());
  bench.minEpochIterations(1).run([&] {
    ctx.clear_caches();
    require(ctx.worker().async_aggregate(pks).get().has_value());
  });
  ctx.worker().stop();
}

/**
 * Derives the share of a fresh id from a hundred coefficients.
 *
 * @param[in,out] bench The bench.
 * @param[in] stateful  Whether the context derives it, by the decoded
 *                      keys it holds.
 */
void derive_share_100(ankerl::nanobench::Bench& bench, bool stateful)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{39};
  std::vector<Bls24PublicKey> pks;
  for (size_t i{0}; i < 100; ++i) {
    pks.push_back(random_key(rng).public_key().value());
  }
  require(ctx.warm(pks).has_value());
  bench.minEpochIterations(1).run([&] {
    const BlsShareId id{random_id(rng)};
    require(
      (stateful ? ctx.derive_share(pks, id) : Bls24PublicKey::derive_share(pks, id)).has_value()
    );
  });
}

void derive_share_100_stateless(ankerl::nanobench::Bench& bench)
{
  derive_share_100(bench, false);
}

void derive_share_100_known_keys(ankerl::nanobench::Bench& bench)
{
  derive_share_100(bench, true);
}

/**
 * Derives the shares of sixteen fresh ids from a hundred coefficients the
 * context parsed before, across the threads of the worker.
 *
 * @param[in,out] bench The bench.
 */
void async_derive_shares_16_threads(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{41};
  std::vector<Bls24PublicKey> pks;
  for (size_t i{0}; i < 100; ++i) {
    pks.push_back(random_key(rng).public_key().value());
  }
  require(ctx.warm(pks).has_value());
  ctx.worker().start(std::thread::hardware_concurrency());
  bench.minEpochIterations(1).run([&] {
    std::vector<BlsShareId> ids;
    for (size_t i{0}; i < 16; ++i) {
      ids.push_back(random_id(rng));
    }
    const auto shares{ctx.worker().async_derive_shares(pks, ids).get()};
    require(std::ranges::all_of(shares, [](const auto& share) { return share.has_value(); }));
  });
  ctx.worker().stop();
}

//! The benchmarks of the stateful layer.
const std::array kStatefulBenches{
  BenchCase{"Stateful_Verify_Cached", verify_cached},
  BenchCase{"Stateful_Verify_Cached_Threads", verify_cached_threads},
  BenchCase{"Stateful_Verify_OneKey_NewDigest", verify_one_key_new_digest},
  BenchCase{"Stateful_FastVerifyAggregated_100_Cached", fast_verify_aggregated_100_cached},
  BenchCase{"Stateful_FastVerifyAggregated_100_NewDigest", fast_verify_aggregated_100_new_digest},
  BenchCase{"Stateful_Aggregate_100_KnownKeys", aggregate_100_known_keys},
  BenchCase{"Stateful_VerifyBatch_OneKey_64", verify_batch_one_key_64},
  BenchCase{"Stateful_VerifyBatch_OneDigest_64", verify_batch_one_digest_64},
  BenchCase{"Stateful_VerifyBatch_TwoPerKey_64", verify_batch_two_per_key_64},
  BenchCase{"Stateful_VerifyBatch_1000", verify_batch_1000},
  BenchCase{"Stateful_AsyncVerify_1000_Threads", async_verify_1000_threads},
  BenchCase{"Stateful_AsyncVerify_1000_OneKey_Threads", async_verify_1000_one_key_threads},
  BenchCase{"Stateful_Aggregate_1000", aggregate_1000},
  BenchCase{"Stateful_AsyncAggregate_1000_Threads", async_aggregate_1000_threads},
  BenchCase{"Stateful_DeriveShare_100", derive_share_100_stateless},
  BenchCase{"Stateful_DeriveShare_100_KnownKeys", derive_share_100_known_keys},
  BenchCase{"Stateful_AsyncDeriveShares_16x100_Threads", async_derive_shares_16_threads},
};
} // namespace

std::span<const BenchCase> bls24_stateful_benches()
{
  return kStatefulBenches;
}

#else // defined(ENABLE_DASHPKC_STATEFUL)

std::span<const BenchCase> bls24_stateful_benches()
{
  return {};
}

#endif // defined(ENABLE_DASHPKC_STATEFUL)
