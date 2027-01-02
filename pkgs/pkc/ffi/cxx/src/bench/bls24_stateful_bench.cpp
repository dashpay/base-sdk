//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include "bench/util/bench.h"

#include <dashpay/pkc.hpp>
#include <dashpay/pkc/config.h>
#include <nanobench.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <future>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#if defined(DASHPKC_ENABLE_STATEFUL)

using dashpay::pkc::Bls24Context;
using dashpay::pkc::BlsResult;

namespace {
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
  const Bls24BenchVectors vectors{build_vectors(1, 0, rng)};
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
  const Bls24BenchVectors vectors{build_vectors(1, 0, rng)};
  constexpr size_t kLookups{20000};
  const size_t count{std::max(1U, std::thread::hardware_concurrency())};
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
 * Verifies fresh digests under one key.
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
    // A repeated digest would time the cache, so the benchmark ends first.
    const auto& [digest, sig]{sums.at(i++)};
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
    // A repeated digest would time the cache, so the benchmark ends first.
    const auto& [digest, sig]{sums.at(i++)};
    require(ctx.fast_verify_aggregates_digest(sig, digest, pks).has_value());
  });
}

/**
 * Sums a new list of a hundred keys, as the signers of a known set give it.
 *
 * @param[in,out] bench The bench.
 */
void aggregate_100_new_list(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{37};
  std::vector<Bls24PublicKey> pks;
  for (size_t i{0}; i < 101; ++i) {
    pks.push_back(random_key(rng).public_key().value());
  }
  bench.run([&] {
    // Each order of the keys is a new list to the cache of sums.
    rng.shuffle(pks);
    require(ctx.aggregate(std::span{pks}.first(100)).has_value());
  });
}

/**
 * Verifies one weighted batch whose items share their key or their digest,
 * every one uncached.
 *
 * @param[in,out] bench The bench.
 * @tparam one_digest   Whether every key signs one digest, or one key signs
 *                      every digest.
 */
template <bool one_digest>
void verify_batch_shared_64(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{38};
  constexpr size_t kBatchLen{64};
  constexpr size_t kBatches{32};
  Bls24BenchVectors vectors{build_vectors(kBatchLen, 0, rng)};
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
  size_t batch{0};
  bench.minEpochIterations(1).run([&] {
    const auto results{
      ctx.verify_batch_digests(vectors.pks, digests.at(batch), sigs.at(batch)).value()
    };
    ++batch;
    require(std::ranges::all_of(results, [](const auto& item) { return item.has_value(); }));
  });
}

/**
 * Verifies one weighted batch of sixty-four digests under thirty-two keys,
 * two digests to a key and every item uncached.
 *
 * @param[in,out] bench The bench.
 */
void verify_batch_two_per_key_64(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{40};
  constexpr size_t kBatchLen{64};
  constexpr size_t kBatches{32};
  const Bls24BenchVectors vectors{build_vectors(kBatchLen / 2, 0, rng)};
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
  size_t batch{0};
  bench.minEpochIterations(1).run([&] {
    const auto results{ctx.verify_batch_digests(pks, digests.at(batch), sigs.at(batch)).value()};
    ++batch;
    require(std::ranges::all_of(results, [](const auto& item) { return item.has_value(); }));
  });
}

void verify_batch_1000(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{35};
  const Bls24BenchVectors vectors{build_vectors(1000, 0, rng)};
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
 * @tparam one_key      Whether one key signs every digest, or each its own.
 */
template <bool one_key>
void async_verify_1000(ankerl::nanobench::Bench& bench)
{
  Bls24Context& ctx{context()};
  ankerl::nanobench::Rng rng{33};
  Bls24BenchVectors vectors{build_vectors(1000, 0, rng)};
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

/**
 * Derives the shares of sixteen fresh ids from a hundred coefficients
 * across the threads of the worker.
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
  BenchCase{"Stateful_Aggregate_100_NewList", aggregate_100_new_list},
  BenchCase{"Stateful_VerifyBatch_OneKey_64", verify_batch_shared_64<false>},
  BenchCase{"Stateful_VerifyBatch_OneDigest_64", verify_batch_shared_64<true>},
  BenchCase{"Stateful_VerifyBatch_TwoPerKey_64", verify_batch_two_per_key_64},
  BenchCase{"Stateful_VerifyBatch_1000", verify_batch_1000},
  BenchCase{"Stateful_AsyncVerify_1000_Threads", async_verify_1000<false>},
  BenchCase{"Stateful_AsyncVerify_1000_OneKey_Threads", async_verify_1000<true>},
  BenchCase{"Stateful_AsyncDeriveShares_16x100_Threads", async_derive_shares_16_threads},
};
} // namespace

std::span<const BenchCase> bls24_stateful_benches()
{
  return kStatefulBenches;
}

#else // defined(DASHPKC_ENABLE_STATEFUL)

std::span<const BenchCase> bls24_stateful_benches()
{
  return {};
}

#endif // defined(DASHPKC_ENABLE_STATEFUL)
