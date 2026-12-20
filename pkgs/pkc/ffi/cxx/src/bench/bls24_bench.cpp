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
#include <cstddef>
#include <cstdint>
#include <set>
#include <span>
#include <stdexcept>
#include <vector>

using dashpay::pkc::Bls24SigShare;
using dashpay::pkc::Bls24SkShare;

BenchVectors build_vectors(size_t count, size_t invalid_count, ankerl::nanobench::Rng& rng)
{
  BenchVectors vectors;
  vectors.invalid.assign(count, false);
  std::fill_n(vectors.invalid.begin(), invalid_count, true);
  rng.shuffle(vectors.invalid);
  for (size_t i{0}; i < count; ++i) {
    vectors.sks.push_back(random_key(rng));
    vectors.pks.push_back(vectors.sks.back().public_key().value());
    vectors.digests.push_back(random_bytes<kBls24DigestLen>(rng));
    const Bls24SecretKey signer{
      vectors.invalid[i] ? random_key(rng) : vectors.sks.back().clone().value()
    };
    vectors.sigs.push_back(signer.sign_digest(vectors.digests.back()).value());
  }
  return vectors;
}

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

/**
 * Checks a verification against whether its signature should fail.
 *
 * @param[in] valid   Whether the signature verified.
 * @param[in] invalid Whether the signature should fail.
 */
void require_outcome(bool valid, bool invalid)
{
  require(valid != invalid);
}

void pk_aggregate(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{1};
  const std::array pks{random_key(rng).public_key().value(), random_key(rng).public_key().value()};
  bench.minEpochIterations(100).run([&] {
    ankerl::nanobench::doNotOptimizeAway(Bls24PublicKey::aggregate(pks).value());
  });
}

void sk_aggregate(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{2};
  const std::array sks{random_key(rng), random_key(rng)};
  bench.run([&] { ankerl::nanobench::doNotOptimizeAway(Bls24SecretKey::aggregate(sks).value()); });
}

void sig_aggregate(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{3};
  const Digest digest{random_bytes<kBls24DigestLen>(rng)};
  const std::array sigs{
    random_key(rng).sign_digest(digest).value(), random_key(rng).sign_digest(digest).value()
  };
  bench.run([&] { ankerl::nanobench::doNotOptimizeAway(Bls24Signature::aggregate(sigs).value()); });
}

void sign(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{4};
  const Bls24SecretKey sk{random_key(rng)};
  bench.minEpochIterations(100).run([&] {
    ankerl::nanobench::doNotOptimizeAway(sk.sign_digest(random_bytes<kBls24DigestLen>(rng)).value()
    );
  });
}

void verify(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{5};
  const BenchVectors vectors{build_vectors(1000, 10, rng)};
  size_t i{0};
  bench.minEpochIterations(20).run([&] {
    const bool valid{vectors.pks[i].verify_digest(vectors.digests[i], vectors.sigs[i]).has_value()};
    require_outcome(valid, vectors.invalid[i]);
    i = (i + 1) % vectors.pks.size();
  });
}

void verify_large_block(ankerl::nanobench::Bench& bench, size_t count, size_t epoch_iterations)
{
  ankerl::nanobench::Rng rng{6};
  const BenchVectors vectors{build_vectors(count, 0, rng)};
  bench.minEpochIterations(epoch_iterations).run([&] {
    for (size_t i{0}; i < vectors.pks.size(); ++i) {
      require(vectors.pks[i].verify_digest(vectors.digests[i], vectors.sigs[i]).has_value());
    }
  });
}

void verify_large_block_100(ankerl::nanobench::Bench& bench)
{
  verify_large_block(bench, 100, 10);
}

void verify_large_block_1000(ankerl::nanobench::Bench& bench)
{
  verify_large_block(bench, 1000, 1);
}

void verify_large_block_self_aggregated(
  ankerl::nanobench::Bench& bench, size_t count, size_t epoch_iterations
)
{
  ankerl::nanobench::Rng rng{7};
  const BenchVectors vectors{build_vectors(count, 0, rng)};
  bench.minEpochIterations(epoch_iterations).run([&] {
    const Bls24Signature aggregate{Bls24Signature::aggregate(vectors.sigs).value()};
    require(aggregate.verify_aggregates_digests(vectors.digests, vectors.pks).has_value());
  });
}

void verify_large_block_self_aggregated_100(ankerl::nanobench::Bench& bench)
{
  verify_large_block_self_aggregated(bench, 100, 10);
}

void verify_large_block_self_aggregated_1000(ankerl::nanobench::Bench& bench)
{
  verify_large_block_self_aggregated(bench, 1000, 2);
}

void verify_large_aggregated_block(
  ankerl::nanobench::Bench& bench, size_t count, size_t epoch_iterations
)
{
  ankerl::nanobench::Rng rng{8};
  const BenchVectors vectors{build_vectors(count, 0, rng)};
  const Bls24Signature aggregate{Bls24Signature::aggregate(vectors.sigs).value()};
  bench.minEpochIterations(epoch_iterations).run([&] {
    require(aggregate.verify_aggregates_digests(vectors.digests, vectors.pks).has_value());
  });
}

void verify_large_aggregated_block_100(ankerl::nanobench::Bench& bench)
{
  verify_large_aggregated_block(bench, 100, 10);
}

void verify_large_aggregated_block_1000(ankerl::nanobench::Bench& bench)
{
  verify_large_aggregated_block(bench, 1000, 1);
}

void verify_large_aggregated_block_1000_pre_verified(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{9};
  const BenchVectors vectors{build_vectors(1000, 0, rng)};
  const Bls24Signature aggregate{Bls24Signature::aggregate(vectors.sigs).value()};
  std::set<size_t> verified;
  while (verified.size() < 900) {
    verified.insert(rng.bounded(static_cast<uint32_t>(vectors.pks.size())));
  }
  bench.minEpochIterations(10).run([&] {
    std::vector<Bls24PublicKey> pks;
    std::vector<Digest> digests;
    Bls24Signature rest{aggregate};
    for (size_t i{0}; i < vectors.pks.size(); ++i) {
      if (verified.contains(i)) {
        rest = rest.sub_insecure(vectors.sigs[i]).value();
      } else {
        pks.push_back(vectors.pks[i]);
        digests.push_back(vectors.digests[i]);
      }
    }
    require(rest.verify_aggregates_digests(digests, pks).has_value());
  });
}

void verify_batched(ankerl::nanobench::Bench& bench)
{
  constexpr size_t kBatchLen{16};
  ankerl::nanobench::Rng rng{10};
  const BenchVectors vectors{build_vectors(1000, 10, rng)};
  size_t start{0};
  size_t call{0};
  bench.minEpochIterations(1000).run([&] {
    if (++call % kBatchLen != 0) {
      return;
    }
    std::vector<Bls24PublicKey> pks;
    std::vector<Digest> digests;
    std::vector<Bls24Signature> sigs;
    for (size_t k{0}; k < kBatchLen; ++k) {
      const size_t i{(start + k) % vectors.pks.size()};
      pks.push_back(vectors.pks[i]);
      digests.push_back(vectors.digests[i]);
      sigs.push_back(vectors.sigs[i]);
    }
    const Bls24Signature aggregate{Bls24Signature::aggregate(sigs).value()};
    const bool batch_valid{aggregate.verify_aggregates_digests(digests, pks).has_value()};
    for (size_t k{0}; k < kBatchLen; ++k) {
      const bool valid{batch_valid || pks[k].verify_digest(digests[k], sigs[k]).has_value()};
      require_outcome(valid, vectors.invalid[(start + k) % vectors.pks.size()]);
    }
    start = (start + kBatchLen) % vectors.pks.size();
  });
}

/**
 * Verifies the signatures of a block in one weighted batch.
 *
 * @param[in,out] bench The bench.
 * @param[in] count     The count of signatures.
 */
void verify_batch(ankerl::nanobench::Bench& bench, size_t count)
{
  ankerl::nanobench::Rng rng{22};
  const BenchVectors vectors{build_vectors(count, 0, rng)};
  bench.run([&] {
    const auto results{
      Bls24Signature::verify_batch_digests(vectors.pks, vectors.digests, vectors.sigs).value()
    };
    require(std::ranges::all_of(results, [](const auto& item) { return item.has_value(); }));
  });
}

void verify_batch_100(ankerl::nanobench::Bench& bench)
{
  verify_batch(bench, 100);
}

/**
 * Verifies one weighted batch whose items share their key or their digest.
 *
 * @param[in,out] bench  The bench.
 * @param[in] count      The count of signatures.
 * @param[in] one_digest Whether every key signs one digest, or one key signs
 *                       every digest.
 * @param[in] failures   The count of signatures that fail.
 */
void verify_batch_shared(
  ankerl::nanobench::Bench& bench, size_t count, bool one_digest, size_t failures
)
{
  ankerl::nanobench::Rng rng{23};
  BenchVectors vectors{build_vectors(count, 0, rng)};
  for (size_t i{0}; i < count; ++i) {
    if (one_digest) {
      vectors.digests[i] = vectors.digests[0];
    } else {
      vectors.pks[i] = vectors.pks[0];
    }
    const Bls24SecretKey& signer{vectors.sks[one_digest ? i : 0]};
    // A signature over another digest fails.
    const Digest& signed_digest{vectors.digests[i < failures ? (i + 1) % count : i]};
    vectors.sigs[i] =
      signer.sign_digest(one_digest && i < failures ? Digest{} : signed_digest).value();
  }
  bench.run([&] {
    const auto results{
      Bls24Signature::verify_batch_digests(vectors.pks, vectors.digests, vectors.sigs).value()
    };
    for (size_t i{0}; i < count; ++i) {
      require_outcome(results[i].has_value(), i < failures);
    }
  });
}

void verify_batch_one_key_64(ankerl::nanobench::Bench& bench)
{
  verify_batch_shared(bench, 64, false, 0);
}

void verify_batch_one_digest_64(ankerl::nanobench::Bench& bench)
{
  verify_batch_shared(bench, 64, true, 0);
}

void verify_batch_one_key_64_one_failure(ankerl::nanobench::Bench& bench)
{
  verify_batch_shared(bench, 64, false, 1);
}

/**
 * Verifies one weighted batch of sixty-four digests under thirty-two keys,
 * two digests to a key.
 *
 * @param[in,out] bench The bench.
 */
void verify_batch_two_per_key_64(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{24};
  BenchVectors vectors{build_vectors(64, 0, rng)};
  for (size_t i{1}; i < vectors.pks.size(); i += 2) {
    vectors.pks[i] = vectors.pks[i - 1];
    vectors.sigs[i] = vectors.sks[i - 1].sign_digest(vectors.digests[i]).value();
  }
  bench.run([&] {
    const auto results{
      Bls24Signature::verify_batch_digests(vectors.pks, vectors.digests, vectors.sigs).value()
    };
    require(std::ranges::all_of(results, [](const auto& item) { return item.has_value(); }));
  });
}

void sk_to_bytes(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{11};
  const Bls24SecretKey sk{random_key(rng)};
  bench.run([&] {
    const std::span<const uint8_t> bytes{sk.as_bytes()};
    ankerl::nanobench::doNotOptimizeAway(std::vector<uint8_t>(bytes.begin(), bytes.end()));
  });
}

void pk_to_bytes(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{12};
  const Bls24PublicKey pk{random_key(rng).public_key().value()};
  bench.run([&] { ankerl::nanobench::doNotOptimizeAway(pk.to_bytes()); });
}

void sig_to_bytes(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{13};
  const Bls24Signature sig{random_key(rng).sign_digest(random_bytes<kBls24DigestLen>(rng)).value()};
  bench.run([&] { ankerl::nanobench::doNotOptimizeAway(sig.to_bytes()); });
}

void pk_from_bytes(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{14};
  const auto bytes{random_key(rng).public_key().value().to_bytes()};
  bench.run([&] { ankerl::nanobench::doNotOptimizeAway(Bls24PublicKey::from_bytes(bytes).value()); }
  );
}

void sig_from_bytes(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{15};
  const auto bytes{
    random_key(rng).sign_digest(random_bytes<kBls24DigestLen>(rng)).value().to_bytes()
  };
  bench.run([&] { ankerl::nanobench::doNotOptimizeAway(Bls24Signature::from_bytes(bytes).value()); }
  );
}

void sig_aggregate_1000(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{16};
  const BenchVectors vectors{build_vectors(1000, 0, rng)};
  bench.run([&] {
    ankerl::nanobench::doNotOptimizeAway(Bls24Signature::aggregate(vectors.sigs).value());
  });
}

void verify_possession(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{17};
  const Bls24SecretKey sk{random_key(rng)};
  const Bls24PublicKey pk{sk.public_key().value()};
  const Bls24Signature pop{sk.prove_possession().value()};
  bench.run([&] { require(pk.verify_possession(pop).has_value()); });
}

/**
 * Recovers a signature from the shares of as many members as it takes.
 *
 * @param[in,out] bench The bench.
 * @param[in] threshold The count of shares a signature takes.
 */
void recover(ankerl::nanobench::Bench& bench, size_t threshold)
{
  ankerl::nanobench::Rng rng{18};
  std::vector<Bls24SecretKey> coefficients;
  for (size_t i{0}; i < threshold; ++i) {
    coefficients.push_back(random_key(rng));
  }
  const Digest digest{random_bytes<kBls24DigestLen>(rng)};
  std::vector<Bls24SigShare> shares;
  for (size_t i{0}; i < threshold; ++i) {
    const BlsShareId id{random_id(rng)};
    const Bls24SkShare share{id, Bls24SecretKey::derive_share(coefficients, id).value()};
    shares.push_back(share.sign_digest(digest).value());
  }
  const Bls24Signature expected{coefficients.front().sign_digest(digest).value()};
  bench.run([&] { require(Bls24Signature::recover_shares(shares).value() == expected); });
}

void recover_45(ankerl::nanobench::Bench& bench)
{
  recover(bench, 45);
}

void recover_67(ankerl::nanobench::Bench& bench)
{
  recover(bench, 67);
}

void recover_240(ankerl::nanobench::Bench& bench)
{
  recover(bench, 240);
}

/**
 * Builds the signatures of many members on one digest, which the members of a
 * quorum sign under its final commitment.
 *
 * @param[in] count   The count of members.
 * @param[in,out] rng The generator.
 * @param[out] digest The digest.
 * @param[out] pks    The public keys of the members.
 *
 * @return The signatures of the members.
 */
std::vector<Bls24Signature> sign_one_digest(
  size_t count, ankerl::nanobench::Rng& rng, Digest& digest, std::vector<Bls24PublicKey>& pks
)
{
  digest = random_bytes<kBls24DigestLen>(rng);
  std::vector<Bls24Signature> sigs;
  for (size_t i{0}; i < count; ++i) {
    const Bls24SecretKey sk{random_key(rng)};
    pks.push_back(sk.public_key().value());
    sigs.push_back(sk.sign_digest(digest).value());
  }
  return sigs;
}

void aggregate_one_digest_400(ankerl::nanobench::Bench& bench)
{
  ankerl::nanobench::Rng rng{19};
  Digest digest{};
  std::vector<Bls24PublicKey> pks;
  const std::vector<Bls24Signature> sigs{sign_one_digest(400, rng, digest, pks)};
  bench.run([&] { ankerl::nanobench::doNotOptimizeAway(Bls24Signature::aggregate(sigs).value()); });
}

/**
 * Verifies the aggregate of many members' signatures on one digest.
 *
 * @param[in,out] bench The bench.
 * @param[in] count     The count of members.
 */
void fast_verify_aggregated(ankerl::nanobench::Bench& bench, size_t count)
{
  ankerl::nanobench::Rng rng{20};
  Digest digest{};
  std::vector<Bls24PublicKey> pks;
  const Bls24Signature aggregate{
    Bls24Signature::aggregate(sign_one_digest(count, rng, digest, pks)).value()
  };
  bench.run([&] { require(aggregate.fast_verify_aggregates_digest(digest, pks).has_value()); });
}

void fast_verify_aggregated_100(ankerl::nanobench::Bench& bench)
{
  fast_verify_aggregated(bench, 100);
}

void fast_verify_aggregated_400(ankerl::nanobench::Bench& bench)
{
  fast_verify_aggregated(bench, 400);
}

/**
 * Aggregates public keys one pair at a time, or all at once.
 *
 * @param[in,out] bench The bench.
 * @param[in] count     The count of keys.
 * @param[in] at_once   Whether one call aggregates every key.
 */
void pk_aggregate_many(ankerl::nanobench::Bench& bench, size_t count, bool at_once)
{
  ankerl::nanobench::Rng rng{21};
  std::vector<Bls24PublicKey> pks;
  for (size_t i{0}; i < count; ++i) {
    pks.push_back(random_key(rng).public_key().value());
  }
  bench.minEpochIterations(100).run([&] {
    if (at_once) {
      ankerl::nanobench::doNotOptimizeAway(Bls24PublicKey::aggregate(pks).value());
      return;
    }
    Bls24PublicKey sum{pks.front()};
    for (const Bls24PublicKey& pk : std::span{pks}.subspan(1)) {
      sum = Bls24PublicKey::aggregate(std::array{sum, pk}).value();
    }
    ankerl::nanobench::doNotOptimizeAway(sum);
  });
}

void pk_aggregate_iterative_5(ankerl::nanobench::Bench& bench)
{
  pk_aggregate_many(bench, 5, false);
}

void pk_aggregate_batch_5(ankerl::nanobench::Bench& bench)
{
  pk_aggregate_many(bench, 5, true);
}

void pk_aggregate_iterative_25(ankerl::nanobench::Bench& bench)
{
  pk_aggregate_many(bench, 25, false);
}

void pk_aggregate_batch_25(ankerl::nanobench::Bench& bench)
{
  pk_aggregate_many(bench, 25, true);
}

void pk_aggregate_iterative_50(ankerl::nanobench::Bench& bench)
{
  pk_aggregate_many(bench, 50, false);
}

void pk_aggregate_batch_50(ankerl::nanobench::Bench& bench)
{
  pk_aggregate_many(bench, 50, true);
}

//! The benchmarks, named after those of the node they port.
const std::array kBls24Benches{
  BenchCase{"BLS24_PubKeyAggregate_Normal", pk_aggregate},
  BenchCase{"BLS24_SecKeyAggregate_Normal", sk_aggregate},
  BenchCase{"BLS24_SignatureAggregate_Normal", sig_aggregate},
  BenchCase{"BLS24_Sign_Normal", sign},
  BenchCase{"BLS24_Verify_Normal", verify},
  BenchCase{"BLS24_Verify_LargeBlock100", verify_large_block_100},
  BenchCase{"BLS24_Verify_LargeBlock1000", verify_large_block_1000},
  BenchCase{"BLS24_Verify_LargeBlockSelfAggregated100", verify_large_block_self_aggregated_100},
  BenchCase{"BLS24_Verify_LargeBlockSelfAggregated1000", verify_large_block_self_aggregated_1000},
  BenchCase{"BLS24_Verify_LargeAggregatedBlock100", verify_large_aggregated_block_100},
  BenchCase{"BLS24_Verify_LargeAggregatedBlock1000", verify_large_aggregated_block_1000},
  BenchCase{
    "BLS24_Verify_LargeAggregatedBlock1000PreVerified",
    verify_large_aggregated_block_1000_pre_verified
  },
  BenchCase{"BLS24_Verify_Batched", verify_batched},
  BenchCase{"BLS24_VerifyBatch_100", verify_batch_100},
  BenchCase{"BLS24_VerifyBatch_OneKey_64", verify_batch_one_key_64},
  BenchCase{"BLS24_VerifyBatch_OneDigest_64", verify_batch_one_digest_64},
  BenchCase{"BLS24_VerifyBatch_OneKey_64_OneFailure", verify_batch_one_key_64_one_failure},
  BenchCase{"BLS24_VerifyBatch_TwoPerKey_64", verify_batch_two_per_key_64},
  BenchCase{"BLS24_SecKey_ToBytes", sk_to_bytes},
  BenchCase{"BLS24_PubKey_ToBytes", pk_to_bytes},
  BenchCase{"BLS24_Signature_ToBytes", sig_to_bytes},
  BenchCase{"BLS24_PubKey_SetBytes", pk_from_bytes},
  BenchCase{"BLS24_Signature_SetBytes", sig_from_bytes},
  BenchCase{"BLS24_SignatureAggregate_1000", sig_aggregate_1000},
  BenchCase{"BLS24_VerifyPossession", verify_possession},
  BenchCase{"BLS24_Recover_45", recover_45},
  BenchCase{"BLS24_Recover_67", recover_67},
  BenchCase{"BLS24_Recover_240", recover_240},
  BenchCase{"BLS24_Aggregate_400", aggregate_one_digest_400},
  BenchCase{"BLS24_FastVerifyAggregated_100", fast_verify_aggregated_100},
  BenchCase{"BLS24_FastVerifyAggregated_400", fast_verify_aggregated_400},
  BenchCase{"BLS24_PubKeyAggregate_Iterative_5", pk_aggregate_iterative_5},
  BenchCase{"BLS24_PubKeyAggregate_Batch_5", pk_aggregate_batch_5},
  BenchCase{"BLS24_PubKeyAggregate_Iterative_25", pk_aggregate_iterative_25},
  BenchCase{"BLS24_PubKeyAggregate_Batch_25", pk_aggregate_batch_25},
  BenchCase{"BLS24_PubKeyAggregate_Iterative_50", pk_aggregate_iterative_50},
  BenchCase{"BLS24_PubKeyAggregate_Batch_50", pk_aggregate_batch_50},
};
} // namespace

std::span<const BenchCase> bls24_benches()
{
  return kBls24Benches;
}
