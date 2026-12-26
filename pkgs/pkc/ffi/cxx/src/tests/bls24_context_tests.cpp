//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#if defined(ENABLE_DASHPKC_STATEFUL)

#include "bls24/cache.h"
#include "tests/util/fixtures.h"

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <future>
#include <span>
#include <stop_token>
#include <vector>

using dashpay::pkc::Bls24Context;
using dashpay::pkc::Bls24Worker;
using dashpay::pkc::_details::Bls24CacheKey;
using dashpay::pkc::_details::Bls24KeySet;
using dashpay::pkc::_details::Bls24LruMap;

namespace {
/** @return The context, opened. */
Bls24Context& context()
{
  BOOST_REQUIRE(Bls24Context::init().has_value());
  return Bls24Context::get();
}

/**
 * Derives the public keys of secret keys.
 *
 * @param[in] sks The secret keys.
 *
 * @return The public keys, in the order of the secret keys.
 */
std::vector<Bls24PublicKey> public_keys(std::span<const Bls24SecretKey> sks)
{
  std::vector<Bls24PublicKey> pks;
  pks.reserve(sks.size());
  for (const Bls24SecretKey& sk : sks) {
    pks.push_back(sk.public_key().value());
  }
  return pks;
}

/**
 * Builds a cache key whose leading and trailing bytes are given.
 *
 * @param[in] first The leading byte, which names the slot of a set.
 * @param[in] last  The trailing byte.
 *
 * @return The key.
 */
Bls24CacheKey cache_key(uint8_t first, uint8_t last)
{
  Bls24CacheKey key{};
  key.front() = first;
  key.back() = last;
  return key;
}
} // namespace

BOOST_AUTO_TEST_SUITE(bls24_context_tests)

BOOST_AUTO_TEST_CASE(the_context_opens_once)
{
  Bls24Context& first{context()};
  // A second call opens nothing new and keeps the first result.
  BOOST_CHECK(Bls24Context::init().has_value());
  BOOST_CHECK(&Bls24Context::get() == &first);
}

BOOST_AUTO_TEST_CASE(a_set_keeps_one_key_per_slot_and_a_map_its_latest_entries)
{
  Bls24KeySet set{4};
  set.insert(cache_key(1, 1));
  set.insert(cache_key(2, 1));
  BOOST_CHECK(set.contains(cache_key(1, 1)) && set.contains(cache_key(2, 1)));
  BOOST_CHECK(!set.contains(cache_key(1, 2)) && !set.contains(cache_key(3, 1)));
  // A key that names a held slot takes the place of the key in it.
  set.insert(cache_key(5, 1));
  BOOST_CHECK(set.contains(cache_key(5, 1)) && !set.contains(cache_key(1, 1)));
  set.clear();
  BOOST_CHECK(!set.contains(cache_key(5, 1)) && !set.contains(cache_key(2, 1)));

  Bls24LruMap<int> map{2};
  map.put(cache_key(1, 0), 1);
  map.put(cache_key(2, 0), 2);
  // A lookup marks its entry as used, so the next entry replaces another.
  BOOST_CHECK(map.get(cache_key(1, 0)) == 1);
  map.put(cache_key(3, 0), 3);
  BOOST_CHECK(map.get(cache_key(1, 0)) == 1 && map.get(cache_key(3, 0)) == 3);
  BOOST_CHECK(!map.get(cache_key(2, 0)));
  // Storing a held key replaces its value.
  map.put(cache_key(1, 0), 4);
  BOOST_CHECK(map.get(cache_key(1, 0)) == 4);
  map.clear();
  BOOST_CHECK(!map.get(cache_key(1, 0)));
}

BOOST_AUTO_TEST_CASE(verification_agrees_with_the_stateless_one_at_every_sighting)
{
  Bls24Context& ctx{context()};
  ctx.clear_caches();
  const std::vector<Bls24SecretKey> sks{keys_of({3, 4})};
  const std::vector<Bls24PublicKey> pks{public_keys(sks)};
  // A key verifies by the decoded form the context holds, and a triple that
  // verified is found again.
  for (uint8_t round{0}; round < 4; ++round) {
    const Digest digest{digest_of(round)};
    const Bls24Signature sig{sks[0].sign_digest(digest).value()};
    for (int repeat{0}; repeat < 2; ++repeat) {
      BOOST_CHECK(ctx.verify_digest(pks[0], digest, sig).has_value());
      BOOST_CHECK(fails(ctx.verify_digest(pks[1], digest, sig), BlsError::VerifyFailed));
      BOOST_CHECK(fails(ctx.verify_digest(pks[0], digest_of(9), sig), BlsError::VerifyFailed));
    }
  }
}

BOOST_AUTO_TEST_CASE(sums_and_shares_agree_with_the_stateless_ones_and_verify)
{
  Bls24Context& ctx{context()};
  ctx.clear_caches();
  const std::vector<Bls24SecretKey> sks{keys_of({3, 4, 5})};
  const std::vector<Bls24PublicKey> pks{public_keys(sks)};
  BOOST_CHECK(ctx.warm(pks).has_value());
  for (int round{0}; round < 2; ++round) {
    BOOST_CHECK(ctx.aggregate(pks).value() == Bls24PublicKey::aggregate(pks).value());
    BOOST_CHECK(
      ctx.derive_share(pks, share_id(7)).value() ==
      Bls24PublicKey::derive_share(pks, share_id(7)).value()
    );
  }
  BOOST_CHECK(fails(ctx.aggregate({}), BlsError::EmptyAggregation));
  BOOST_CHECK(fails(
    ctx.derive_share(std::span{pks}.first(1), share_id(7)), BlsError::InsufficientCoefficients
  ));
  BOOST_CHECK(fails(ctx.derive_share(pks, share_id(0)), BlsError::ZeroScalar));

  // The sum and the share verify by the keys their derivation decoded.
  const Bls24SecretKey sum{Bls24SecretKey::aggregate(sks).value()};
  const Bls24SecretKey share{Bls24SecretKey::derive_share(sks, share_id(7)).value()};
  const Bls24Signature by_share{share.sign_digest(digest_of(1)).value()};
  BOOST_CHECK(ctx.verify_digest(ctx.derive_share(pks, share_id(7)).value(), digest_of(1), by_share)
                .has_value());
  const Bls24Signature by_sum{sum.sign_digest(digest_of(2)).value()};
  for (int round{0}; round < 2; ++round) {
    BOOST_CHECK(ctx.fast_verify_aggregates_digest(by_sum, digest_of(2), pks).has_value());
    BOOST_CHECK(
      fails(ctx.fast_verify_aggregates_digest(by_sum, digest_of(3), pks), BlsError::VerifyFailed)
    );
    BOOST_CHECK(fails(
      ctx.fast_verify_aggregates_digest(by_sum, digest_of(2), std::span{pks}.first(2)),
      BlsError::VerifyFailed
    ));
  }
}

BOOST_AUTO_TEST_CASE(a_batch_reports_each_item_as_alone_whatever_the_cache_holds)
{
  Bls24Context& ctx{context()};
  ctx.clear_caches();
  const std::vector<Bls24SecretKey> sks{keys_of({3, 4, 5})};
  const std::vector<Bls24PublicKey> keys{public_keys(sks)};
  // Six items of three keys, where the fifth is over another digest.
  std::vector<Bls24PublicKey> pks;
  std::vector<Digest> digests;
  std::vector<Bls24Signature> sigs;
  for (uint8_t i{0}; i < 6; ++i) {
    pks.push_back(keys[i % 3]);
    digests.push_back(digest_of(i));
    sigs.push_back(sks[i % 3].sign_digest(digest_of(i == 4 ? 40 : i)).value());
  }
  BOOST_CHECK(ctx.verify_digest(pks[0], digests[0], sigs[0]).has_value());
  for (int round{0}; round < 2; ++round) {
    const auto results{ctx.verify_batch_digests(pks, digests, sigs).value()};
    for (size_t i{0}; i < results.size(); ++i) {
      BOOST_CHECK_EQUAL(results[i].has_value(), i != 4);
      BOOST_CHECK(i != 4 || fails(results[i], BlsError::VerifyFailed));
    }
  }
  // The keys return over other digests and pair in their decoded form.
  for (uint8_t i{0}; i < 6; ++i) {
    digests[i] = digest_of(static_cast<uint8_t>(100 + i));
    sigs[i] = sks[i % 3].sign_digest(digest_of(static_cast<uint8_t>(i == 1 ? 9 : 100 + i))).value();
  }
  const auto returned{ctx.verify_batch_digests(pks, digests, sigs).value()};
  for (size_t i{0}; i < returned.size(); ++i) {
    BOOST_CHECK_EQUAL(returned[i].has_value(), i != 1);
  }
  BOOST_CHECK(ctx.verify_batch_digests({}, {}, {}).value().empty());
  BOOST_CHECK(
    fails(ctx.verify_batch_digests(pks, std::span{digests}.first(1), sigs), BlsError::CountMismatch)
  );
}

BOOST_AUTO_TEST_CASE(the_worker_agrees_with_and_without_threads)
{
  Bls24Context& ctx{context()};
  Bls24Worker& worker{ctx.worker()};
  const std::vector<Bls24SecretKey> sks{keys_of({3, 4, 5, 6, 7, 8, 9, 10, 11, 12})};
  const std::vector<Bls24PublicKey> pks{public_keys(sks)};
  for (const size_t threads : {size_t{0}, size_t{4}}) {
    ctx.clear_caches();
    worker.start(threads);
    BOOST_CHECK_EQUAL(worker.threads(), threads);
    std::vector<std::future<BlsResult<void>>> results;
    for (size_t i{0}; i < 40; ++i) {
      const Bls24SecretKey& sk{sks[i % sks.size()]};
      // Every fifth signature is over another digest.
      const Bls24Signature sig{
        sk.sign_digest(digest_of(static_cast<uint8_t>(i % 5 == 0 ? 200 : i))).value()
      };
      results.push_back(
        worker.async_verify_digest(pks[i % sks.size()], digest_of(static_cast<uint8_t>(i)), sig)
      );
    }
    for (size_t i{0}; i < results.size(); ++i) {
      const BlsResult<void> result{results[i].get()};
      BOOST_CHECK_EQUAL(result.has_value(), i % 5 != 0);
    }
    BOOST_CHECK(
      worker.async_aggregate(pks).get().value() == Bls24PublicKey::aggregate(pks).value()
    );
    BOOST_CHECK(fails(worker.async_aggregate({}).get(), BlsError::EmptyAggregation));
    const std::vector<BlsShareId> ids{share_id(7), share_id(0), share_id(9)};
    const auto shares{worker.async_derive_shares(pks, ids).get()};
    BOOST_REQUIRE_EQUAL(shares.size(), ids.size());
    BOOST_CHECK(shares[0].value() == Bls24PublicKey::derive_share(pks, ids[0]).value());
    BOOST_CHECK(fails(shares[1], BlsError::ZeroScalar));
    BOOST_CHECK(shares[2].value() == Bls24PublicKey::derive_share(pks, ids[2]).value());
    BOOST_CHECK(worker.async_derive_shares(pks, {}).get().empty());
    worker.stop();
    BOOST_CHECK_EQUAL(worker.threads(), size_t{0});
  }
}

BOOST_AUTO_TEST_CASE(the_worker_drops_what_was_cancelled_and_finishes_the_rest_on_stop)
{
  Bls24Context& ctx{context()};
  Bls24Worker& worker{ctx.worker()};
  ctx.clear_caches();
  const Bls24SecretKey sk{key_of(3)};
  const Bls24PublicKey pk{sk.public_key().value()};
  std::stop_source cancelled;
  cancelled.request_stop();
  for (const size_t threads : {size_t{0}, size_t{2}}) {
    std::atomic<int> verified{0};
    std::atomic<int> dropped{0};
    worker.start(threads);
    for (uint8_t i{0}; i < 8; ++i) {
      const Digest digest{digest_of(static_cast<uint8_t>(i + 16 * threads))};
      const Bls24Signature sig{sk.sign_digest(digest).value()};
      worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>& result) {
        verified += result.has_value() ? 1 : 0;
      });
      worker.async_verify_digest(
        pk, digest, sig, [&](const BlsResult<void>&) { ++dropped; }, cancelled.get_token()
      );
    }
    // The threads finish what waits before they join.
    worker.stop();
    BOOST_CHECK_EQUAL(verified.load(), 8);
    BOOST_CHECK_EQUAL(dropped.load(), 0);
  }
}

BOOST_AUTO_TEST_CASE(a_callback_may_stop_the_worker_that_runs_it)
{
  Bls24Context& ctx{context()};
  Bls24Worker& worker{ctx.worker()};
  ctx.clear_caches();
  const Bls24SecretKey sk{key_of(3)};
  const Bls24PublicKey pk{sk.public_key().value()};
  const Digest digest{digest_of(1)};
  const Bls24Signature sig{sk.sign_digest(digest).value()};
  worker.start(2);
  std::promise<bool> verified;
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>& result) {
    worker.stop();
    verified.set_value(result.has_value());
  });
  BOOST_CHECK(verified.get_future().get());
  BOOST_CHECK_EQUAL(worker.threads(), size_t{0});
  // A stop from outside joins the thread that ran the callback.
  worker.stop();
}

BOOST_AUTO_TEST_SUITE_END()

#endif // defined(ENABLE_DASHPKC_STATEFUL)
