//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc/config.h>

#if defined(DASHPKC_ENABLE_STATEFUL)

#include "bls24/cache.h"
#include "buildprefs.h"
#include "tests/util/fixtures.h"
#include "tests/util/latch.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <future>
#include <iostream>
#include <limits>
#include <new>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif // !defined(_WIN32)

namespace {
//! The allocations this thread makes before one fails, negative for no limit.
thread_local int64_t t_allocations{-1};
} // namespace

void* operator new(size_t len)
{
  if (t_allocations == 0) {
    throw std::bad_alloc{};
  }
  if (t_allocations > 0) {
    --t_allocations;
  }
  if (void* const room{std::malloc(std::max<size_t>(len, 1))}) {
    return room;
  }
  throw std::bad_alloc{};
}

void operator delete(void* room) noexcept
{
  std::free(room);
}

void operator delete(void* room, size_t) noexcept
{
  std::free(room);
}

using dashpay::pkc::Bls24Context;
using dashpay::pkc::Bls24WhenFull;
using dashpay::pkc::Bls24Worker;
using dashpay::pkc::_details::Bls24CacheKey;
using dashpay::pkc::_details::Bls24CacheSet;
using dashpay::pkc::_details::Bls24LruMap;
using dashpay::pkc::_details::kBls24WorkerCapacity;

namespace {
/** @return The context, opened. */
Bls24Context& context()
{
  BOOST_REQUIRE(Bls24Context::init().has_value());
  return Bls24Context::get();
}

#if !defined(_WIN32)
/**
 * Runs a body that exits the process in a child.
 *
 * @param[in] body The body, whose return is a failure.
 *
 * @return The status the child ended with, zero for a clean exit.
 */
template <typename F>
int status_of(F body)
{
  std::cout.flush();
  const pid_t child{fork()};
  BOOST_REQUIRE(child >= 0);
  if (child == 0) {
    static_cast<void>(std::signal(SIGABRT, SIG_DFL));
    static_cast<void>(std::signal(SIGALRM, SIG_DFL));
    // Ends a child that hangs.
    alarm(30);
    body();
    _exit(1);
  }
  int status{0};
  BOOST_REQUIRE_EQUAL(waitpid(child, &status, 0), child);
  return status;
}
#endif // !defined(_WIN32)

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
 * Builds a cache key from its hash and its trailing byte.
 *
 * @param[in] hash The hash, which names the slot of a set.
 * @param[in] last The trailing byte.
 *
 * @return The key.
 */
Bls24CacheKey cache_key(size_t hash, uint8_t last)
{
  Bls24CacheKey key{};
  std::memcpy(key.data(), &hash, sizeof(hash));
  key.back() = last;
  return key;
}

/** The worker of the context, and a verification that holds. */
struct Bls24WorkerFixture {
  //! The context.
  Bls24Context& ctx{context()};

  //! The worker.
  Bls24Worker& worker{ctx.worker()};

  //! The secret key.
  const Bls24SecretKey sk{key_of(3)};

  //! The public key.
  const Bls24PublicKey pk{sk.public_key().value()};

  //! The digest.
  const Digest digest{digest_of(1)};

  //! The signature.
  const Bls24Signature sig{sk.sign_digest(digest).value()};
};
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
  Bls24CacheSet set{4};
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

BOOST_AUTO_TEST_CASE(a_map_that_runs_out_of_memory_keeps_no_part_of_an_entry)
{
  Bls24LruMap<int> map{2};
  map.put(cache_key(2, 0), 2);
  // Each round lets one more allocation through, until the entry fits.
  bool stored{false};
  for (int64_t limit{0}; !stored; ++limit) {
    t_allocations = limit;
    try {
      map.put(cache_key(1, 0), 1);
      stored = true;
    } catch (const std::bad_alloc&) {
    }
    t_allocations = -1;
  }
  // A part left behind takes room and pushes the older entry out.
  BOOST_CHECK(map.get(cache_key(1, 0)) == 1 && map.get(cache_key(2, 0)) == 2);
}

BOOST_AUTO_TEST_CASE(verification_agrees_with_the_stateless_one_at_every_sighting)
{
  Bls24Context& ctx{context()};
  ctx.clear_caches();
  const std::vector<Bls24SecretKey> sks{keys_of({3, 4})};
  const std::vector<Bls24PublicKey> pks{public_keys(sks)};
  // A triple that verified is found again.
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

  // The sum and the share verify what their secret keys sign.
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
  // Keys that cancel have no sum, so verification fails.
  const std::array cancelling{pks[0], pks[0].negate().value()};
  const auto stateless{by_sum.fast_verify_aggregates_digest(digest_of(2), cancelling)};
  const auto stateful{ctx.fast_verify_aggregates_digest(by_sum, digest_of(2), cancelling)};
  BOOST_CHECK(fails(stateless, BlsError::VerifyFailed));
  BOOST_CHECK(fails(stateful, BlsError::VerifyFailed));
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
  // The keys return over other digests.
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

BOOST_FIXTURE_TEST_CASE(
  callbacks_on_two_threads_may_stop_or_restart_the_worker_at_once, Bls24WorkerFixture
)
{
  for (const bool restart : {false, true}) {
    worker.start(2);
    Bls24Latch entered{1};
    Bls24Latch both{2};
    Bls24Latch returned{2};
    const auto stop{[&] {
      both.arrive_and_wait();
      if (restart) {
        worker.start(1);
      } else {
        worker.stop();
      }
      returned.count_down();
    }};
    worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
      entered.count_down();
      stop();
    });
    // The first callback holds its thread, so the second runs on another.
    entered.wait();
    worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) { stop(); });
    returned.wait();
    BOOST_CHECK_EQUAL(worker.threads(), size_t{restart ? 1U : 0U});
    worker.stop();
    BOOST_CHECK_EQUAL(worker.threads(), size_t{0});
  }
}

BOOST_FIXTURE_TEST_CASE(
  every_start_or_stop_from_outside_waits_for_the_callbacks, Bls24WorkerFixture
)
{
  for (const bool restart : {false, true}) {
    worker.start(1);
    Bls24Latch entered{1};
    Bls24Latch release{1};
    std::atomic<bool> returned{false};
    worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
      entered.count_down();
      release.wait();
      returned = true;
    });
    entered.wait();
    Bls24Latch called{2};
    const auto call{[&] {
      called.count_down();
      if (restart) {
        worker.start(1);
      } else {
        worker.stop();
      }
      return returned.load();
    }};
    std::future<bool> first{std::async(std::launch::async, call)};
    std::future<bool> second{std::async(std::launch::async, call)};
    called.wait();
    BOOST_CHECK(first.wait_for(std::chrono::milliseconds{100}) == std::future_status::timeout);
    BOOST_CHECK(second.wait_for(std::chrono::milliseconds{100}) == std::future_status::timeout);
    release.count_down();
    BOOST_CHECK(first.get());
    BOOST_CHECK(second.get());
    BOOST_CHECK_EQUAL(worker.threads(), size_t{restart ? 1U : 0U});
    worker.stop();
  }
}

BOOST_FIXTURE_TEST_CASE(a_full_worker_refuses_work_unless_it_drops_what_waits, Bls24WorkerFixture)
{
  Bls24Latch entered{1};
  Bls24Latch release{1};
  worker.start(1);
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
    entered.count_down();
    release.wait();
  });
  entered.wait();

  // The thread is held, so the rest waits until the worker is full.
  auto sum{worker.async_aggregate({&pk, 1})};
  std::stop_source cancelled;
  worker.async_verify_digest(
    pk, digest, sig, [](const BlsResult<void>&) { BOOST_ERROR("ran"); }, cancelled.get_token()
  );
  size_t dropped{0};
  for (size_t i{2}; i < kBls24WorkerCapacity; ++i) {
    worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>& result) {
      dropped += fails(result, BlsError::RequestDropped) ? 1 : 0;
    });
  }
  BOOST_CHECK(fails(worker.async_verify_digest(pk, digest, sig).get(), BlsError::TooManyRequests));
  BOOST_CHECK(fails(worker.async_aggregate({&pk, 1}).get(), BlsError::TooManyRequests));
  const std::array ids{share_id(7), share_id(9)};
  for (const auto& share : worker.async_derive_shares(std::array{pk, pk}, ids).get()) {
    BOOST_CHECK(fails(share, BlsError::TooManyRequests));
  }
  BOOST_CHECK_EQUAL(dropped, size_t{0});

  cancelled.request_stop();
  auto forced{worker.async_verify_digest(pk, digest, sig, Bls24WhenFull::DropWaiting)};
  BOOST_CHECK_EQUAL(dropped, kBls24WorkerCapacity - 2);
  BOOST_CHECK(fails(sum.get(), BlsError::RequestDropped));
  // The drop left room, so the next request waits beside the forced one.
  auto next{worker.async_verify_digest(pk, digest, sig, Bls24WhenFull::DropWaiting)};
  release.count_down();
  BOOST_CHECK(forced.get().has_value());
  BOOST_CHECK(next.get().has_value());
  worker.stop();
}

BOOST_FIXTURE_TEST_CASE(a_stop_waits_for_dropped_work_to_have_its_results, Bls24WorkerFixture)
{
  Bls24Latch entered{1};
  Bls24Latch release{1};
  worker.start(1);
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
    entered.count_down();
    release.wait();
  });
  entered.wait();
  Bls24Latch dropping{1};
  Bls24Latch resume{1};
  std::atomic<bool> returned{false};
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
    dropping.count_down();
    resume.wait();
    returned = true;
  });
  for (size_t i{1}; i < kBls24WorkerCapacity; ++i) {
    worker.async_verify_digest(pk, digest, sig, [](const BlsResult<void>&) { });
  }
  std::jthread forcer{[&] {
    worker.async_verify_digest(
      pk, digest, sig, [](const BlsResult<void>&) { }, {}, Bls24WhenFull::DropWaiting
    );
  }};
  dropping.wait();
  release.count_down();
  std::future<bool> stopped{std::async(std::launch::async, [&] {
    worker.stop();
    return returned.load();
  })};
  BOOST_CHECK(stopped.wait_for(std::chrono::milliseconds{100}) == std::future_status::timeout);
  resume.count_down();
  BOOST_CHECK(stopped.get());
}

BOOST_FIXTURE_TEST_CASE(jobs_and_verifications_take_turns, Bls24WorkerFixture)
{
  Bls24Latch entered{1};
  Bls24Latch release{1};
  std::promise<bool> ahead;
  worker.start(1);
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
    entered.count_down();
    release.wait();
  });
  entered.wait();
  const std::vector<Bls24PublicKey> pks{public_keys(keys_of({3, 4}))};
  const std::vector<BlsShareId> ids{share_id(7), share_id(8), share_id(9)};
  const auto shares{worker.async_derive_shares(pks, ids)};
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
    ahead.set_value(shares.wait_for(std::chrono::seconds{0}) == std::future_status::timeout);
  });
  release.count_down();
  // Jobs are left in the queue when the verification runs.
  BOOST_CHECK(ahead.get_future().get());
  worker.stop();
}

BOOST_FIXTURE_TEST_CASE(a_start_leaves_the_work_that_waits_to_the_new_threads, Bls24WorkerFixture)
{
  Bls24Latch old_held{1};
  std::array<Bls24Latch, 2> new_held{Bls24Latch{1}, Bls24Latch{1}};
  Bls24Latch release_old{1};
  Bls24Latch release_new{1};
  std::atomic<bool> ran{false};
  worker.start(1);
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
    old_held.count_down();
    release_old.wait();
  });
  old_held.wait();
  std::future<void> start{std::async(std::launch::async, [&] { worker.start(2); })};
  while (worker.threads() != 2) {
    std::this_thread::yield();
  }
  // The old thread is held, so each new one takes one of these callbacks.
  for (Bls24Latch& held : new_held) {
    worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
      held.count_down();
      release_new.wait();
    });
    held.wait();
  }
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) { ran = true; });
  release_old.count_down();
  start.get();
  BOOST_CHECK(!ran);
  release_new.count_down();
  worker.stop();
  BOOST_CHECK(ran);
}

BOOST_FIXTURE_TEST_CASE(a_stop_waits_for_the_work_that_callbacks_add, Bls24WorkerFixture)
{
  Bls24Latch entered{1};
  std::atomic<size_t> ran{0};
  const auto slow{[&](const BlsResult<void>&) {
    std::this_thread::sleep_for(std::chrono::milliseconds{100});
    ++ran;
  }};
  worker.start(1);
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
    entered.count_down();
    // The stop below takes the thread before this callback asks for others.
    while (worker.threads() != 0) {
      std::this_thread::yield();
    }
    worker.start(2);
    worker.async_verify_digest(pk, digest, sig, slow);
  });
  entered.wait();
  worker.async_verify_digest(pk, digest, sig, slow);
  worker.stop();
  BOOST_CHECK_EQUAL(ran.load(), size_t{2});
  BOOST_CHECK_EQUAL(worker.threads(), size_t{0});
}

BOOST_AUTO_TEST_CASE(a_start_that_throws_leaves_the_threads_in_place)
{
  Bls24Context& ctx{context()};
  Bls24Worker& worker{ctx.worker()};
  worker.start(2);
  BOOST_CHECK_THROW(worker.start(std::numeric_limits<size_t>::max()), std::length_error);
  BOOST_CHECK_EQUAL(worker.threads(), size_t{2});
  worker.stop();
}

BOOST_AUTO_TEST_CASE(a_stop_allocates_nothing)
{
  Bls24Worker worker{context()};
  worker.start(2);
  worker.start(3);
  t_allocations = 0;
  BOOST_CHECK_NO_THROW(worker.stop());
  t_allocations = -1;
  BOOST_CHECK_EQUAL(worker.threads(), size_t{0});
}

#if !defined(_WIN32)
BOOST_FIXTURE_TEST_CASE(a_callback_that_runs_in_its_caller_may_exit, Bls24WorkerFixture)
{
  const int status{status_of([&] {
    Bls24Latch stopped{1};
    worker.start(1);
    worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
      worker.stop();
      stopped.count_down();
      // This callback finds the context for as long as it runs.
      while (true) {
        static_cast<void>(Bls24Context::get());
      }
    });
    stopped.wait();
    worker.async_verify_digest(pk, digest, sig, [](const BlsResult<void>&) { std::exit(0); });
  })};
  BOOST_CHECK_EQUAL(status, 0);
}

BOOST_FIXTURE_TEST_CASE(a_callback_on_a_thread_may_exit, Bls24WorkerFixture)
{
  for (const bool stopping : {false, true}) {
    const int status{status_of([&] {
      worker.start(1);
      worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
        // The stop below takes the thread that exits.
        while (stopping && worker.threads() != 0) {
          std::this_thread::yield();
        }
        std::exit(0);
      });
      if (stopping) {
        worker.stop();
      }
      std::this_thread::sleep_for(std::chrono::seconds{20});
    })};
    BOOST_CHECK_EQUAL(status, 0);
  }
}
#endif // !defined(_WIN32)

BOOST_FIXTURE_TEST_CASE(a_callback_that_runs_in_its_caller_may_stop_the_worker, Bls24WorkerFixture)
{
  worker.start(1);
  Bls24Latch stopped{1};
  Bls24Latch release{1};
  worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
    worker.stop();
    stopped.count_down();
    release.wait();
  });
  stopped.wait();
  // The held thread is left to join, and this callback runs in its caller.
  std::future<void> caller{std::async(std::launch::async, [&] {
    worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) { worker.stop(); });
  })};
  BOOST_CHECK(caller.wait_for(std::chrono::seconds{10}) == std::future_status::ready);
  release.count_down();
  caller.get();
  worker.stop();
}

BOOST_FIXTURE_TEST_CASE(a_worker_that_closes_starts_no_thread, Bls24WorkerFixture)
{
  size_t started{1};
  {
    Bls24Worker worker{ctx};
    worker.start(1);
    worker.async_verify_digest(pk, digest, sig, [&](const BlsResult<void>&) {
      // The destructor below takes the thread first.
      while (worker.threads() != 0) {
        std::this_thread::yield();
      }
      worker.start(1);
      started = worker.threads();
    });
  }
  BOOST_CHECK_EQUAL(started, size_t{0});
}

BOOST_FIXTURE_TEST_CASE(callbacks_of_two_workers_may_stop_each_other, Bls24WorkerFixture)
{
  Bls24Latch both{2};
  Bls24Latch returned{2};
  // The workers join their threads before the latches go.
  std::array<Bls24Worker, 2> workers{Bls24Worker{ctx}, Bls24Worker{ctx}};
  for (size_t i{0}; i < workers.size(); ++i) {
    workers[i].start(1);
    workers[i].async_verify_digest(pk, digest, sig, [&, i](const BlsResult<void>&) {
      both.arrive_and_wait();
      workers[1 - i].stop();
      returned.count_down();
    });
  }
  returned.wait();
}

BOOST_AUTO_TEST_SUITE_END()

#endif // defined(DASHPKC_ENABLE_STATEFUL)
