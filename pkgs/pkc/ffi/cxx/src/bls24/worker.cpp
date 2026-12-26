//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#if defined(ENABLE_DASHPKC_STATEFUL)

#include "buildprefs.h"

#include <dashpay/_private/sync.hpp>
#include <dashpay/_private/threadsafety.h>
#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls/share_id.hpp>
#include <dashpay/pkc/bls24/context.hpp>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/sign.hpp>
#include <dashpay/pkc/bls24/worker.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <iterator>
#include <memory>
#include <span>
#include <stop_token>
#include <thread>
#include <utility>
#include <vector>

namespace dashpay::pkc {
namespace {
/** A sum whose keys the worker parses in parts across its threads. */
struct Bls24SplitSum {
  //! The keys.
  std::vector<Bls24PublicKey> pks;

  //! The parts left to parse.
  std::atomic<size_t> left{0};

  //! The sum of the keys.
  std::promise<BlsResult<Bls24PublicKey>> result{};
};

/** Shares of one polynomial the worker derives across its threads. */
struct Bls24SplitShares {
  //! The coefficients.
  std::vector<Bls24PublicKey> master_pks;

  //! The ids.
  std::vector<BlsShareId> ids;

  //! The share of each id, once derived.
  std::vector<BlsResult<Bls24PublicKey>> shares;

  //! The shares left to derive.
  std::atomic<size_t> left{0};

  //! The share of every id.
  std::promise<std::vector<BlsResult<Bls24PublicKey>>> result{};
};
} // namespace

Bls24Worker::Bls24Worker(Bls24Context& context)
    : m_context{context}
{
}

Bls24Worker::~Bls24Worker()
{
  stop();
}

void Bls24Worker::start(size_t threads)
{
  stop();
  const _private::UniqueLock lock{m_mutex};
  for (size_t i{0}; i < threads; ++i) {
    m_threads.emplace_back([this](const std::stop_token& token) { run(token); });
  }
}

void Bls24Worker::stop()
{
  std::vector<std::jthread> threads;
  {
    const _private::UniqueLock lock{m_mutex};
    threads.swap(m_threads);
    std::ranges::move(m_stopped, std::back_inserter(threads));
    m_stopped.clear();
  }
  for (std::jthread& thread : threads) {
    thread.request_stop();
  }
  // A thread cannot join itself, so a callback leaves its own for later.
  const auto self{std::ranges::find(threads, std::this_thread::get_id(), &std::jthread::get_id)};
  if (self != threads.end()) {
    const _private::UniqueLock lock{m_mutex};
    m_stopped.push_back(std::move(*self));
  }
  // Each other thread finishes the work that waits before it joins here.
}

size_t Bls24Worker::threads()
{
  const _private::UniqueLock lock{m_mutex};
  return m_threads.size();
}

void Bls24Worker::push(std::function<void()> job)
{
  {
    const _private::UniqueLock lock{m_mutex};
    if (!m_threads.empty()) {
      m_jobs.push_back(std::move(job));
      m_wake.notify_one();
      return;
    }
  }
  job();
}

void Bls24Worker::run(const std::stop_token& stop)
{
  while (true) {
    std::function<void()> job;
    std::vector<Bls24PendingVerify> batch;
    {
      _private::UniqueLock lock{m_mutex};
      m_wake.wait(lock, stop, [this]() DASHPAY_EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
        return !m_jobs.empty() || !m_verifies.empty();
      });
      if (!m_jobs.empty()) {
        job = std::move(m_jobs.front());
        m_jobs.pop_front();
      } else if (!m_verifies.empty()) {
        const auto last{
          m_verifies.begin() +
          static_cast<ptrdiff_t>(std::min(m_verifies.size(), _details::kBls24VerifyBatchLen))
        };
        std::move(m_verifies.begin(), last, std::back_inserter(batch));
        m_verifies.erase(m_verifies.begin(), last);
      } else {
        // The thread was asked to stop, and no work is left.
        return;
      }
    }
    if (job) {
      job();
    } else {
      verify_batch(batch);
    }
  }
}

void Bls24Worker::async_verify_digest(
  const Bls24PublicKey& pk,
  const std::array<uint8_t, kBls24DigestLen>& digest,
  const Bls24Signature& sig,
  Bls24VerifyCallback done,
  std::stop_token cancel
)
{
  Bls24PendingVerify pending{pk, digest, sig, std::move(done), std::move(cancel)};
  {
    const _private::UniqueLock lock{m_mutex};
    if (!m_threads.empty()) {
      m_verifies.push_back(std::move(pending));
      m_wake.notify_one();
      return;
    }
  }
  verify_batch({&pending, 1});
}

std::future<BlsResult<void>> Bls24Worker::async_verify_digest(
  const Bls24PublicKey& pk,
  const std::array<uint8_t, kBls24DigestLen>& digest,
  const Bls24Signature& sig
)
{
  auto result{std::make_shared<std::promise<BlsResult<void>>>()};
  std::future<BlsResult<void>> future{result->get_future()};
  async_verify_digest(pk, digest, sig, [result = std::move(result)](const BlsResult<void>& item) {
    result->set_value(item);
  });
  return future;
}

void Bls24Worker::verify_batch(std::span<const Bls24PendingVerify> batch)
{
  std::vector<const Bls24PendingVerify*> live;
  std::vector<Bls24PublicKey> pks;
  std::vector<std::array<uint8_t, kBls24DigestLen>> digests;
  std::vector<Bls24Signature> sigs;
  for (const Bls24PendingVerify& pending : batch) {
    if (pending.cancel.stop_requested()) {
      continue;
    }
    live.push_back(&pending);
    pks.push_back(pending.pk);
    digests.push_back(pending.digest);
    sigs.push_back(pending.sig);
  }
  const auto results{m_context.verify_batch_digests(pks, digests, sigs)};
  for (size_t i{0}; i < live.size(); ++i) {
    live[i]->done(results ? (*results)[i] : BlsResult<void>{BlsUnexpected{results.error()}});
  }
}

std::future<BlsResult<Bls24PublicKey>>
Bls24Worker::async_aggregate(std::span<const Bls24PublicKey> pks)
{
  auto sum{std::make_shared<Bls24SplitSum>()};
  sum->pks.assign(pks.begin(), pks.end());
  std::future<BlsResult<Bls24PublicKey>> result{sum->result.get_future()};
  const size_t parts{std::clamp<size_t>(threads(), 1, std::max<size_t>(pks.size(), 1))};
  const size_t len{(pks.size() + parts - 1) / parts};
  sum->left.store(parts);
  for (size_t part{0}; part < parts; ++part) {
    push([this, sum, part, len] {
      const std::span<const Bls24PublicKey> all{sum->pks};
      const size_t first{std::min(part * len, all.size())};
      // A key that fails to parse here fails the sum below as well.
      static_cast<void>(m_context.warm(all.subspan(first, std::min(len, all.size() - first))));
      if (sum->left.fetch_sub(1) == 1) {
        sum->result.set_value(m_context.aggregate(all));
      }
    });
  }
  return result;
}

std::future<std::vector<BlsResult<Bls24PublicKey>>> Bls24Worker::async_derive_shares(
  std::span<const Bls24PublicKey> master_pks, std::span<const BlsShareId> ids
)
{
  auto split{std::make_shared<Bls24SplitShares>()};
  split->master_pks.assign(master_pks.begin(), master_pks.end());
  split->ids.assign(ids.begin(), ids.end());
  // A slot holds a failure until its job writes the share.
  split->shares.assign(ids.size(), BlsUnexpected{BlsError::FfiInvalidInput});
  split->left.store(ids.size());
  std::future<std::vector<BlsResult<Bls24PublicKey>>> result{split->result.get_future()};
  if (ids.empty()) {
    split->result.set_value({});
  }
  for (size_t i{0}; i < ids.size(); ++i) {
    push([this, split, i] {
      split->shares[i] = m_context.derive_share(split->master_pks, split->ids[i]);
      if (split->left.fetch_sub(1) == 1) {
        split->result.set_value(std::move(split->shares));
      }
    });
  }
  return result;
}
} // namespace dashpay::pkc

#endif // defined(ENABLE_DASHPKC_STATEFUL)
