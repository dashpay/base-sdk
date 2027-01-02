//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc/config.h>

#if defined(DASHPKC_ENABLE_STATEFUL)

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
/** Whether this thread runs a callback, or belongs to a worker. */
thread_local bool t_in_callback{false};

/** Marks the thread as one that runs callbacks while in scope. */
class Bls24CallbackScope
{
private:
  //! What the thread was marked as before.
  bool m_outer{std::exchange(t_in_callback, true)};

public:
  Bls24CallbackScope() = default;
  Bls24CallbackScope(const Bls24CallbackScope&) = delete;
  Bls24CallbackScope& operator=(const Bls24CallbackScope&) = delete;
  Bls24CallbackScope(Bls24CallbackScope&&) = delete;
  Bls24CallbackScope& operator=(Bls24CallbackScope&&) = delete;
  ~Bls24CallbackScope() { t_in_callback = m_outer; }
};

/** Shares of one polynomial the worker derives across its threads. */
struct Bls24SplitPkShares {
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
  close();
}

bool Bls24Worker::in_callback()
{
  return t_in_callback;
}

void Bls24Worker::start(size_t threads)
{
  if (threads == 0) {
    stop();
    return;
  }
  // Callbacks that wait for each other's threads would wait forever.
  if (in_callback()) {
    replace(threads);
    return;
  }
  const _private::UniqueLock turn{m_turn_mutex};
  replace(threads);
  join();
}

void Bls24Worker::stop()
{
  if (in_callback()) {
    // The next start or stop from outside the callbacks joins the threads.
    replace(/*threads=*/0);
    return;
  }
  const _private::UniqueLock turn{m_turn_mutex};
  // Callbacks start no thread while the last work finishes.
  halt(true);
  replace(/*threads=*/0);
  join();
  halt(false);
}

void Bls24Worker::close()
{
  // The threads use the worker, so even a callback waits for them here.
  const _private::UniqueLock turn{m_turn_mutex};
  halt(true);
  replace(/*threads=*/0);
  join();
}

void Bls24Worker::halt(bool halted)
{
  const _private::UniqueLock lock{m_mutex};
  m_halted = halted;
}

void Bls24Worker::replace(size_t threads)
{
  std::vector<std::jthread> started;
  const _private::UniqueLock lock{m_mutex};
  const size_t count{m_halted ? 0 : threads};
  started.reserve(count);
  // The room for the new threads lets a later stop allocate nothing.
  m_stopped.reserve(m_stopped.size() + m_threads.size() + count);
  const auto retire{[this](std::vector<std::jthread>& old)
                      DASHPAY_EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
                        for (std::jthread& thread : old) {
                          thread.request_stop();
                          m_stopped.push_back(std::move(thread));
                        }
                      }};
  try {
    for (size_t i{0}; i < count; ++i) {
      started.emplace_back([this](const std::stop_token& token) { run(token); });
    }
  } catch (...) {
    retire(started);
    throw;
  }
  retire(m_threads);
  m_threads = std::move(started);
}

void Bls24Worker::join()
{
  size_t left{0};
  {
    const _private::UniqueLock lock{m_mutex};
    left = m_stopped.size();
  }
  for (; left > 0; --left) {
    // Each thread finishes its work before it joins here.
    std::jthread stopped;
    const _private::UniqueLock lock{m_mutex};
    stopped = std::move(m_stopped.front());
    m_stopped.erase(m_stopped.begin());
  }
  _private::UniqueLock lock{m_mutex};
  m_dropped.wait(lock, [this]() DASHPAY_EXCLUSIVE_LOCKS_REQUIRED(m_mutex) { return m_drops == 0; });
}

size_t Bls24Worker::threads()
{
  const _private::UniqueLock lock{m_mutex};
  return m_threads.size();
}

void Bls24Worker::Bls24PendingVerify::fail(BlsError error) const
{
  if (!cancel.stop_requested()) {
    done(BlsUnexpected{error});
  }
}

template <typename T>
BlsResult<bool>
Bls24Worker::enqueue(std::deque<T> Bls24Queues::* to, T& work, Bls24WhenFull when_full)
{
  Bls24Queues dropped;
  {
    const _private::UniqueLock lock{m_mutex};
    if (m_threads.empty()) {
      return false;
    }
    if (m_queues.jobs.size() + m_queues.verifies.size() < _details::kBls24WorkerCapacity) {
      (m_queues.*to).push_back(std::move(work));
      m_wake.notify_one();
      return true;
    }
    if (when_full == Bls24WhenFull::Refuse) {
      return BlsUnexpected{BlsError::TooManyRequests};
    }
    // Queueing may throw, so the work that waits is dropped last.
    (dropped.*to).push_back(std::move(work));
    m_queues.jobs.swap(dropped.jobs);
    m_queues.verifies.swap(dropped.verifies);
    ++m_drops;
    m_wake.notify_one();
  }
  drop(dropped);
  return true;
}

void Bls24Worker::drop(const Bls24Queues& dropped)
{
  // A stop waits for the drop, which ends even on an exception.
  const auto end{[](Bls24Worker* worker) {
    const _private::UniqueLock lock{worker->m_mutex};
    --worker->m_drops;
    worker->m_dropped.notify_all();
  }};
  const std::unique_ptr<Bls24Worker, decltype(end)> drop{this, end};
  const Bls24CallbackScope scope{};
  for (const Bls24Job& job : dropped.jobs) {
    job(BlsUnexpected{BlsError::RequestDropped});
  }
  for (const Bls24PendingVerify& pending : dropped.verifies) {
    pending.fail(BlsError::RequestDropped);
  }
}

void Bls24Worker::push(Bls24Job job, Bls24WhenFull when_full)
{
  const auto queued{enqueue(&Bls24Queues::jobs, job, when_full)};
  if (!queued || !*queued) {
    job(queued.map([](bool) { }));
  }
}

void Bls24Worker::run(const std::stop_token& stop)
{
  const Bls24CallbackScope scope{};
  bool ran_job{false};
  while (true) {
    Bls24Job job;
    std::vector<Bls24PendingVerify> batch;
    {
      _private::UniqueLock lock{m_mutex};
      m_wake.wait(lock, stop, [this]() DASHPAY_EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
        return !m_queues.jobs.empty() || !m_queues.verifies.empty();
      });
      if (stop.stop_requested() && !m_threads.empty()) {
        // The wake this thread may have taken goes to one that replaced it.
        m_wake.notify_one();
        return;
      }
      // Jobs and verifications take turns, so both progress under load.
      auto& [jobs, verifies] = m_queues;
      ran_job = !jobs.empty() && (verifies.empty() || !ran_job);
      if (ran_job) {
        job = std::move(jobs.front());
        jobs.pop_front();
      } else if (!verifies.empty()) {
        // Batches grow as the threads fall behind.
        const auto last{
          verifies.begin() +
          static_cast<ptrdiff_t>(std::min(verifies.size(), _details::kBls24VerifyBatchLen))
        };
        std::move(verifies.begin(), last, std::back_inserter(batch));
        verifies.erase(verifies.begin(), last);
      } else {
        // The thread was asked to stop, and no work is left.
        return;
      }
    }
    // An exception that leaves the thread ends the process.
    if (job) {
      job({});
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
  std::stop_token cancel,
  Bls24WhenFull when_full
)
{
  Bls24PendingVerify pending{pk, digest, sig, std::move(done), std::move(cancel)};
  const auto queued{enqueue(&Bls24Queues::verifies, pending, when_full)};
  // A callback that verifies again nests in this call.
  if (!queued) {
    const Bls24CallbackScope scope{};
    pending.fail(queued.error());
  } else if (!*queued) {
    verify_batch({&pending, 1});
  }
}

std::future<BlsResult<void>> Bls24Worker::async_verify_digest(
  const Bls24PublicKey& pk,
  const std::array<uint8_t, kBls24DigestLen>& digest,
  const Bls24Signature& sig,
  Bls24WhenFull when_full
)
{
  auto result{std::make_shared<std::promise<BlsResult<void>>>()};
  std::future<BlsResult<void>> future{result->get_future()};
  async_verify_digest(
    pk,
    digest,
    sig,
    [result = std::move(result)](const BlsResult<void>& item) { result->set_value(item); },
    /*cancel=*/{},
    when_full
  );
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
  const Bls24CallbackScope scope{};
  for (size_t i{0}; i < live.size(); ++i) {
    live[i]->done(results ? (*results)[i] : BlsResult<void>{BlsUnexpected{results.error()}});
  }
}

std::future<BlsResult<Bls24PublicKey>>
Bls24Worker::async_aggregate(std::span<const Bls24PublicKey> pks, Bls24WhenFull when_full)
{
  const auto sum{std::make_shared<std::promise<BlsResult<Bls24PublicKey>>>()};
  std::future<BlsResult<Bls24PublicKey>> result{sum->get_future()};
  push(
    [this, sum, keys = std::vector<Bls24PublicKey>{pks.begin(), pks.end()}](
      const BlsResult<void>& admitted
    ) { sum->set_value(admitted.and_then([&] { return m_context.aggregate(keys); })); },
    when_full
  );
  return result;
}

std::future<std::vector<BlsResult<Bls24PublicKey>>> Bls24Worker::async_derive_shares(
  std::span<const Bls24PublicKey> master_pks,
  std::span<const BlsShareId> ids,
  Bls24WhenFull when_full
)
{
  auto split{std::make_shared<Bls24SplitPkShares>()};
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
    push(
      [this, split, i](const BlsResult<void>& admitted) {
        split->shares[i] = admitted.and_then([&] {
          return m_context.derive_share(split->master_pks, split->ids[i]);
        });
        if (split->left.fetch_sub(1) == 1) {
          split->result.set_value(std::move(split->shares));
        }
      },
      when_full
    );
  }
  return result;
}
} // namespace dashpay::pkc

#endif // defined(DASHPKC_ENABLE_STATEFUL)
