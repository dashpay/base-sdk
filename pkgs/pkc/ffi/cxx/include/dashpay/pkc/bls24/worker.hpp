//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc/config.h>

#if defined(DASHPKC_ENABLE_STATEFUL)

#include <dashpay/_private/sync.hpp>
#include <dashpay/_private/threadsafety.h>
#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls/share_id.hpp>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/sign.hpp>

#include <array>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <span>
#include <stop_token>
#include <thread>
#include <vector>

namespace dashpay::pkc {
class Bls24Context;

/** Takes the result of a verification, on the thread that ran it. */
using Bls24VerifyCallback = std::function<void(const BlsResult<void>&)>;

/** What new work does when as much work waits as the worker holds. */
enum class Bls24WhenFull : uint8_t {
  /** The new work fails with `TooManyRequests`. */
  Refuse,
  /**
   * All the work that waits fails with `RequestDropped`, whoever asked for
   * it, and the new work takes its place.
   */
  DropWaiting,
};

/**
 * Threads that run operations of the stateful layer, batching verifications
 * and splitting long lists across them. Without threads, each operation runs
 * where it is called.
 *
 * A bounded amount of work waits for a thread. Work that is refused fails on
 * the thread that asks for it.
 */
class Bls24Worker
{
  friend class Bls24Context;

private:
  /** A verification that waits for its batch. */
  struct Bls24PendingVerify {
    //! The key.
    Bls24PublicKey pk;

    //! The digest.
    std::array<uint8_t, kBls24DigestLen> digest{};

    //! The signature.
    Bls24Signature sig;

    //! Takes the result, once the batch runs.
    Bls24VerifyCallback done{};

    //! Drops the verification once it asks to stop.
    std::stop_token cancel{};

    /**
     * Fails the verification, unless it was cancelled.
     *
     * @param[in] error The failure.
     */
    void fail(BlsError error) const;
  };

  /** A job, which takes the reason it may not run. */
  using Bls24Job = std::function<void(const BlsResult<void>&)>;

  /** The work that waits. */
  struct Bls24Queues {
    //! Jobs that wait for a thread.
    std::deque<Bls24Job> jobs{};

    //! Verifications that wait for a batch.
    std::deque<Bls24PendingVerify> verifies{};
  };

private:
  //! The context whose caches the operations use.
  Bls24Context& m_context;

  //! Guards the jobs, the verifications that wait and the threads.
  _private::Mutex m_mutex{};

  //! Held through a start or a stop from outside the callbacks, and taken
  //! before `m_mutex`.
  _private::Mutex m_turn_mutex{};

  //! Wakes threads for new work.
  std::condition_variable_any m_wake{};

  //! Wakes a stop once dropped work has its results.
  std::condition_variable_any m_dropped{};

  //! The work that waits for a thread.
  Bls24Queues m_queues DASHPAY_GUARDED_BY(m_mutex){};

  //! The drops that still hand out results.
  size_t m_drops DASHPAY_GUARDED_BY(m_mutex){0};

  //! The threads.
  std::vector<std::jthread> m_threads DASHPAY_GUARDED_BY(m_mutex){};

  //! Stopped threads that wait to be joined from outside the callbacks.
  std::vector<std::jthread> m_stopped DASHPAY_GUARDED_BY(m_mutex){};

  //! Whether a stop is underway or the worker closed, so no thread starts.
  bool m_halted DASHPAY_GUARDED_BY(m_mutex){false};

public:
  /**
   * @param[in] context The context whose caches the operations use.
   */
  explicit Bls24Worker(Bls24Context& context);
  Bls24Worker(const Bls24Worker&) = delete;
  Bls24Worker& operator=(const Bls24Worker&) = delete;
  Bls24Worker(Bls24Worker&&) = delete;
  Bls24Worker& operator=(Bls24Worker&&) = delete;
  ~Bls24Worker();

public:
  /**
   * Replaces the threads that run, and leaves them in place on an exception.
   *
   * @param[in] threads The count of new threads, or zero for a stop.
   */
  void start(size_t threads) DASHPAY_LOCKS_EXCLUDED(m_turn_mutex, m_mutex);

  /**
   * Stops the threads once they finish all their work. A call from a callback
   * returns at once.
   */
  void stop() DASHPAY_LOCKS_EXCLUDED(m_turn_mutex, m_mutex);

  /** @return The count of threads that run. */
  [[nodiscard]] size_t threads() DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Verifies a signature in a batch with others that wait, or from the cache.
   *
   * @param[in] pk     The key.
   * @param[in] digest The digest.
   * @param[in] sig    The signature.
   * @param[in] done   Takes the result.
   * @param[in] cancel Drops the verification, and its callback, once it asks
   *                   to stop ahead of the batch.
   * @param[in] when_full What to do when the worker has no room.
   */
  void async_verify_digest(
    const Bls24PublicKey& pk,
    const std::array<uint8_t, kBls24DigestLen>& digest,
    const Bls24Signature& sig,
    Bls24VerifyCallback done,
    std::stop_token cancel = {},
    Bls24WhenFull when_full = Bls24WhenFull::Refuse
  ) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Verifies a signature in a batch with others that wait, or from the cache.
   *
   * @param[in] pk     The key.
   * @param[in] digest The digest.
   * @param[in] sig    The signature.
   * @param[in] when_full What to do when the worker has no room.
   *
   * @return The result, once the batch runs.
   */
  std::future<BlsResult<void>> async_verify_digest(
    const Bls24PublicKey& pk,
    const std::array<uint8_t, kBls24DigestLen>& digest,
    const Bls24Signature& sig,
    Bls24WhenFull when_full = Bls24WhenFull::Refuse
  );

  /**
   * Sums public keys in one job.
   *
   * @param[in] pks The keys.
   * @param[in] when_full What to do when the worker has no room.
   *
   * @return The sum, once the job runs.
   */
  std::future<BlsResult<Bls24PublicKey>> async_aggregate(
    std::span<const Bls24PublicKey> pks, Bls24WhenFull when_full = Bls24WhenFull::Refuse
  );

  /**
   * Evaluates the polynomial with public keys for coefficients at each id,
   * one id to a job, which warms the cache of shares ahead of their use.
   *
   * @param[in] master_pks The coefficients, constant term first.
   * @param[in] ids        The nonzero participant ids.
   * @param[in] when_full What to do when the worker has no room.
   *
   * @return The share of each id in the order of the ids, once every share
   *         is derived.
   */
  std::future<std::vector<BlsResult<Bls24PublicKey>>> async_derive_shares(
    std::span<const Bls24PublicKey> master_pks,
    std::span<const BlsShareId> ids,
    Bls24WhenFull when_full = Bls24WhenFull::Refuse
  );

private:
  /** @return Whether this thread runs a callback of any worker. */
  [[nodiscard]] static bool in_callback();

  /** Stops the threads for good and joins them, even from a callback. */
  void close() DASHPAY_LOCKS_EXCLUDED(m_turn_mutex, m_mutex);

  /**
   * Starts threads, and asks those that run to stop.
   *
   * @param[in] threads The count of threads to start.
   */
  void replace(size_t threads) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Joins the threads that were asked to stop, and waits for dropped work to
   * have its results.
   */
  void join() DASHPAY_EXCLUSIVE_LOCKS_REQUIRED(m_turn_mutex) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Holds off every start, or allows them again.
   *
   * @param[in] halted Whether no thread may start.
   */
  void halt(bool halted) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Queues work for the threads.
   *
   * @param[in] to        The queue.
   * @param[in,out] work  The work, moved from once it is queued.
   * @param[in] when_full What to do when the worker has no room.
   *
   * @return Whether the work waits, or is left to run at once for want of
   *         threads, or `TooManyRequests`.
   */
  template <typename T>
  BlsResult<bool> enqueue(
    std::deque<T> Bls24Queues::* to, T& work, Bls24WhenFull when_full
  ) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Fails work that was dropped, and ends the drop.
   *
   * @param[in] dropped The work.
   */
  void drop(const Bls24Queues& dropped) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Queues a job, or runs it at once without threads.
   *
   * @param[in] job       The job.
   * @param[in] when_full What to do when the worker has no room.
   */
  void push(Bls24Job job, Bls24WhenFull when_full) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Verifies a batch and hands each verification its result.
   *
   * @param[in] batch The verifications.
   */
  void verify_batch(std::span<const Bls24PendingVerify> batch) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Runs the work that waits until the thread is asked to stop and none is
   * left.
   *
   * @param[in] stop The request to stop.
   */
  void run(const std::stop_token& stop) DASHPAY_LOCKS_EXCLUDED(m_mutex);
};
} // namespace dashpay::pkc

#endif // defined(DASHPKC_ENABLE_STATEFUL)
