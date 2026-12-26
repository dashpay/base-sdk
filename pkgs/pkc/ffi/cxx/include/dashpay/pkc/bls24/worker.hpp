//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#if defined(ENABLE_DASHPKC_STATEFUL)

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

/**
 * Threads that run operations of the stateful layer, batching verifications
 * and splitting long lists across them. Without threads, each operation runs
 * in its caller. An exception that leaves an operation on a thread ends the
 * process.
 */
class Bls24Worker
{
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
  };

private:
  //! The context whose caches the operations use.
  Bls24Context& m_context;

  //! Guards the jobs, the verifications that wait and the threads.
  _private::Mutex m_mutex{};

  //! Wakes threads for new work.
  std::condition_variable_any m_wake{};

  //! Jobs that wait for a thread.
  std::deque<std::function<void()>> m_jobs DASHPAY_GUARDED_BY(m_mutex){};

  //! Verifications that wait for a batch.
  std::deque<Bls24PendingVerify> m_verifies DASHPAY_GUARDED_BY(m_mutex){};

  //! The threads.
  std::vector<std::jthread> m_threads DASHPAY_GUARDED_BY(m_mutex){};

  //! Threads that stopped the worker from a callback, which a later stop
  //! joins from outside them.
  std::vector<std::jthread> m_stopped DASHPAY_GUARDED_BY(m_mutex){};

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
   * Starts threads, after stopping those that run.
   *
   * @param[in] threads The count of threads, zero to run every operation in
   *                    its caller.
   */
  void start(size_t threads) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Stops the threads once they finish the work that waits. A callback may
   * stop the worker, and a later stop joins the thread that ran it.
   */
  void stop() DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /** @return The count of threads that run. */
  [[nodiscard]] size_t threads() DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Verifies a signature in a batch with others that wait, or from the cache.
   * A thread that is free takes what waits at once, so batches grow as the
   * threads fall behind.
   *
   * @param[in] pk     The key.
   * @param[in] digest The digest.
   * @param[in] sig    The signature.
   * @param[in] done   Takes the result. A callback that throws ends the
   *                   process.
   * @param[in] cancel Drops the verification, and its callback, once it asks
   *                   to stop ahead of the batch.
   */
  void async_verify_digest(
    const Bls24PublicKey& pk,
    const std::array<uint8_t, kBls24DigestLen>& digest,
    const Bls24Signature& sig,
    Bls24VerifyCallback done,
    std::stop_token cancel = {}
  ) DASHPAY_LOCKS_EXCLUDED(m_mutex);

  /**
   * Verifies a signature in a batch with others that wait, or from the cache.
   *
   * @param[in] pk     The key.
   * @param[in] digest The digest.
   * @param[in] sig    The signature.
   *
   * @return The result, once the batch runs.
   */
  std::future<BlsResult<void>> async_verify_digest(
    const Bls24PublicKey& pk,
    const std::array<uint8_t, kBls24DigestLen>& digest,
    const Bls24Signature& sig
  );

  /**
   * Sums public keys, parsing them in parts across the threads.
   *
   * @param[in] pks The keys.
   *
   * @return The sum, once every part is parsed.
   */
  std::future<BlsResult<Bls24PublicKey>> async_aggregate(std::span<const Bls24PublicKey> pks);

  /**
   * Evaluates the polynomial with public keys for coefficients at each id,
   * one id to a job, which warms the cache of shares ahead of their use.
   *
   * @param[in] master_pks The coefficients, constant term first.
   * @param[in] ids        The nonzero participant ids.
   *
   * @return The share of each id in the order of the ids, once every share
   *         is derived.
   */
  std::future<std::vector<BlsResult<Bls24PublicKey>>>
  async_derive_shares(std::span<const Bls24PublicKey> master_pks, std::span<const BlsShareId> ids);

private:
  /**
   * Queues a job, or runs it in the caller without threads.
   *
   * @param[in] job The job.
   */
  void push(std::function<void()> job) DASHPAY_LOCKS_EXCLUDED(m_mutex);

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

#endif // defined(ENABLE_DASHPKC_STATEFUL)
