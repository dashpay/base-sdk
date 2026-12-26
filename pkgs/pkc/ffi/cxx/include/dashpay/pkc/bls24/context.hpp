//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#if defined(ENABLE_DASHPKC_STATEFUL)

#include <dashpay/_private/allocators.h>
#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls/share_id.hpp>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/sign.hpp>
#include <dashpay/pkc/bls24/worker.hpp>
#include <dashpay/pkc/hash.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <vector>

namespace dashpay::pkc {
namespace _details {
struct Bls24Caches;
} // namespace _details

/**
 * The state the stateful layer keeps for the process, the caches that
 * amortize the cost of the C interface and the worker. One context lives from
 * a successful `init` until the process exits.
 *
 * The caches hold public data the library wrote, keyed by the salted SHA-256
 * of the inputs it stands for. Callers neither read nor set what they hold.
 */
class Bls24Context
{
private:
  //! Whether `init` ran.
  static std::once_flag s_once;

  //! What the first `init` returned.
  static BlsResult<void> s_result;

  //! The context, in memory the library zeroes when the process exits.
  static _private::FfiBox<Bls24Context> s_owner;

  //! The context `s_owner` holds, null until `init` succeeds.
  static std::atomic<Bls24Context*> s_context;

private:
  //! The salt of every cache key, drawn when the context opens.
  std::array<uint8_t, DASHPKC_SHA256_SIZE> m_salt{};

  //! The caches of verified signatures, decoded keys, sums and shares.
  std::unique_ptr<_details::Bls24Caches> m_caches;

  //! The worker, which runs without threads until it starts.
  Bls24Worker m_worker{*this};

private:
  Bls24Context();

public:
  Bls24Context(const Bls24Context&) = delete;
  Bls24Context& operator=(const Bls24Context&) = delete;
  Bls24Context(Bls24Context&&) = delete;
  Bls24Context& operator=(Bls24Context&&) = delete;
  ~Bls24Context();

public:
  /**
   * Opens the context of the process on the first call. It checks the
   * operating system's random source, runs the self test of the library
   * and draws the salt of the caches.
   *
   * @return Nothing, or the check that failed. Every call returns what the
   *         first one did.
   */
  static BlsResult<void> init();

  /**
   * Borrows the context of the process. A call before `init` succeeds is a
   * mistake of the program, which aborts it.
   *
   * @return The context.
   */
  static Bls24Context& get();

  /** @return A borrow of the worker. */
  Bls24Worker& worker() DASHPAY_LIFETIMEBOUND { return m_worker; }

  /**
   * Verifies a signature, or finds that it verified before.
   *
   * @param[in] pk     The key.
   * @param[in] digest The digest.
   * @param[in] sig    The signature.
   *
   * @return Nothing, or the failure.
   */
  BlsResult<void> verify_digest(
    const Bls24PublicKey& pk,
    const std::array<uint8_t, kBls24DigestLen>& digest,
    const Bls24Signature& sig
  );

  /**
   * Verifies signatures in one weighted batch, skipping those that verified
   * before.
   *
   * @param[in] pks     The keys.
   * @param[in] digests The digests, one for each key.
   * @param[in] sigs    The signatures, one for each key.
   *
   * @return The result of each item, or the failure of the call.
   */
  BlsResult<std::vector<BlsResult<void>>> verify_batch_digests(
    std::span<const Bls24PublicKey> pks,
    std::span<const std::array<uint8_t, kBls24DigestLen>> digests,
    std::span<const Bls24Signature> sigs
  );

  /**
   * Parses keys ahead of the operations that take them.
   *
   * @param[in] pks The keys.
   *
   * @return Nothing, or the failure.
   */
  BlsResult<void> warm(std::span<const Bls24PublicKey> pks);

  /**
   * Sums public keys, or finds the sum of the same list.
   *
   * @param[in] pks The keys.
   *
   * @return The sum, or the failure.
   */
  BlsResult<Bls24PublicKey> aggregate(std::span<const Bls24PublicKey> pks);

  /**
   * Evaluates the polynomial with public keys for coefficients at an id, or
   * finds the share of the same coefficients and id.
   *
   * @param[in] master_pks The coefficients, constant term first.
   * @param[in] id         The nonzero participant id.
   *
   * @return The share, or the failure.
   */
  BlsResult<Bls24PublicKey>
  derive_share(std::span<const Bls24PublicKey> master_pks, const BlsShareId& id);

  /**
   * Verifies an aggregate signature on one digest, through the caches of
   * sums and of verified signatures.
   *
   * @param[in] sig    The aggregate signature.
   * @param[in] digest The digest.
   * @param[in] pks    The keys of the signers.
   *
   * @return Nothing, or the failure.
   */
  BlsResult<void> fast_verify_aggregates_digest(
    const Bls24Signature& sig,
    const std::array<uint8_t, kBls24DigestLen>& digest,
    std::span<const Bls24PublicKey> pks
  );

  /** Forgets every cached result. */
  void clear_caches();
};
} // namespace dashpay::pkc

#endif // defined(ENABLE_DASHPKC_STATEFUL)
