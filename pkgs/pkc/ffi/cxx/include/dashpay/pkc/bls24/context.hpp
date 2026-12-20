//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#if defined(ENABLE_DASHPKC_STATEFUL)

#include <dashpay/_private/allocators.h>
#include <dashpay/pkc/bls/error.hpp>

#include <atomic>
#include <mutex>

namespace dashpay::pkc {
/**
 * The state the stateful layer keeps for the process, such as its caches,
 * which amortize the cost of the C interface. One context lives from a
 * successful `init` until the process exits.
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
  Bls24Context() = default;

public:
  Bls24Context(const Bls24Context&) = delete;
  Bls24Context& operator=(const Bls24Context&) = delete;
  Bls24Context(Bls24Context&&) = delete;
  Bls24Context& operator=(Bls24Context&&) = delete;
  ~Bls24Context() = default;

public:
  /**
   * Opens the context of the process on the first call. It checks the
   * operating system's random source, which key generation, splitting and
   * encryption abort the process on, and runs the self test of the library.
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
};
} // namespace dashpay::pkc

#endif // defined(ENABLE_DASHPKC_STATEFUL)
