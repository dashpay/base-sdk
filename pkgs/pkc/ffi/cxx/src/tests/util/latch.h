//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <condition_variable>
#include <cstddef>
#include <mutex>

/** A latch for toolchains whose standard library predates `std::latch`. */
class Bls24Latch
{
private:
  //! Guards the count.
  std::mutex m_mutex{};

  //! Wakes the threads that wait.
  std::condition_variable m_wake{};

  //! The arrivals left before the latch opens.
  size_t m_left{};

public:
  /**
   * @param[in] count The arrivals that open the latch.
   */
  explicit Bls24Latch(size_t count)
      : m_left{count}
  {
  }

public:
  /** Counts one arrival. */
  void count_down()
  {
    // A thread that wakes may destroy the latch, so the lock covers the notice.
    const std::unique_lock lock{m_mutex};
    if (--m_left == 0) {
      m_wake.notify_all();
    }
  }

  /** Waits until the latch opens. */
  void wait()
  {
    std::unique_lock lock{m_mutex};
    m_wake.wait(lock, [this] { return m_left == 0; });
  }

  /** Counts one arrival, then waits until the latch opens. */
  void arrive_and_wait()
  {
    count_down();
    wait();
  }
};
