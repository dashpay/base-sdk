//
// Copyright (c) 2009-2010, Satoshi Nakamoto
// Copyright (c) 2009-present, The Bitcoin Core developers
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/threadsafety.h>

#include <mutex>

namespace dashpay::_private {
/**
 * A mutex that Clang's thread safety analysis tracks, which the standard
 * library's mutexes leave unannotated.
 */
template <typename Parent>
class DASHPAY_LOCKABLE AnnotatedMixin : public Parent
{
public:
  void lock() DASHPAY_EXCLUSIVE_LOCK_FUNCTION() { Parent::lock(); }

  void unlock() DASHPAY_UNLOCK_FUNCTION() { Parent::unlock(); }

  bool try_lock() DASHPAY_EXCLUSIVE_TRYLOCK_FUNCTION(true) { return Parent::try_lock(); }

  using unique_lock = std::unique_lock<Parent>;

#if defined(__clang__)
  /**
   * Names the mutex as not held, for `DASHPAY_EXCLUSIVE_LOCKS_REQUIRED(!m)`.
   *
   * @return The mutex.
   */
  const AnnotatedMixin& operator!() const { return *this; }
#endif // defined(__clang__)
};

/** A mutex that a thread locks once at a time and waits on. */
using Mutex = AnnotatedMixin<std::mutex>;

/**
 * Holds a mutex from construction until destruction. A condition variable
 * may release and take it back while the lock waits.
 */
template <typename MutexType>
class DASHPAY_SCOPED_LOCKABLE UniqueLock : public MutexType::unique_lock
{
private:
  using Base = typename MutexType::unique_lock;

public:
  /**
   * @param[in] mutex The mutex to take.
   */
  explicit UniqueLock(MutexType& mutex) DASHPAY_EXCLUSIVE_LOCK_FUNCTION(mutex)
      : Base{mutex}
  {
  }

  UniqueLock(const UniqueLock&) = delete;
  UniqueLock& operator=(const UniqueLock&) = delete;
  UniqueLock(UniqueLock&&) = delete;
  UniqueLock& operator=(UniqueLock&&) = delete;
  ~UniqueLock() DASHPAY_UNLOCK_FUNCTION() = default;
};
} // namespace dashpay::_private
