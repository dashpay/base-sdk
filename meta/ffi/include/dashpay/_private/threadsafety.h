//
// Copyright (c) 2009-2010, Satoshi Nakamoto
// Copyright (c) 2009-present, The Bitcoin Core developers
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

// Annotations for Clang's thread safety analysis, which `-Wthread-safety`
// runs. Members a mutex guards take `DASHPAY_GUARDED_BY`, and most code needs
// nothing else. https://clang.llvm.org/docs/ThreadSafetyAnalysis.html
#if defined(__clang__)
#define DASHPAY_LOCKABLE                        __attribute__((capability("")))
#define DASHPAY_SCOPED_LOCKABLE                 __attribute__((scoped_lockable))
#define DASHPAY_GUARDED_BY(x)                   __attribute__((guarded_by(x)))
#define DASHPAY_PT_GUARDED_BY(x)                __attribute__((pt_guarded_by(x)))
#define DASHPAY_ACQUIRED_AFTER(...)             __attribute__((acquired_after(__VA_ARGS__)))
#define DASHPAY_ACQUIRED_BEFORE(...)            __attribute__((acquired_before(__VA_ARGS__)))
#define DASHPAY_EXCLUSIVE_LOCK_FUNCTION(...)    __attribute__((acquire_capability(__VA_ARGS__)))
#define DASHPAY_SHARED_LOCK_FUNCTION(...)       __attribute__((acquire_shared_capability(__VA_ARGS__)))
#define DASHPAY_EXCLUSIVE_TRYLOCK_FUNCTION(...) __attribute__((try_acquire_capability(__VA_ARGS__)))
#define DASHPAY_SHARED_TRYLOCK_FUNCTION(...) \
  __attribute__((try_acquire_shared_capability(__VA_ARGS__)))
#define DASHPAY_UNLOCK_FUNCTION(...)          __attribute__((release_capability(__VA_ARGS__)))
#define DASHPAY_SHARED_UNLOCK_FUNCTION(...)   __attribute__((release_shared_capability(__VA_ARGS__)))
#define DASHPAY_LOCK_RETURNED(x)              __attribute__((lock_returned(x)))
#define DASHPAY_LOCKS_EXCLUDED(...)           __attribute__((locks_excluded(__VA_ARGS__)))
#define DASHPAY_EXCLUSIVE_LOCKS_REQUIRED(...) __attribute__((requires_capability(__VA_ARGS__)))
#define DASHPAY_SHARED_LOCKS_REQUIRED(...)    __attribute__((requires_shared_capability(__VA_ARGS__)))
#define DASHPAY_NO_THREAD_SAFETY_ANALYSIS     __attribute__((no_thread_safety_analysis))
#define DASHPAY_ASSERT_EXCLUSIVE_LOCK(...)    __attribute__((assert_capability(__VA_ARGS__)))
#else
#define DASHPAY_LOCKABLE
#define DASHPAY_SCOPED_LOCKABLE
#define DASHPAY_GUARDED_BY(x)
#define DASHPAY_PT_GUARDED_BY(x)
#define DASHPAY_ACQUIRED_AFTER(...)
#define DASHPAY_ACQUIRED_BEFORE(...)
#define DASHPAY_EXCLUSIVE_LOCK_FUNCTION(...)
#define DASHPAY_SHARED_LOCK_FUNCTION(...)
#define DASHPAY_EXCLUSIVE_TRYLOCK_FUNCTION(...)
#define DASHPAY_SHARED_TRYLOCK_FUNCTION(...)
#define DASHPAY_UNLOCK_FUNCTION(...)
#define DASHPAY_SHARED_UNLOCK_FUNCTION(...)
#define DASHPAY_LOCK_RETURNED(x)
#define DASHPAY_LOCKS_EXCLUDED(...)
#define DASHPAY_EXCLUSIVE_LOCKS_REQUIRED(...)
#define DASHPAY_SHARED_LOCKS_REQUIRED(...)
#define DASHPAY_NO_THREAD_SAFETY_ANALYSIS
#define DASHPAY_ASSERT_EXCLUSIVE_LOCK(...)
#endif // defined(__clang__)
