//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

/**
 * Sizes and policies of the stateful layer, fixed when the library builds. A
 * build overrides any of them with a define, and an undefined one takes the
 * default below.
 */

#include <cstddef>

/** The slots of the set of verified signatures, 32 bytes each. */
#if !defined(DASHPKC_BLS24_VERIFIED_SLOTS)
#define DASHPKC_BLS24_VERIFIED_SLOTS (1 << 17)
#endif // !defined(DASHPKC_BLS24_VERIFIED_SLOTS)

/** The most sums the cache of aggregated keys holds. */
#if !defined(DASHPKC_BLS24_AGGREGATE_CAPACITY)
#define DASHPKC_BLS24_AGGREGATE_CAPACITY (1 << 10)
#endif // !defined(DASHPKC_BLS24_AGGREGATE_CAPACITY)

/** The most shares the cache of derived key shares holds. */
#if !defined(DASHPKC_BLS24_PK_SHARE_CAPACITY)
#define DASHPKC_BLS24_PK_SHARE_CAPACITY (1 << 14)
#endif // !defined(DASHPKC_BLS24_PK_SHARE_CAPACITY)

/** The most verifications one batch of the worker takes. */
#if !defined(DASHPKC_BLS24_VERIFY_BATCH_LEN)
#define DASHPKC_BLS24_VERIFY_BATCH_LEN 32
#endif // !defined(DASHPKC_BLS24_VERIFY_BATCH_LEN)

/** The most requests that wait for the worker. */
#if !defined(DASHPKC_BLS24_WORKER_CAPACITY)
#define DASHPKC_BLS24_WORKER_CAPACITY (1 << 14)
#endif // !defined(DASHPKC_BLS24_WORKER_CAPACITY)

namespace dashpay::pkc::_details {
//! The slots of the set of verified signatures.
inline constexpr size_t kBls24VerifiedSlots{DASHPKC_BLS24_VERIFIED_SLOTS};

//! The most sums the cache of aggregated keys holds.
inline constexpr size_t kBls24AggregateCapacity{DASHPKC_BLS24_AGGREGATE_CAPACITY};

//! The most shares the cache of derived key shares holds.
inline constexpr size_t kBls24PkShareCapacity{DASHPKC_BLS24_PK_SHARE_CAPACITY};

//! The most verifications one batch of the worker takes.
inline constexpr size_t kBls24VerifyBatchLen{DASHPKC_BLS24_VERIFY_BATCH_LEN};

//! The most requests that wait for the worker.
inline constexpr size_t kBls24WorkerCapacity{DASHPKC_BLS24_WORKER_CAPACITY};

static_assert(kBls24VerifiedSlots > 0, "the verified set needs a slot");
static_assert(kBls24AggregateCapacity > 0, "the cache of sums needs room");
static_assert(kBls24PkShareCapacity > 0, "the cache of shares needs room");
static_assert(kBls24VerifyBatchLen > 0, "a batch takes a verification");
static_assert(kBls24WorkerCapacity > 0, "the worker needs room for a request");
} // namespace dashpay::pkc::_details
