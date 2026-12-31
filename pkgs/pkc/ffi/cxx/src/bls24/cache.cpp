//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc/config.h>

#if defined(DASHPKC_ENABLE_STATEFUL)

#include "bls24/cache.h"

#include <dashpay/_private/sync.hpp>

#include <algorithm>
#include <cstddef>

namespace dashpay::pkc::_details {
Bls24CacheSet::Bls24CacheSet(size_t slots)
    : m_slots(std::max<size_t>(slots, 1))
{
}

bool Bls24CacheSet::contains(const Bls24CacheKey& key) const
{
  const _private::UniqueLock lock{m_mutex};
  return m_slots[Bls24CacheKeyHash{}(key) % m_slots.size()] == key;
}

void Bls24CacheSet::insert(const Bls24CacheKey& key)
{
  const _private::UniqueLock lock{m_mutex};
  m_slots[Bls24CacheKeyHash{}(key) % m_slots.size()] = key;
}

void Bls24CacheSet::clear()
{
  const _private::UniqueLock lock{m_mutex};
  std::ranges::fill(m_slots, Bls24CacheKey{});
}
} // namespace dashpay::pkc::_details

#endif // defined(DASHPKC_ENABLE_STATEFUL)
