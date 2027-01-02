//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc/config.h>

#if defined(DASHPKC_ENABLE_STATEFUL)

#include "buildprefs.h"

#include <dashpay/_private/sync.hpp>
#include <dashpay/_private/threadsafety.h>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/hash.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <list>
#include <optional>
#include <unordered_map>
#include <utility>
#include <vector>

namespace dashpay::pkc::_details {
/** A key of a cache, the salted SHA-256 of the inputs it stands for. */
using Bls24CacheKey = std::array<uint8_t, DASHPKC_SHA256_SIZE>;

/** Hashes a cache key for a hash table, as its bytes are uniform already. */
struct Bls24CacheKeyHash {
  /**
   * @param[in] key The key.
   *
   * @return The leading bytes of the key.
   */
  size_t operator()(const Bls24CacheKey& key) const
  {
    size_t out{};
    std::memcpy(&out, key.data(), sizeof(out));
    return out;
  }
};

/**
 * A set of keys in a table of a fixed count of slots. A key takes the slot
 * its leading bytes name and replaces the key that held the slot.
 */
class Bls24CacheSet
{
private:
  //! Guards the slots.
  mutable _private::Mutex m_mutex{};

  //! The slots, each a key or zeroes, which stand for no key.
  std::vector<Bls24CacheKey> m_slots DASHPAY_GUARDED_BY(m_mutex){};

public:
  /**
   * @param[in] slots The count of slots, at least one.
   */
  explicit Bls24CacheSet(size_t slots);

public:
  /**
   * @param[in] key The key.
   *
   * @return Whether the set holds the key.
   */
  [[nodiscard]] bool contains(const Bls24CacheKey& key) const;

  /**
   * Adds a key in place of the key that holds its slot.
   *
   * @param[in] key The key.
   */
  void insert(const Bls24CacheKey& key);

  /** Forgets every key. */
  void clear();
};

/** A map of at most a fixed count of values, which forgets the least used. */
template <typename V>
class Bls24LruMap
{
private:
  //! Guards the entries and their index.
  mutable _private::Mutex m_mutex{};

  //! The entries, the most recently used first.
  std::list<std::pair<Bls24CacheKey, V>> m_entries DASHPAY_GUARDED_BY(m_mutex){};

  //! The entry of each key.
  std::unordered_map<
    Bls24CacheKey,
    typename std::list<std::pair<Bls24CacheKey, V>>::iterator,
    Bls24CacheKeyHash>
    m_index DASHPAY_GUARDED_BY(m_mutex){};

  //! The most entries the map holds.
  size_t m_capacity{};

public:
  /**
   * @param[in] capacity The most entries the map holds.
   */
  explicit Bls24LruMap(size_t capacity)
      : m_capacity{capacity}
  {
  }

public:
  /**
   * Looks up a value and marks it as used.
   *
   * @param[in] key The key.
   *
   * @return A copy of the value, or nothing for a key the map does not hold.
   */
  std::optional<V> get(const Bls24CacheKey& key)
  {
    const _private::UniqueLock lock{m_mutex};
    const auto found{m_index.find(key)};
    if (found == m_index.end()) {
      return std::nullopt;
    }
    m_entries.splice(m_entries.begin(), m_entries, found->second);
    return found->second->second;
  }

  /**
   * Stores a value, forgetting the least used entry when the map is full.
   *
   * @param[in] key   The key.
   * @param[in] value The value.
   */
  void put(const Bls24CacheKey& key, const V& value)
  {
    const _private::UniqueLock lock{m_mutex};
    if (const auto found{m_index.find(key)}; found != m_index.end()) {
      found->second->second = value;
      m_entries.splice(m_entries.begin(), m_entries, found->second);
      return;
    }
    // Indexing may throw, so the list changes last.
    std::list<std::pair<Bls24CacheKey, V>> entry;
    entry.emplace_front(key, value);
    m_index.emplace(key, entry.begin());
    m_entries.splice(m_entries.begin(), entry);
    if (m_entries.size() > m_capacity) {
      m_index.erase(m_entries.back().first);
      m_entries.pop_back();
    }
  }

  /** Forgets every entry. */
  void clear()
  {
    const _private::UniqueLock lock{m_mutex};
    m_index.clear();
    m_entries.clear();
  }
};

/** The caches of a context, which hold public data the library wrote. */
struct Bls24Caches {
  //! Triples of a key, a digest and a signature that verified.
  Bls24CacheSet verified{kBls24VerifiedSlots};

  //! Sums of lists of public keys.
  Bls24LruMap<Bls24PublicKey> aggregates{kBls24AggregateCapacity};

  //! Shares of public keys, derived from coefficients at an id.
  Bls24LruMap<Bls24PublicKey> pk_shares{kBls24PkShareCapacity};
};
} // namespace dashpay::pkc::_details

#endif // defined(DASHPKC_ENABLE_STATEFUL)
