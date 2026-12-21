//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#if defined(ENABLE_DASHPKC_STATEFUL)

#include "bls24/batch.h"
#include "bls24/cache.h"
#include "bls24/decoded.h"
#include "buildprefs.h"

#include <dashpay/_private/allocators.h>
#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls/share_id.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/context.hpp>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/sign.hpp>
#include <dashpay/pkc/entropy.h>
#include <dashpay/pkc/hash.h>
#include <dashpay/pkc/status.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <new>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

namespace dashpay::pkc {
using _details::Bls24CacheKey;
using _details::Bls24DecodedKey;
using _details::BlsFfi;
using _private::FfiAllocator;
using _private::FfiBox;

namespace {
//! The tag of the cache of verified signatures.
constexpr uint8_t kVerifiedTag{'V'};

//! The tag of the cache of decoded keys.
constexpr uint8_t kKeyTag{'K'};

//! The tag of the cache of sums of keys.
constexpr uint8_t kAggregateTag{'A'};

//! The tag of the cache of derived key shares.
constexpr uint8_t kPkShareTag{'S'};

/** An item of a batch that is new to the set of verified signatures. */
struct Bls24Miss {
  //! The place of the item in the batch.
  size_t index{};

  //! The key of the item in the set of verified signatures.
  Bls24CacheKey verified{};

  //! The key of its public key in the cache of decoded keys.
  Bls24CacheKey key{};
};

/**
 * Derives the cache key of inputs.
 *
 * @param[in] salt The salt of the context.
 * @param[in] tag  The byte that names the cache.
 * @param[in] head The inputs ahead of the keys.
 * @param[in] pks  The keys.
 *
 * @return The salted SHA-256 of the tag and the inputs, or the failure.
 */
BlsResult<Bls24CacheKey> key_of(
  const Bls24CacheKey& salt,
  uint8_t tag,
  std::span<const uint8_t> head,
  std::span<const Bls24PublicKey> pks
)
{
  // A key is its encoding and nothing else, so a list of keys reads as bytes.
  static_assert(sizeof(Bls24PublicKey) == kBls24PkLen);
  const auto* const keys = reinterpret_cast<const uint8_t*>(pks.data());
  std::vector<uint8_t> input;
  input.reserve(salt.size() + 1 + head.size() + pks.size_bytes());
  input.insert(input.end(), salt.begin(), salt.end());
  input.push_back(tag);
  input.insert(input.end(), head.begin(), head.end());
  input.insert(input.end(), keys, keys + pks.size_bytes());
  Bls24CacheKey key{};
  return BlsFfi::call<void>(dashpkc_sha256, std::span<const uint8_t>{input}, key.data()).map([&] {
    return key;
  });
}

/**
 * Finds a decoded key, or has the library decode the key.
 *
 * @param[in,out] cache The cache of decoded keys.
 * @param[in] key       The cache key of the key.
 * @param[in] pk        The key.
 *
 * @return The decoded key, or the failure.
 */
BlsResult<Bls24DecodedKey> decoded(
  _details::Bls24LruMap<Bls24DecodedKey>& cache, const Bls24CacheKey& key, const Bls24PublicKey& pk
)
{
  if (auto found{cache.get(key)}) {
    return std::move(*found);
  }
  dashpkc_bls24_pk_decoded* raw{nullptr};
  return BlsFfi::call<void>(dashpkc_bls24_pk_decode, pk, &raw).map([&] {
    Bls24DecodedKey owned{raw, dashpkc_bls24_pk_decoded_free};
    cache.put(key, owned);
    return owned;
  });
}

/**
 * Finds each decoded key, or has the library decode the key.
 *
 * @param[in] salt      The salt of the context.
 * @param[in,out] cache The cache of decoded keys.
 * @param[in] pks       The keys.
 *
 * @return The decoded keys in the order of the keys, or the failure.
 */
BlsResult<std::vector<Bls24DecodedKey>> decoded_all(
  const Bls24CacheKey& salt,
  _details::Bls24LruMap<Bls24DecodedKey>& cache,
  std::span<const Bls24PublicKey> pks
)
{
  std::vector<Bls24DecodedKey> keys;
  keys.reserve(pks.size());
  for (const Bls24PublicKey& pk : pks) {
    auto found{key_of(salt, kKeyTag, {}, {&pk, 1}).and_then([&](const Bls24CacheKey& key) {
      return decoded(cache, key, pk);
    })};
    if (!found) {
      return BlsUnexpected{found.error()};
    }
    keys.push_back(std::move(*found));
  }
  return keys;
}

/**
 * Lists decoded keys as the library takes them.
 *
 * @param[in] keys The keys, which must outlive the list.
 *
 * @return A pointer to each key.
 */
std::vector<const dashpkc_bls24_pk_decoded*> borrow(std::span<const Bls24DecodedKey> keys)
{
  std::vector<const dashpkc_bls24_pk_decoded*> out(keys.size());
  std::ranges::transform(keys, out.begin(), &Bls24DecodedKey::get);
  return out;
}

/**
 * Finds a key the context derived from keys before, or derives it from the
 * decoded keys.
 *
 * @param[in,out] cache The cache of the derivation.
 * @param[in] key       The cache key of the inputs, or its failure.
 * @param[in] decode    Decodes the keys, or fails.
 * @param[in] derive    Derives the key from the decoded keys.
 *
 * @return The key, or the failure.
 */
template <typename D, typename F>
BlsResult<Bls24PublicKey> derived(
  _details::Bls24LruMap<Bls24PublicKey>& cache,
  const BlsResult<Bls24CacheKey>& key,
  D decode,
  F derive
)
{
  return key.and_then([&](const Bls24CacheKey& of_inputs) {
    if (auto found{cache.get(of_inputs)}) {
      return BlsResult<Bls24PublicKey>{*found};
    }
    return decode().and_then(derive).map([&](const Bls24PublicKey& pk) {
      cache.put(of_inputs, pk);
      return pk;
    });
  });
}
} // namespace

std::once_flag Bls24Context::s_once{};
BlsResult<void> Bls24Context::s_result{};
FfiBox<Bls24Context> Bls24Context::s_owner{};
std::atomic<Bls24Context*> Bls24Context::s_context{nullptr};

Bls24Context::Bls24Context()
    : m_caches{std::make_unique<_details::Bls24Caches>()}
{
}

BlsResult<void> Bls24Context::init()
{
  std::call_once(s_once, [] {
    // The room returns to the library when the constructor throws.
    using Room = std::unique_ptr<Bls24Context, void (*)(Bls24Context*)>;
    Room room{FfiAllocator<Bls24Context>{}.allocate(/*n=*/1), [](Bls24Context* unbuilt) {
                FfiAllocator<Bls24Context>{}.deallocate(unbuilt, /*n=*/1);
              }};
    new (room.get()) Bls24Context{};
    FfiBox<Bls24Context> context{room.release()};
    s_result =
      BlsFfi::call<void>(dashpkc_check_entropy)
        .and_then([] { return BlsFfi::call<void>(dashpkc_bls24_self_test); })
        .and_then([&] {
          return BlsFfi::call<void>(dashpkc_fill_entropy, std::span<uint8_t>{context->m_salt});
        });
    if (s_result) {
      s_owner = std::move(context);
      s_context.store(s_owner.get(), std::memory_order_release);
    }
  });
  return s_result;
}

Bls24Context::~Bls24Context()
{
  // Callbacks of the work that waits still find the context.
  m_worker.stop();
  // A call that outlives the context finds no context and aborts.
  s_context.store(nullptr, std::memory_order_release);
}

Bls24Context& Bls24Context::get()
{
  Bls24Context* const context{s_context.load(std::memory_order_acquire)};
  if (context == nullptr) {
    // Stateful calls before a successful `init` are a mistake of the program.
    std::abort();
  }
  return *context;
}

BlsResult<void> Bls24Context::verify_digest(
  const Bls24PublicKey& pk,
  const std::array<uint8_t, kBls24DigestLen>& digest,
  const Bls24Signature& sig
)
{
  return verify_batch_digests({&pk, 1}, {&digest, 1}, {&sig, 1}).and_then([](const auto& results) {
    return results.front();
  });
}

BlsResult<std::vector<BlsResult<void>>> Bls24Context::verify_batch_digests(
  std::span<const Bls24PublicKey> pks,
  std::span<const std::array<uint8_t, kBls24DigestLen>> digests,
  std::span<const Bls24Signature> sigs
)
{
  if (pks.size() != digests.size() || pks.size() != sigs.size()) {
    return BlsUnexpected{BlsError::CountMismatch};
  }
  std::vector<BlsResult<void>> results(pks.size());
  std::vector<Bls24Miss> misses;
  for (size_t i{0}; i < pks.size(); ++i) {
    std::array<uint8_t, kBls24DigestLen + kBls24SigLen> head{};
    std::ranges::copy(sigs[i].to_bytes(), std::ranges::copy(digests[i], head.begin()).out);
    const auto verified{key_of(m_salt, kVerifiedTag, head, pks.subspan(i, 1))};
    if (!verified) {
      return BlsUnexpected{verified.error()};
    }
    if (m_caches->verified.contains(*verified)) {
      continue;
    }
    const auto key{key_of(m_salt, kKeyTag, {}, pks.subspan(i, 1))};
    if (!key) {
      return BlsUnexpected{key.error()};
    }
    misses.push_back({i, *verified, *key});
  }
  std::vector<Bls24Miss> sent;
  std::vector<Bls24DecodedKey> keys;
  std::vector<std::array<uint8_t, kBls24DigestLen>> sent_digests;
  std::vector<Bls24Signature> sent_sigs;
  for (const Bls24Miss& miss : misses) {
    auto key{decoded(m_caches->keys, miss.key, pks[miss.index])};
    if (!key) {
      results[miss.index] = BlsUnexpected{key.error()};
      continue;
    }
    sent.push_back(miss);
    keys.push_back(std::move(*key));
    sent_digests.push_back(digests[miss.index]);
    sent_sigs.push_back(sigs[miss.index]);
  }
  if (sent.empty()) {
    return results;
  }
  std::vector<dashpkc_status> statuses(sent.size(), DASHPKC_OK);
  const dashpkc_status status{dashpkc_bls24_pk_decoded_verify_batch_digests(
    /*keys=*/borrow(keys).data(),
    /*digests=*/reinterpret_cast<const uint8_t*>(sent_digests.data()),
    /*sigs=*/std::get<0>(BlsFfi::lower(std::span<const Bls24Signature>{sent_sigs})),
    /*n=*/sent.size(),
    /*statuses=*/statuses.data()
  )};
  if (status != DASHPKC_OK) {
    return BlsUnexpected{static_cast<BlsError>(status)};
  }
  const std::vector<BlsResult<void>> verified{bls_batch_results(statuses)};
  for (size_t j{0}; j < sent.size(); ++j) {
    if (verified[j]) {
      m_caches->verified.insert(sent[j].verified);
    }
    results[sent[j].index] = verified[j];
  }
  return results;
}

BlsResult<void> Bls24Context::warm(std::span<const Bls24PublicKey> pks)
{
  return decoded_all(m_salt, m_caches->keys, pks).map([](const auto&) { });
}

BlsResult<Bls24PublicKey> Bls24Context::aggregate(std::span<const Bls24PublicKey> pks)
{
  return derived(
    m_caches->aggregates,
    key_of(m_salt, kAggregateTag, {}, pks),
    [&] { return decoded_all(m_salt, m_caches->keys, pks); },
    [](const auto& keys) {
      return BlsFfi::call<Bls24PublicKey>(dashpkc_bls24_pk_decoded_aggregate, borrow(keys));
    }
  );
}

BlsResult<Bls24PublicKey>
Bls24Context::derive_share(std::span<const Bls24PublicKey> master_pks, const BlsShareId& id)
{
  return derived(
    m_caches->pk_shares,
    key_of(m_salt, kPkShareTag, id.as_bytes(), master_pks),
    [&] { return decoded_all(m_salt, m_caches->keys, master_pks); },
    [&](const auto& keys) {
      return BlsFfi::call<Bls24PublicKey>(dashpkc_bls24_pk_decoded_derive_share, borrow(keys), id);
    }
  );
}

BlsResult<void> Bls24Context::fast_verify_aggregates_digest(
  const Bls24Signature& sig,
  const std::array<uint8_t, kBls24DigestLen>& digest,
  std::span<const Bls24PublicKey> pks
)
{
  return aggregate(pks).and_then([&](const Bls24PublicKey& sum) {
    return verify_digest(sum, digest, sig);
  });
}

void Bls24Context::clear_caches()
{
  m_caches->verified.clear();
  m_caches->keys.clear();
  m_caches->aggregates.clear();
  m_caches->pk_shares.clear();
}
} // namespace dashpay::pkc

#endif // defined(ENABLE_DASHPKC_STATEFUL)
