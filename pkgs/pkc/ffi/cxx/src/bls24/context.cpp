//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/pkc/config.h>

#if defined(DASHPKC_ENABLE_STATEFUL)

#include "bls24/cache.h"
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
#include <iterator>
#include <memory>
#include <mutex>
#include <new>
#include <span>
#include <utility>
#include <vector>

namespace dashpay::pkc {
using _details::Bls24CacheKey;
using _details::BlsFfi;
using _private::FfiAllocator;
using _private::FfiBox;

namespace {
//! The tag of the cache of verified signatures.
constexpr uint8_t kVerifiedTag{'V'};

//! The tag of the cache of sums of keys.
constexpr uint8_t kAggregateTag{'A'};

//! The tag of the cache of derived key shares.
constexpr uint8_t kPkShareTag{'S'};

/** An item of a batch that is new to the set of verified signatures. */
struct Bls24VerifyMiss {
  //! The place of the item in the batch.
  size_t index{};

  //! The key of the item in the set of verified signatures.
  Bls24CacheKey verified{};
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
  std::vector<uint8_t> input;
  input.reserve(salt.size() + 1 + head.size() + pks.size() * kBls24PkLen);
  input.insert(input.end(), salt.begin(), salt.end());
  input.push_back(tag);
  input.insert(input.end(), head.begin(), head.end());
  for (const Bls24PublicKey& pk : pks) {
    std::ranges::copy(pk.to_bytes(), std::back_inserter(input));
  }
  Bls24CacheKey key{};
  return BlsFfi::call<void>(dashpkc_sha256, std::span<const uint8_t>{input}, key.data()).map([&] {
    return key;
  });
}

/**
 * Finds a key the context derived from the inputs before, or derives it.
 *
 * @param[in,out] cache The cache of the derivation.
 * @param[in] key       The cache key of the inputs, or its failure.
 * @param[in] derive    Derives the key, or fails.
 *
 * @return The key, or the failure.
 */
template <typename F>
BlsResult<Bls24PublicKey>
derived(_details::Bls24LruMap<Bls24PublicKey>& cache, const BlsResult<Bls24CacheKey>& key, F derive)
{
  return key.and_then([&](const Bls24CacheKey& of_inputs) {
    if (auto found{cache.get(of_inputs)}) {
      return BlsResult<Bls24PublicKey>{*found};
    }
    return derive().map([&](const Bls24PublicKey& pk) {
      cache.put(of_inputs, pk);
      return pk;
    });
  });
}
} // namespace

std::once_flag Bls24Context::s_once{};
BlsResult<void> Bls24Context::s_result{};
std::unique_ptr<Bls24Context, Bls24Context::Bls24ContextCloser> Bls24Context::s_owner{};
std::atomic<Bls24Context*> Bls24Context::s_context{nullptr};

void Bls24Context::Bls24ContextCloser::operator()(Bls24Context* context) const
{
  // A callback that exits would wait for itself, so the context stays.
  if (!Bls24Worker::in_callback()) {
    const FfiBox<Bls24Context> owner{context};
  }
}

Bls24Context::Bls24Context()
    : m_caches{std::make_unique<_details::Bls24Caches>()}
{
}

BlsResult<void> Bls24Context::init()
{
  std::call_once(s_once, [] {
    // The room returns to the library when the constructor throws.
    using Bls24ContextRoom = std::unique_ptr<Bls24Context, void (*)(Bls24Context*)>;
    Bls24ContextRoom room{
      FfiAllocator<Bls24Context>{}.allocate(/*n=*/1), [](Bls24Context* unbuilt) {
        FfiAllocator<Bls24Context>{}.deallocate(unbuilt, /*n=*/1);
      }
    };
    new (room.get()) Bls24Context{};
    FfiBox<Bls24Context> context{room.release()};
    s_result =
      BlsFfi::call<void>(dashpkc_check_entropy)
        .and_then([] { return BlsFfi::call<void>(dashpkc_bls24_self_test); })
        .and_then([&] {
          return BlsFfi::call<void>(dashpkc_fill_entropy, std::span<uint8_t>{context->m_salt});
        });
    if (s_result) {
      s_owner.reset(context.release());
      s_context.store(s_owner.get(), std::memory_order_release);
    }
  });
  return s_result;
}

Bls24Context::~Bls24Context()
{
  // Callbacks of the work that waits still find the context.
  m_worker.close();
  // A call that outlives the context finds no context and aborts.
  s_context.store(nullptr, std::memory_order_release);
}

Bls24Context& Bls24Context::get()
{
  Bls24Context* const context{s_context.load(std::memory_order_acquire)};
  if (context == nullptr) {
    // No context exists before `init` succeeds.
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
  std::vector<Bls24VerifyMiss> sent;
  std::vector<Bls24PublicKey> sent_pks;
  std::vector<std::array<uint8_t, kBls24DigestLen>> sent_digests;
  std::vector<Bls24Signature> sent_sigs;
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
    sent.push_back({i, *verified});
    sent_pks.push_back(pks[i]);
    sent_digests.push_back(digests[i]);
    sent_sigs.push_back(sigs[i]);
  }
  if (sent.empty()) {
    return results;
  }
  const auto verified{Bls24Signature::verify_batch_digests(sent_pks, sent_digests, sent_sigs)};
  if (!verified) {
    return BlsUnexpected{verified.error()};
  }
  for (size_t j{0}; j < sent.size(); ++j) {
    if ((*verified)[j]) {
      m_caches->verified.insert(sent[j].verified);
    }
    results[sent[j].index] = (*verified)[j];
  }
  return results;
}

BlsResult<Bls24PublicKey> Bls24Context::aggregate(std::span<const Bls24PublicKey> pks)
{
  return derived(m_caches->aggregates, key_of(m_salt, kAggregateTag, {}, pks), [&] {
    return Bls24PublicKey::aggregate(pks);
  });
}

BlsResult<Bls24PublicKey>
Bls24Context::derive_share(std::span<const Bls24PublicKey> master_pks, const BlsShareId& id)
{
  return derived(m_caches->pk_shares, key_of(m_salt, kPkShareTag, id.as_bytes(), master_pks), [&] {
    return Bls24PublicKey::derive_share(master_pks, id);
  });
}

BlsResult<void> Bls24Context::fast_verify_aggregates_digest(
  const Bls24Signature& sig,
  const std::array<uint8_t, kBls24DigestLen>& digest,
  std::span<const Bls24PublicKey> pks
)
{
  const auto sum{aggregate(pks)};
  if (!sum) {
    // Valid keys have an invalid sum only when they cancel.
    const bool cancels{sum.error() == BlsError::InvalidPublicKey};
    return BlsUnexpected{cancels ? BlsError::VerifyFailed : sum.error()};
  }
  return verify_digest(*sum, digest, sig);
}

void Bls24Context::clear_caches()
{
  m_caches->verified.clear();
  m_caches->aggregates.clear();
  m_caches->pk_shares.clear();
}
} // namespace dashpay::pkc

#endif // defined(DASHPKC_ENABLE_STATEFUL)
