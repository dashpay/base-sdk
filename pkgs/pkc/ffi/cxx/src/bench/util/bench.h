//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc.hpp>
#include <nanobench.h>

#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

using dashpay::pkc::Bls24PublicKey;
using dashpay::pkc::Bls24SecretKey;
using dashpay::pkc::Bls24Signature;
using dashpay::pkc::BlsShareId;
using dashpay::pkc::kBls24DigestLen;
using dashpay::pkc::kBlsIdLen;

/** A digest the digest operations take. */
using Digest = std::array<uint8_t, kBls24DigestLen>;

/** A benchmark, which configures and runs the bench it takes. */
struct BenchCase {
  //! The name the report prints.
  std::string_view name{};

  //! The body of the benchmark.
  void (*run)(ankerl::nanobench::Bench&){nullptr};
};

/** @return The benchmarks of BLS24-509. */
std::span<const BenchCase> bls24_benches();

/** @return The benchmarks of the stateful layer, none without it. */
std::span<const BenchCase> bls24_stateful_benches();

/**
 * Fails the benchmark when a check does not hold.
 *
 * @param[in] holds The check.
 */
inline void require(bool holds)
{
  if (!holds) {
    throw std::logic_error{"a benchmark check failed"};
  }
}

/**
 * Draws bytes from a generator the benchmark seeds.
 *
 * @param[in,out] rng The generator.
 *
 * @return The bytes.
 */
template <size_t N>
std::array<uint8_t, N> random_bytes(ankerl::nanobench::Rng& rng)
{
  std::array<uint8_t, N> bytes{};
  for (uint8_t& byte : bytes) {
    byte = static_cast<uint8_t>(rng());
  }
  return bytes;
}

/**
 * Derives a secret key from keying material the generator draws.
 *
 * @param[in,out] rng The generator.
 *
 * @return The key.
 */
inline Bls24SecretKey random_key(ankerl::nanobench::Rng& rng)
{
  return Bls24SecretKey::from_ikm(random_bytes<32>(rng)).value();
}

/**
 * Draws a share id.
 *
 * @param[in,out] rng The generator.
 *
 * @return The id.
 */
inline BlsShareId random_id(ankerl::nanobench::Rng& rng)
{
  return BlsShareId{random_bytes<kBlsIdLen>(rng)};
}

/** Keys, digests and their signatures, some of which fail to verify. */
struct Bls24BenchVectors {
  //! The secret keys.
  std::vector<Bls24SecretKey> sks{};

  //! The public keys of `sks`.
  std::vector<Bls24PublicKey> pks{};

  //! The digests, one for each key.
  std::vector<Digest> digests{};

  //! The signatures of the digests, by a stranger's key where `invalid` is set.
  std::vector<Bls24Signature> sigs{};

  //! Whether each signature fails to verify.
  std::vector<bool> invalid{};
};

/**
 * Builds the vectors of a benchmark.
 *
 * @param[in] count         The count of keys.
 * @param[in] invalid_count The count of signatures that fail, spread at random.
 * @param[in,out] rng       The generator.
 *
 * @return The vectors.
 */
Bls24BenchVectors build_vectors(size_t count, size_t invalid_count, ankerl::nanobench::Rng& rng);
