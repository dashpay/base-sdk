//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include <dashpay/_private/memops.hpp>
#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/public.hpp>
#include <dashpay/pkc/bls24/secret.hpp>
#include <dashpay/pkc/bls24/sign.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iterator>
#include <span>
#include <vector>

namespace dashpay::pkc {
using _details::BlsFfi;
using _private::ffi_byte_strings;
using _private::FfiByteStrings;

BlsResult<Bls24Signature> Bls24Signature::aggregate(std::span<const Bls24Signature> sigs)
{
  return BlsFfi::call<Bls24Signature>(dashpkc_bls24_sig_aggregate, BlsFfi::pointers(sigs));
}

BlsResult<Bls24Signature> Bls24Signature::sub_insecure(const Bls24Signature& other) const
{
  return BlsFfi::call<Bls24Signature>(dashpkc_bls24_sig_sub_insecure, *this, other);
}

BlsResult<Bls24PublicKey> Bls24PublicKey::aggregate(std::span<const Bls24PublicKey> pks)
{
  return BlsFfi::call<Bls24PublicKey>(dashpkc_bls24_pk_aggregate, BlsFfi::pointers(pks));
}

BlsResult<Bls24SecretKey> Bls24SecretKey::aggregate(std::span<const Bls24SecretKey> sks)
{
  return BlsFfi::raws(sks).and_then([](const auto& raw) {
    return BlsFfi::call<Bls24SecretKey>(dashpkc_bls24_sk_aggregate, raw);
  });
}

BlsResult<std::vector<BlsResult<void>>> Bls24Signature::verify_batch_digests(
  std::span<const Bls24PublicKey> pks,
  std::span<const std::array<uint8_t, kBls24DigestLen>> digests,
  std::span<const Bls24Signature> sigs
)
{
  if (pks.size() != digests.size() || pks.size() != sigs.size()) {
    return BlsUnexpected{BlsError::CountMismatch};
  }
  std::vector<dashpkc_status> statuses(pks.size(), DASHPKC_ERR_VERIFY_FAILED);
  const auto* const bytes = reinterpret_cast<const uint8_t*>(digests.data());
  const dashpkc_status status{dashpkc_bls24_sig_verify_batch_digests(
    /*pks=*/BlsFfi::pointers(pks).data(),
    /*digests=*/bytes,
    /*sigs=*/BlsFfi::pointers(sigs).data(),
    /*n=*/pks.size(),
    /*statuses=*/statuses.data()
  )};
  if (status != DASHPKC_OK) {
    return BlsUnexpected{static_cast<BlsError>(status)};
  }
  std::vector<BlsResult<void>> results;
  results.reserve(statuses.size());
  std::ranges::transform(
    statuses,
    std::back_inserter(results),
    [](dashpkc_status item) -> BlsResult<void> {
      if (item != DASHPKC_OK) {
        return BlsUnexpected{static_cast<BlsError>(item)};
      }
      return {};
    }
  );
  return results;
}

BlsResult<void> Bls24Signature::verify_aggregates_digests(
  std::span<const std::array<uint8_t, kBls24DigestLen>> digests, std::span<const Bls24PublicKey> pks
) const
{
  const auto* const bytes = reinterpret_cast<const uint8_t*>(digests.data());
  return BlsFfi::call<void>(
    dashpkc_bls24_sig_verify_aggregates_digests, *this, bytes, digests.size(), BlsFfi::pointers(pks)
  );
}

BlsResult<void> Bls24Signature::verify_aggregates_messages(
  std::span<const std::span<const uint8_t>> msgs, std::span<const Bls24PublicKey> pks
) const
{
  if (msgs.size() != pks.size()) {
    return BlsUnexpected{BlsError::CountMismatch};
  }
  const FfiByteStrings flat{ffi_byte_strings(msgs)};
  return BlsFfi::call<void>(
    dashpkc_bls24_sig_verify_aggregates_messages, *this, flat, BlsFfi::pointers(pks)
  );
}

BlsResult<void> Bls24Signature::fast_verify_aggregates_digest(
  const std::array<uint8_t, kBls24DigestLen>& digest, std::span<const Bls24PublicKey> pks
) const
{
  return BlsFfi::call<void>(
    dashpkc_bls24_sig_fast_verify_aggregates_digest, *this, digest, BlsFfi::pointers(pks)
  );
}

BlsResult<void> Bls24Signature::fast_verify_aggregates_message(
  std::span<const uint8_t> msg, std::span<const Bls24PublicKey> pks
) const
{
  return BlsFfi::call<void>(
    dashpkc_bls24_sig_fast_verify_aggregates_message, *this, msg, BlsFfi::pointers(pks)
  );
}
} // namespace dashpay::pkc
