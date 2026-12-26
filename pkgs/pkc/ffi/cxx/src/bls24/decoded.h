//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#if defined(ENABLE_DASHPKC_STATEFUL)

#include <dashpay/_private/macros.h>
#include <dashpay/pkc/bls.h>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/status.h>

#include <cstddef>
#include <cstdint>
#include <memory>

extern "C" {
/**
 * A public key that passed every check, in the form the library computes
 * with. The library allocates it, and threads may read it at once.
 */
typedef struct dashpkc_bls24_pk_decoded dashpkc_bls24_pk_decoded;

/**
 * Decodes a public key, with every check of a key.
 *
 * @param[in]  pk  The public key.
 * @param[out] out The decoded key, which dashpkc_bls24_pk_decoded_free
 *                 releases. A failure leaves it as it was.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_bls24_pk_decode(const dashpkc_bls24_pk* pk, dashpkc_bls24_pk_decoded** out);

/**
 * Releases a decoded key.
 *
 * @param[in] key The key dashpkc_bls24_pk_decode wrote, or NULL for no effect.
 */
DASHPAY_EXPORT void dashpkc_bls24_pk_decoded_free(dashpkc_bls24_pk_decoded* key);

/**
 * Sums decoded public keys.
 *
 * @param[in]  keys @p n decoded keys.
 * @param[in]  n    The number of keys.
 * @param[out] out  The sum.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_pk_decoded_aggregate(
  const dashpkc_bls24_pk_decoded* const* keys, size_t n, dashpkc_bls24_pk* out
);

/**
 * Evaluates the polynomial with decoded public keys for coefficients at
 * @p id.
 *
 * @param[in]  keys @p n decoded keys, constant term first.
 * @param[in]  n    The number of keys, at least two.
 * @param[in]  id   The nonzero participant id.
 * @param[out] out  The participant's public key share.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_pk_decoded_derive_share(
  const dashpkc_bls24_pk_decoded* const* keys,
  size_t n,
  const dashpkc_bls_id* id,
  dashpkc_bls24_pk* out
);

/**
 * Verifies each signature by its decoded key over its digest, with one
 * pairing check for all.
 *
 * @param[in]  keys     @p n decoded keys.
 * @param[in]  digests  @p n digests of DASHPKC_BLS24_DIGEST_SIZE bytes, laid
 *                      end to end.
 * @param[in]  sigs     @p n signatures.
 * @param[in]  n        The number of items.
 * @param[out] statuses @p n statuses, DASHPKC_OK for an item that verifies.
 *
 * @return DASHPKC_OK when every status is written, or the status of the
 *         failure of the call.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_bls24_pk_decoded_verify_batch_digests(
  const dashpkc_bls24_pk_decoded* const* keys,
  const uint8_t* digests,
  const dashpkc_bls24_sig* sigs,
  size_t n,
  dashpkc_status* statuses
);
} // extern "C"

namespace dashpay::pkc::_details {
/** Shares a decoded key, which outlives its cache entry while in use. */
using Bls24DecodedKey = std::shared_ptr<const dashpkc_bls24_pk_decoded>;
} // namespace dashpay::pkc::_details

#endif // defined(ENABLE_DASHPKC_STATEFUL)
