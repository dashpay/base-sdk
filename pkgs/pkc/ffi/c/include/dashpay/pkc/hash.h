//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/_private/macros.h>
#include <dashpay/pkc/status.h>

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif // defined(__cplusplus)
/** Bytes in a SHA-256 digest. */
#define DASHPKC_SHA256_SIZE 32

/**
 * Hashes bytes with SHA-256.
 *
 * @param[in]  data @p len bytes.
 * @param[in]  len  The number of bytes.
 * @param[out] out  DASHPKC_SHA256_SIZE bytes.
 *
 * @return DASHPKC_OK, or the status of the failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status
dashpkc_sha256(const uint8_t* data, size_t len, uint8_t* out);
#if defined(__cplusplus)
}
#endif // defined(__cplusplus)
