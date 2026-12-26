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
/**
 * Draws from the operating system's random source, which key generation,
 * splitting and encryption read. Those calls abort the process when the source
 * fails, so a caller checks the source before relying on them.
 *
 * @return DASHPKC_OK, or DASHPKC_ERR_ENTROPY_UNAVAILABLE when the source fails.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_check_entropy(void);

/**
 * Fills bytes from the operating system's random source.
 *
 * @param[out] out @p len bytes.
 * @param[in]  len The number of bytes.
 *
 * @return DASHPKC_OK, DASHPKC_ERR_ENTROPY_UNAVAILABLE when the source fails,
 *         or the status of another failure.
 */
DASHPAY_NODISCARD DASHPAY_EXPORT dashpkc_status dashpkc_fill_entropy(uint8_t* out, size_t len);
#if defined(__cplusplus)
}
#endif // defined(__cplusplus)
