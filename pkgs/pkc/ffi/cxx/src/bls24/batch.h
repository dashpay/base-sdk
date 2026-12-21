//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/status.h>

#include <algorithm>
#include <iterator>
#include <span>
#include <vector>

namespace dashpay::pkc {
/**
 * Converts the statuses the C interface wrote for the items of a batch.
 *
 * @param[in] statuses The status of each item.
 *
 * @return The result of each item.
 */
inline std::vector<BlsResult<void>> bls_batch_results(std::span<const dashpkc_status> statuses)
{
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
} // namespace dashpay::pkc
