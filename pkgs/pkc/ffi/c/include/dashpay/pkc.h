//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <dashpay/pkc/config.h>
#include <dashpay/pkc/entropy.h>
#include <dashpay/pkc/hash.h>
#include <dashpay/pkc/status.h>

#if defined(DASHPKC_ENABLE_BLS12)
#include <dashpay/pkc/bls12.h>
#endif // defined(DASHPKC_ENABLE_BLS12)

#if defined(DASHPKC_ENABLE_BLS24)
#include <dashpay/pkc/bls24.h>
#endif // defined(DASHPKC_ENABLE_BLS24)
