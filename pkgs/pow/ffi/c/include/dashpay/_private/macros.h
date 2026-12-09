//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

/** Marks a function the library exports. */
#if defined(DASHPAY_STATIC)
#define DASHPAY_EXPORT
#elif defined(_WIN32) || defined(__CYGWIN__)
#define DASHPAY_EXPORT __declspec(dllimport)
#elif defined(__GNUC__) || defined(__clang__)
#define DASHPAY_EXPORT __attribute__((visibility("default")))
#else
#define DASHPAY_EXPORT
#endif
