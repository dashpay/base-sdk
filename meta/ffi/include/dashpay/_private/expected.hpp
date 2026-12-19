//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#pragma once

#include <cassert>
#include <exception>
#include <functional>
#include <type_traits>
#include <utility>

// The guards, the version and the assertion of `tl::expected` are set aside
// around the copy below. A copy the application includes for itself stands
// beside it, and an application's `TL_ASSERT` stays out of this copy.
#pragma push_macro("TL_ASSERT")
#pragma push_macro("TL_EXPECTED_HPP")
#pragma push_macro("TL_EXPECTED_VERSION_MAJOR")
#pragma push_macro("TL_EXPECTED_VERSION_MINOR")
#pragma push_macro("TL_EXPECTED_VERSION_PATCH")
#pragma push_macro("TL_GCC_LESS_8_TRIVIALLY_COPY_CONSTRUCTIBLE_MUTEX")
#pragma push_macro("TL_MONOSTATE_INPLACE_MUTEX")
#pragma push_macro("TL_TRAITS_MUTEX")
#undef TL_ASSERT
#undef TL_EXPECTED_HPP
#undef TL_EXPECTED_VERSION_MAJOR
#undef TL_EXPECTED_VERSION_MINOR
#undef TL_EXPECTED_VERSION_PATCH
#undef TL_GCC_LESS_8_TRIVIALLY_COPY_CONSTRUCTIBLE_MUTEX
#undef TL_MONOSTATE_INPLACE_MUTEX
#undef TL_TRAITS_MUTEX

namespace dashpay::_private {
#include <dashpay/_private/tl/expected.hpp>
} // namespace dashpay::_private

#undef TL_ASSERT
#undef TL_EXPECTED_VERSION_MAJOR
#undef TL_EXPECTED_VERSION_MINOR
#undef TL_EXPECTED_VERSION_PATCH
#pragma pop_macro("TL_ASSERT")
#pragma pop_macro("TL_EXPECTED_HPP")
#pragma pop_macro("TL_EXPECTED_VERSION_MAJOR")
#pragma pop_macro("TL_EXPECTED_VERSION_MINOR")
#pragma pop_macro("TL_EXPECTED_VERSION_PATCH")
#pragma pop_macro("TL_GCC_LESS_8_TRIVIALLY_COPY_CONSTRUCTIBLE_MUTEX")
#pragma pop_macro("TL_MONOSTATE_INPLACE_MUTEX")
#pragma pop_macro("TL_TRAITS_MUTEX")
