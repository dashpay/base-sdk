//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#if defined(ENABLE_DASHPKC_STATEFUL)

#include <dashpay/pkc.hpp>

#include <boost/test/unit_test.hpp>

using dashpay::pkc::Bls24Context;

BOOST_AUTO_TEST_SUITE(bls24_context_tests)

BOOST_AUTO_TEST_CASE(the_context_opens_once)
{
  BOOST_CHECK(Bls24Context::init().has_value());
  Bls24Context& context{Bls24Context::get()};
  // A second call opens nothing new and keeps the first result.
  BOOST_CHECK(Bls24Context::init().has_value());
  BOOST_CHECK(&Bls24Context::get() == &context);
}

BOOST_AUTO_TEST_SUITE_END()

#endif // defined(ENABLE_DASHPKC_STATEFUL)
