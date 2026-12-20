//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#if defined(ENABLE_DASHPKC_STATEFUL)

#include <dashpay/_private/allocators.h>
#include <dashpay/pkc/bls/error.hpp>
#include <dashpay/pkc/bls24.h>
#include <dashpay/pkc/bls24/context.hpp>
#include <dashpay/pkc/entropy.h>

#include <atomic>
#include <cstdlib>
#include <mutex>
#include <new>

namespace dashpay::pkc {
using _details::BlsFfi;
using _private::FfiAllocator;
using _private::FfiBox;

std::once_flag Bls24Context::s_once{};
BlsResult<void> Bls24Context::s_result{};
FfiBox<Bls24Context> Bls24Context::s_owner{};
std::atomic<Bls24Context*> Bls24Context::s_context{nullptr};

BlsResult<void> Bls24Context::init()
{
  std::call_once(s_once, [] {
    s_result = BlsFfi::call<void>(dashpkc_check_entropy).and_then([] {
      return BlsFfi::call<void>(dashpkc_bls24_self_test);
    });
    if (s_result) {
      s_owner.reset(new (FfiAllocator<Bls24Context>{}.allocate(/*n=*/1)) Bls24Context{});
      s_context.store(s_owner.get(), std::memory_order_release);
    }
  });
  return s_result;
}

Bls24Context& Bls24Context::get()
{
  Bls24Context* const context{s_context.load(std::memory_order_acquire)};
  if (context == nullptr) {
    // Stateful calls before a successful `init` are a mistake of the program.
    std::abort();
  }
  return *context;
}
} // namespace dashpay::pkc

#endif // defined(ENABLE_DASHPKC_STATEFUL)
