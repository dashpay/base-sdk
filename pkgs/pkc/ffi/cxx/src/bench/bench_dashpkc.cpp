//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#define ANKERL_NANOBENCH_IMPLEMENT

#include "bench/util/bench.h"

#include <nanobench.h>

#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <vector>

/**
 * Runs the benchmarks whose name holds the first argument, every benchmark
 * without one.
 *
 * @param[in] argc The count of arguments.
 * @param[in] argv The arguments, the first naming the program.
 *
 * @return EXIT_SUCCESS, as a failing check throws.
 */
int main(int argc, char** argv)
{
  const std::span<char*> args{argv, static_cast<size_t>(argc)};
  const std::string_view filter{args.size() > 1 ? std::string_view{args[1]} : std::string_view{}};
  std::vector<BenchCase> cases{bls24_benches().begin(), bls24_benches().end()};
  cases.insert(cases.end(), bls24_stateful_benches().begin(), bls24_stateful_benches().end());
  for (const BenchCase& bench_case : cases) {
    if (bench_case.name.find(filter) == std::string_view::npos) {
      continue;
    }
    ankerl::nanobench::Bench bench;
    bench.name(std::string{bench_case.name});
    bench_case.run(bench);
  }
  return EXIT_SUCCESS;
}
