#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Shim that keeps Bazel's output root under `.cache/bazel`."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

DEFAULT_OUTPUT_ROOT = Path(__file__).resolve().parents[1] / ".cache" / "bazel"

# Subcommands that accept `--repo_contents_cache`. Placing the empty flag
# immediately after the subcommand overrides a host `~/.bazelrc` while letting
# an explicit CLI flag win.
_REPO_CACHE_CMDS = frozenset({
  "aquery",
  "build",
  "coverage",
  "cquery",
  "fetch",
  "mod",
  "query",
  "run",
  "test",
  "vendor",
})

# Startup options that consume the next argv token when written without `=`.
_STARTUP_VALUE_OPTS = frozenset({
  "--bazelrc",
  "--blazerc",
  "--connect_timeout_secs",
  "--digest_function",
  "--host_jvm_args",
  "--install_base",
  "--local_startup_timeout_secs",
  "--max_idle_secs",
  "--output_base",
  "--output_user_root",
  "--server_javabase",
  "--startup_args",
})


def _with_repo_cache_disabled(args: list[str]) -> list[str]:
  idx = 0
  while idx < len(args):
    arg = args[idx]
    if arg == "--":
      break
    if arg in _STARTUP_VALUE_OPTS:
      idx += 2
      continue
    if arg.startswith("-"):
      idx += 1
      continue
    if arg in _REPO_CACHE_CMDS:
      return [*args[: idx + 1], "--repo_contents_cache=", *args[idx + 1 :]]
    break
  return args


def main() -> int:
  real = os.environ.get("BAZEL_REAL")
  if not real:
    print("bazel: run bazelisk, which sets BAZEL_REAL", file=sys.stderr)
    return 2
  output_root = os.environ.get("BAZEL_OUTPUT_USER_ROOT") or str(
    DEFAULT_OUTPUT_ROOT
  )
  args = _with_repo_cache_disabled(sys.argv[1:])
  argv = [real, f"--output_user_root={output_root}", *args]
  if os.name == "nt":
    return subprocess.run(argv, check=False).returncode  # noqa: S603
  os.execv(real, argv)  # noqa: S606


if __name__ == "__main__":
  sys.exit(main())
