#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Run Cargo tests, fuzz corpus checks and commit-range validation.

Usage:

  ./contrib/check.py
  ./contrib/check.py test -p dash-pow -p dash-pow-ffi
  ./contrib/check.py fuzz
  ./contrib/check.py comb [tip | base tip]
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from common import (
  DEFAULT_BASE,
  RETCODE_ERR,
  RETCODE_PASS,
  RETCODE_SKIP,
  declare_verbs,
  find_up_dir,
  git_out,
  is_workspace_root,
  require_bin,
)

if TYPE_CHECKING:
  import argparse

_FEATURE_SETS: tuple[tuple[str, ...], ...] = (
  (),
  ("--all-features",),
  ("--no-default-features",),
)


def _run(
  argv: list[str],
  cwd: Path,
  *,
  env: dict[str, str] | None = None,
) -> int:
  print(f"+ {shlex.join(argv)}", flush=True)
  return subprocess.run(  # noqa: S603
    argv,
    cwd=str(cwd),
    env=env,
    check=False,
  ).returncode


def _has_cargo_subcmd(cargo: str, subcmd: str) -> bool:
  return shutil.which(f"cargo-{subcmd}") is not None and (
    subprocess.run(  # noqa: S603
      [cargo, subcmd, "--version"],
      stdout=subprocess.DEVNULL,
      stderr=subprocess.DEVNULL,
      check=False,
    ).returncode
    == 0
  )


def _test_workspace(repo_root: Path, cargo: str) -> int:
  env = {**os.environ, "RUSTDOCFLAGS": "-D warnings"}
  use_nextest = _has_cargo_subcmd(cargo, "nextest")
  nextest_cfg = str(repo_root / ".cargo" / "nextest.toml")

  cmds: list[list[str]] = [
    [
      cargo,
      "clippy",
      "--workspace",
      "--all-targets",
      *feat,
      "--",
      "-D",
      "warnings",
    ]
    for feat in _FEATURE_SETS
  ]
  if use_nextest:
    cmds += [
      [
        cargo,
        "nextest",
        "run",
        "--workspace",
        *feat,
        "--config-file",
        nextest_cfg,
        "--no-tests=warn",
      ]
      for feat in _FEATURE_SETS
    ]
  else:
    print(
      "check: cargo-nextest not found, falling back to cargo test",
      file=sys.stderr,
    )
    cmds += [
      [cargo, "test", "--workspace", "--lib", "--bins", "--tests", *feat]
      for feat in _FEATURE_SETS
    ]
  cmds += [
    [cargo, "test", "--workspace", "--doc", *feat] for feat in _FEATURE_SETS
  ]
  cmds.append([cargo, "doc", "--workspace", "--no-deps", "--features", "full"])
  cmds += [
    [cargo, "test", "--workspace", "--benches", *feat]
    for feat in _FEATURE_SETS
  ]

  for argv in cmds:
    rc = _run(argv, repo_root, env=env)
    if rc != 0:
      return rc
  return RETCODE_PASS


def _test_packages(repo_root: Path, cargo: str, packages: list[str]) -> int:
  env = {**os.environ, "RUSTDOCFLAGS": "-D warnings"}
  pkg_args = [arg for pkg in packages for arg in ("-p", pkg)]
  use_nextest = _has_cargo_subcmd(cargo, "nextest")
  nextest_cfg = str(repo_root / ".cargo" / "nextest.toml")

  each = ("--exclude-features", "default", "--each-feature")
  powerset = ("--exclude-features", "default", "--feature-powerset")
  cmds: list[list[str]] = [
    [
      cargo,
      "hack",
      *pkg_args,
      *powerset,
      "clippy",
      "--all-targets",
      "--",
      "-D",
      "warnings",
    ],
  ]
  if use_nextest:
    cmds.append([
      cargo,
      "hack",
      *pkg_args,
      *each,
      "nextest",
      "run",
      "--config-file",
      nextest_cfg,
      "--no-tests=warn",
    ])
  else:
    print(
      "check: cargo-nextest not found, falling back to cargo test",
      file=sys.stderr,
    )
    cmds.append([
      cargo,
      "hack",
      *pkg_args,
      *each,
      "test",
      "--lib",
      "--bins",
      "--tests",
    ])
  cmds.append([cargo, "hack", *pkg_args, *each, "test", "--doc"])
  cmds.append([cargo, "hack", *pkg_args, *each, "test", "--benches"])

  for argv in cmds:
    rc = _run(argv, repo_root, env=env)
    if rc != 0:
      return rc
  return RETCODE_PASS


def _run_fuzz(repo_root: Path, cargo: str) -> int:
  git_out(repo_root, "submodule", "update", "--init", "third_party/sphlib")
  manifest = str(repo_root / "fuzz" / "Cargo.toml")
  rc = _run(
    [
      cargo,
      "test",
      "--manifest-path",
      manifest,
      "--locked",
      "-p",
      "dash-pow-fuzz",
    ],
    repo_root,
  )
  if rc != 0:
    return rc
  portable_env = {**os.environ, "RUSTFLAGS": ""}
  return _run(
    [
      cargo,
      "test",
      "--manifest-path",
      manifest,
      "--locked",
      "-p",
      "dash-pow-fuzz",
      "--features",
      "dash-pow/portable",
    ],
    repo_root,
    env=portable_env,
  )


def _run_comb(repo_root: Path, refs: list[str]) -> int:
  base = refs[0] if len(refs) >= 2 else DEFAULT_BASE
  tip = refs[-1] if refs else "HEAD"
  filter_py = str(repo_root / "contrib" / "git_filter.py")

  rc = _run(
    [
      sys.executable,
      filter_py,
      "--fast-fail",
      "--env",
      "NEXTEST_PROFILE=fail-fast",
      base,
      tip,
      "--",
      sys.executable,
      "contrib/check.py",
      "commit",
    ],
    repo_root,
  )
  if rc not in (RETCODE_PASS, RETCODE_SKIP):
    return rc
  tip_sha = git_out(repo_root, "rev-parse", tip)
  return _run(
    [
      sys.executable,
      filter_py,
      "--single",
      tip_sha,
      "--",
      sys.executable,
      "maint/lint_all.py",
      "--full",
    ],
    repo_root,
  )


def _parse_args() -> argparse.Namespace:
  parser = declare_verbs(
    "Run Cargo tests, fuzz corpus checks and commit-range validation.",
    {
      "test": "run clippy, tests, doctests, rustdoc and bench checks",
      "fuzz": "replay fuzz corpora against sphlib",
      "commit": "run fast linters, tests and fuzz checks on the checkout",
      "comb": "validate every commit in base..tip, then full linters on HEAD",
    },
  )
  parser.add_argument(
    "-p",
    "--package",
    action="append",
    default=[],
    metavar="PKG",
    help="Cargo package to check with cargo-hack (repeatable, 'test' only)",
  )
  parser.add_argument(
    "refs",
    nargs="*",
    metavar="ref",
    help="base and/or tip ref for 'comb' (0, 1 or 2)",
  )
  args = parser.parse_args()
  if args.package and args.verb != "test":
    parser.error("-p/--package is only accepted by 'test'")
  if args.refs and args.verb != "comb":
    parser.error("refs are only accepted by 'comb'")
  if len(args.refs) > 2:
    parser.error("too many refs (expected 0-2)")
  return args


def main() -> int:
  args = _parse_args()
  repo_root = find_up_dir(
    Path.cwd(), is_workspace_root, "workspace Cargo.toml"
  )
  cargo = require_bin("cargo")

  if args.verb == "test":
    if args.package:
      return _test_packages(repo_root, cargo, args.package)
    return _test_workspace(repo_root, cargo)
  if args.verb == "fuzz":
    return _run_fuzz(repo_root, cargo)
  if args.verb == "commit":
    lint_all = str(repo_root / "maint" / "lint_all.py")
    for step in (
      lambda: _run([sys.executable, lint_all], repo_root),
      lambda: _test_workspace(repo_root, cargo),
      lambda: _run_fuzz(repo_root, cargo),
    ):
      rc = step()
      if rc != 0:
        return rc
    return RETCODE_PASS
  return _run_comb(repo_root, args.refs)


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
