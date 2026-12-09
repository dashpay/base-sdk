#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Check (and apply) clang-format styling, and lint with clang-tidy."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from common import (
  CXX_HEADERS,
  CXX_UNITS,
  DEFAULT_BASE,
  RETCODE_ERR,
  RETCODE_PASS,
  cxx_environ,
  cxx_flags,
  declare_verbs,
  format_sources,
  formatted,
  optional_bin,
  relay,
  root_dir,
  tally,
)

# Base name of this script (equivalent to argv[0]).
SCRIPT = Path(__file__).stem

# Progress and summary lines clang-tidy prints per unit, naming no fault.
_NOISE_RE = re.compile(
  r"^(\[\d+/\d+\] Processing file .*"
  r"|\d+ warnings?( and \d+ errors?)? generated\.)$",
)




def _check_format(
  repo_root: Path,
  sources: list[Path],
  *,
  fix: bool,
  scoped: bool,
) -> int | None:
  """Format or check *sources*, or None when clang-format is absent."""
  clang_format = optional_bin("clang-format", "the format check")
  if clang_format is None:
    return None

  style = repo_root / "maint" / ".clang-format"
  return formatted(
    SCRIPT,
    "C/C++ file",
    sources,
    lambda paths: [
      clang_format,
      f"--style=file:{style}",
      *(["-i"] if fix else ["--dry-run", "--Werror"]),
      *[str(p) for p in paths],
    ],
    fix=fix,
    scoped=scoped,
    cwd=repo_root,
    output=lambda out, err: relay(out + err, repo_root, stream=sys.stderr),
  )


def _check_tidy(repo_root: Path, sources: list[Path]) -> int | None:
  """Lint the units among *sources*, or None when none could be linted."""
  clang_tidy = optional_bin("clang-tidy", "the lint")
  if clang_tidy is None:
    return None

  units = [s for s in sources if s.suffix in CXX_UNITS]
  if not units:
    print(f"{SCRIPT}: no C/C++ unit was touched")
    return RETCODE_PASS

  # Units sharing flags share one run.
  groups: dict[tuple[str, ...], list[Path]] = {}
  for unit in units:
    try:
      flags = cxx_flags(repo_root, unit)
    except FileNotFoundError as e:
      name = unit.relative_to(repo_root)
      print(f"{e}, skipping the lint of {name}", file=sys.stderr)
      continue
    groups.setdefault(tuple(flags), []).append(unit)

  config = repo_root / "maint" / ".clang-tidy"
  env = cxx_environ()
  linted = 0
  failed = False
  for flags, members in groups.items():
    result = subprocess.run(  # noqa: S603
      [
        clang_tidy,
        "--quiet",
        f"--config-file={config}",
        *[str(m) for m in members],
        "--",
        *flags,
      ],
      capture_output=True,
      check=False,
      cwd=str(repo_root),
      env=env,
      text=True,
    )
    relay(
      result.stdout + result.stderr,
      repo_root,
      stream=sys.stderr,
      drop=lambda line: _NOISE_RE.match(line) is not None,
    )
    linted += len(members)
    failed = failed or result.returncode != 0

  if failed:
    return RETCODE_ERR
  if not linted:
    return None
  print(f"{SCRIPT}: {linted} C/C++ unit(s) clean")
  return RETCODE_PASS


def main() -> int:
  args = declare_verbs(
    __doc__ or "",
    {
      "check": "report every fault, changing nothing",
      "apply": f"also rewrite C/C++ this branch changed vs {DEFAULT_BASE}",
      "apply-all": "also rewrite every C/C++ file in the tree",
    },
  ).parse_args()
  fix = args.verb.startswith("apply")
  repo_root = root_dir()
  sources, scoped = format_sources(
    repo_root, args.verb, CXX_UNITS + CXX_HEADERS
  )

  return tally((
    _check_format(repo_root, sources, fix=fix, scoped=scoped),
    _check_tidy(repo_root, sources),
  ))


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
