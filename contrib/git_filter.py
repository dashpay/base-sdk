#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Run a command against every commit in a range.

Creates a temporary worktree, checks out each commit, runs the
command, records the result, then removes the worktree.

Usage:

  ./contrib/git_filter.py -- cargo fmt --check
  ./contrib/git_filter.py feature -- cargo test -F full
  ./contrib/git_filter.py base_branch feature -- cargo test
  ./contrib/git_filter.py --fast-fail -- cargo clippy
  ./contrib/git_filter.py --env RUSTUP_TOOLCHAIN=nightly-2026-02-01 -- cargo check
"""  # noqa: E501

from __future__ import annotations

import argparse
import atexit
import hashlib
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from common import (
  ANSI_BOLD,
  ANSI_GREEN,
  ANSI_RED,
  ANSI_RESET,
  DEFAULT_BASE,
  RETCODE_ERR,
  RETCODE_PASS,
  RETCODE_SKIP,
  format_table,
  git_out,
  git_run,
  root_dir,
)

# Grace period for a child process before it is terminated.
_CHILD_SHUTDOWN_TIMEOUT = 5

# Mapping between verdict and coloring.
_STATUS_COLORS = {"PASS": ANSI_GREEN, "FAIL": ANSI_RED}


@dataclass
class CommitResult:
  hash: str
  subject: str
  status: str = "pending"


def _single_commit(ref: str, cwd: str) -> CommitResult:
  """Return the single commit *ref* resolves to."""
  out = git_out(cwd, "log", "-1", "--format=%H%x00%s", ref)
  return CommitResult(*out.split("\0", 1))


def _bazel_output_base(bazel_root: str, workspace: str) -> Path:
  """Return Bazel's per-workspace output base path under *bazel_root*."""
  digest = hashlib.md5(
    os.path.realpath(workspace).encode(),
    usedforsecurity=False,
  ).hexdigest()
  return Path(bazel_root) / digest


def _cleanup_bazel(root: str, wt_dir: str, env: dict[str, str]) -> None:
  """Shut down and remove the temporary worktree's Bazel output base."""
  bazel_root = env.get("BAZEL_OUTPUT_USER_ROOT")
  if not bazel_root:
    return
  wt_ob = _bazel_output_base(bazel_root, wt_dir)
  main_ob = _bazel_output_base(bazel_root, root)
  if wt_ob == main_ob or not wt_ob.is_dir():
    return
  bazel_bin = shutil.which("bazel", path=env.get("PATH"))
  if bazel_bin and os.path.isdir(wt_dir):
    subprocess.run(  # noqa: S603
      [bazel_bin, "shutdown"],
      cwd=wt_dir,
      env=env,
      stdout=subprocess.DEVNULL,
      stderr=subprocess.DEVNULL,
      check=False,
    )
  shutil.rmtree(wt_ob, ignore_errors=True)


def _enumerate_commits(base: str, tip: str, cwd: str) -> list[CommitResult]:
  """List commits in base..tip order (oldest first)."""
  out = git_out(cwd, "log", "--reverse", "--format=%H%x00%s", f"{base}..{tip}")
  return [
    CommitResult(*line.split("\0", 1))
    for line in out.splitlines()
    if line.strip()
  ]


def _results_table(commits: list[CommitResult]) -> str:
  """Build a markdown summary table."""
  headers = ("Hash", "Description", "Status")
  rows = [(c.hash[:8], c.subject, c.status) for c in commits]
  return format_table(headers, rows, _STATUS_COLORS)


def _terminate_child(
  child: subprocess.Popen[bytes] | None, sig: int,
) -> None:
  """Forward *sig* to the child's process group and reap it."""
  if child is None or child.poll() is not None:
    return
  try:
    os.killpg(child.pid, sig)
  except OSError:
    return
  try:
    child.wait(timeout=_CHILD_SHUTDOWN_TIMEOUT)
  except subprocess.TimeoutExpired:
    os.killpg(child.pid, signal.SIGKILL)
    child.wait()


def _parse_args() -> argparse.Namespace:
  try:
    sep = sys.argv.index("--")
  except ValueError:
    sep = None

  parser = argparse.ArgumentParser(
    description="Run a command against every commit in a range.",
    usage="%(prog)s [options] [base [tip]] -- <cmd...>",
  )
  parser.add_argument(
    "--fast-fail",
    action="store_true",
    help="stop on first failure, mark rest as SKIP",
  )
  parser.add_argument(
    "--single",
    action="store_true",
    help="run only against the single target ref instead of base..tip",
  )
  parser.add_argument(
    "--env",
    action="append",
    default=[],
    metavar="K=V",
    help="set environment variable (repeatable)",
  )
  parser.add_argument(
    "refs", nargs="*", metavar="ref", help="base and/or tip ref (0, 1, or 2)"
  )

  if sep is None:
    if "-h" in sys.argv or "--help" in sys.argv:
      parser.parse_args(["--help"])
    parser.error("missing -- separator before command")
  args = parser.parse_args(sys.argv[1:sep])
  args.exec_cmd = sys.argv[sep + 1 :]
  if not args.exec_cmd:
    parser.error("no command after --")
  if args.single and len(args.refs) > 1:
    parser.error("--single takes at most one ref")
  if len(args.refs) > 2:
    parser.error("too many refs (expected 0-2)")
  return args


def main() -> int:
  args = _parse_args()
  root = str(root_dir())

  refs = args.refs
  if args.single:
    tip = refs[0] if refs else "HEAD"
    commits = [_single_commit(tip, root)]
    label = tip
  else:
    base = refs[0] if len(refs) >= 2 else DEFAULT_BASE
    tip = refs[-1] if refs else "HEAD"

    base_hash = git_out(root, "rev-parse", base)
    tip_hash = git_out(root, "rev-parse", tip)
    if base_hash == tip_hash:
      print(f"{base} and {tip} are identical ({base_hash[:8]})")
      return RETCODE_SKIP

    commits = _enumerate_commits(base, tip, root)
    if not commits:
      print(f"no commits in {base}..{tip}")
      return RETCODE_SKIP
    label = f"{base}..{tip}"

  env = os.environ.copy()
  env.setdefault(
    "BAZEL_OUTPUT_USER_ROOT", os.path.join(root, ".cache", "bazel")
  )
  env.setdefault("BAZELISK_HOME", os.path.join(root, ".cache", "bazelisk"))
  for pair in args.env:
    if "=" not in pair:
      print(f"error: bad --env value: {pair}", file=sys.stderr)
      return RETCODE_ERR
    k, v = pair.split("=", 1)
    if not k:
      print(f"error: empty key in --env value: {pair}", file=sys.stderr)
      return RETCODE_ERR
    env[k] = v

  wt_dir = tempfile.mkdtemp(prefix="git-filter-")
  wt_ready = False
  cleaned = False

  def cleanup() -> None:
    nonlocal cleaned
    if cleaned:
      return
    cleaned = True
    _cleanup_bazel(root, wt_dir, env)
    if wt_ready:
      git_run(root, "worktree", "remove", "--force", wt_dir)
    elif os.path.isdir(wt_dir):
      os.rmdir(wt_dir)

  atexit.register(cleanup)
  git_out(root, "worktree", "add", "--detach", "--quiet", wt_dir)
  wt_ready = True
  child: subprocess.Popen[bytes] | None = None
  prev_handlers = {}
  for sig in (signal.SIGINT, signal.SIGTERM):
    prev_handlers[sig] = signal.getsignal(sig)

    def handler(_signum: int, _frame: object, *, s: int = sig) -> None:
      try:
        _terminate_child(child, s)
      finally:
        try:
          cleanup()
        finally:
          signal.signal(s, prev_handlers[s])
          os.kill(os.getpid(), s)
          sys.exit(128 + s)

    signal.signal(sig, handler)

  exec_str = shlex.join(args.exec_cmd)
  n = len(commits)
  print(f"{ANSI_BOLD}running {n} commit(s): {label}{ANSI_RESET}")
  print(f"  command: {exec_str}")
  if args.env:
    env_keys = [p.split("=", 1)[0] + "=***" for p in args.env]
    print(f"  env: {' '.join(env_keys)}")
  print()

  failed = False
  try:
    for cr in commits:
      git_out(wt_dir, "checkout", "--quiet", "--force", cr.hash)
      # A second -f removes nested repositories, such as a submodule the
      # previous commit held and this one dropped. Build caches are kept so
      # Cargo compiles incrementally across the range.
      git_out(
        wt_dir,
        "clean",
        "-ffdx",
        "--exclude=/.cache",
        "--exclude=/target",
        "--exclude=/fuzz/target",
        "--exclude=/docs/samples/target",
      )
      # Forcing the update discards edits a previous run made to a
      # submodule, so each starts at the commit this one pins.
      git_out(
        wt_dir,
        "submodule",
        "update",
        "--init",
        "--recursive",
        "--force",
        "--depth=1",
        "--quiet",
      )
      git_out(
        wt_dir,
        "submodule",
        "foreach",
        "--recursive",
        "--quiet",
        "git clean -ffdx",
      )
      print(f"--- {cr.hash[:8]} {cr.subject} ---")
      child = subprocess.Popen(  # noqa: S603
        args.exec_cmd,
        cwd=wt_dir,
        env=env,
        start_new_session=True,
      )
      rc = child.wait()
      child = None
      if rc == 0:
        cr.status = "PASS"
      else:
        cr.status = "FAIL"
        failed = True
        if args.fast_fail:
          for rest in commits:
            if rest.status == "pending":
              rest.status = "SKIP"
          break
  finally:
    cleanup()
    atexit.unregister(cleanup)

  print(f"\n{ANSI_BOLD}Program:{ANSI_RESET} {exec_str}")
  print(f"\n{_results_table(commits)}\n")
  return RETCODE_ERR if failed else RETCODE_PASS


if __name__ == "__main__":
  try:
    sys.exit(main())
  except Exception as exc:  # noqa: BLE001
    print(exc, file=sys.stderr)
    sys.exit(RETCODE_ERR)
