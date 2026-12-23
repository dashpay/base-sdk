#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Bundle the Bazel repository cache a crate and its bindings build from.

Fetches every repository the crate's library and `ffi/` installs reach, at a
git revision. A query follows each select branch, and analysing each platform
adds its toolchains. Neither needs a compiler, only a `rustc` and a `go`.

The bundle also holds the `cargo-bazel` of each depends build host, which
`crate_universe` runs to render the crates of the lockfile.

A second pass from the bundle alone, with downloads disabled, checks that it
is complete. With `--analyze` that pass must also succeed, which needs the
environment's compilers and Rust libraries of every target.

Usage:

  ./contrib/bundle_graph.py --out target/graphs dash-pkc dash-pow
  ./contrib/bundle_graph.py --rev dash-pkc-0.4.0-beta --analyze dash-pkc
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

from common import RETCODE_ERR, RETCODE_PASS, git_out, require_bin

ROOT = Path(__file__).resolve().parents[1]

# Registries time out at times, so each query gets this many tries.
FETCH_TRIES = 3

# Options each platform is analysed under, one per flag that selects crates.
ANALYSIS_OPTIONS = (("-c", "opt"), ("-c", "opt", "--//bazel:portable"))

# A target the environment cannot build for a platform fails or is skipped,
# and the remaining targets still fetch what they reach.
PLATFORM_FLAGS = (
  "--nobuild",
  "--keep_going",
  "--skip_incompatible_explicit_targets",
)

# Build hosts of a depends Bazel, each with the `cargo-bazel` of its triple.
# Linux hosts run the static musl build.
GENERATOR_HOSTS = (
  "aarch64-apple-darwin",
  "aarch64-unknown-linux-musl",
  "x86_64-apple-darwin",
  "x86_64-unknown-linux-musl",
)

# Level of the bundle's compression. The cache holds compressed archives, which
# no level shrinks by more than 1%.
GZIP_LEVEL = 9


def _crates(rev: str) -> dict[str, tuple[str, str]]:
  """Map each crate under `pkgs/` at *rev* to its directory and version."""
  names = git_out(ROOT, "ls-tree", "-r", "--name-only", rev, "pkgs").split()
  crates = {}
  for name in names:
    parts = name.split("/")
    if parts[-1] != "Cargo.toml" or "ffi" in parts or "fuzz" in parts:
      continue
    text = git_out(ROOT, "show", f"{rev}:{name}", strip=False)
    package = tomllib.loads(text).get("package", {})
    if package.get("publish", True) is not False and "name" in package:
      crates[package["name"]] = ("/".join(parts[:-1]), package["version"])
  return crates


def _make_writable(path: Path) -> None:
  """Let the owner write every directory under *path*, so it can be removed."""
  for root, dirs, _ in os.walk(path):
    for name in dirs:
      entry = Path(root, name)
      if not entry.is_symlink():
        entry.chmod(entry.stat().st_mode | stat.S_IWUSR)


def _remove(path: Path) -> None:
  if path.exists():
    _make_writable(path)
    shutil.rmtree(path, ignore_errors=True)


class _Bazel:
  """Runs Bazel in the exported tree with one output root and cache."""

  def __init__(self, bazel: str, src: Path, root: Path, cache: Path) -> None:
    self.bazel, self.src, self.root, self.cache = bazel, src, root, cache

  def __call__(
    self, command: str, *args: str, capture: bool = False
  ) -> subprocess.CompletedProcess[str]:
    argv = [
      self.bazel,
      "--batch",
      "--nosystem_rc",
      "--nohome_rc",
      f"--output_user_root={self.root}",
      command,
    ]
    argv += [
      f"--repository_cache={self.cache}",
      "--repo_contents_cache=",
      *args,
    ]
    # A global `insteadOf` rewrite to SSH breaks anonymous git fetches.
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull)
    return subprocess.run(  # noqa: S603
      argv, cwd=self.src, env=env, capture_output=capture, text=True
    )

  def query(self, expression: str, *args: str) -> list[str]:
    for _ in range(FETCH_TRIES):
      result = self("query", *args, "--output=label", expression, capture=True)
      if result.returncode == 0:
        return result.stdout.split()
    sys.stderr.write(result.stderr)
    raise RuntimeError(f"query {expression!r} failed")

  def fetch(self, repository: str, *args: str) -> None:
    for _ in range(FETCH_TRIES):
      result = self("fetch", *args, f"--repo=@@{repository}", capture=True)
      if result.returncode == 0:
        return
    sys.stderr.write(result.stderr)
    raise RuntimeError(f"fetch of @@{repository} failed")

  def repo_mapping(self, repository: str) -> dict[str, str]:
    """Map each apparent name *repository* sees to its canonical name."""
    result = self("mod", "dump_repo_mapping", repository, capture=True)
    if result.returncode != 0:
      sys.stderr.write(result.stderr)
      raise RuntimeError(f"no repository mapping of {repository!r}")
    return json.loads(result.stdout)


def _targets(bazel: _Bazel, src: Path, directory: str) -> list[str]:
  """Return the crate's libraries and the installs of its bindings."""
  expression = f'kind("rust_library|rust_proc_macro", //{directory}:all)'
  if (src / directory / "ffi").is_dir():
    expression += f' + attr(name, "\\.install$", //{directory}/ffi/...)'
  return bazel.query(expression)


def _archive(cache: Path, out: Path) -> None:
  """Write *cache* as `cache/` in a reproducible gzip tarball at *out*."""
  temp = out.with_name(out.name + ".temp")
  with (
    temp.open("wb") as sink,
    gzip.GzipFile(
      filename="",
      mode="wb",
      fileobj=sink,
      compresslevel=GZIP_LEVEL,
      mtime=0,
    ) as stream,
    tarfile.open(fileobj=stream, mode="w", format=tarfile.GNU_FORMAT) as tar,
  ):
    for path in [cache, *sorted(cache.rglob("*"))]:
      info = tar.gettarinfo(
        path, arcname=str(Path("cache", path.relative_to(cache)))
      )
      info.uid = info.gid = 0
      info.uname = info.gname = ""
      info.mtime = 0
      info.mode = 0o755 if info.isdir() or info.mode & stat.S_IXUSR else 0o644
      if info.isreg():
        with path.open("rb") as data:
          tar.addfile(info, data)
      else:
        tar.addfile(info)
  temp.replace(out)


def _generators(bazel: _Bazel) -> list[str]:
  """Return the repository of `cargo-bazel` for each of `GENERATOR_HOSTS`."""
  rules_rust = bazel.repo_mapping("")["rules_rust"]
  mapping = bazel.repo_mapping(rules_rust)
  # A release that carries its binaries in the module names none.
  names = (f"cargo_bazel_{host}" for host in GENERATOR_HOSTS)
  return [mapping[name] for name in names if name in mapping]


def _platforms(bazel: _Bazel) -> list[str]:
  return bazel.query("kind(platform, //bazel:all)")


def _analyse(
  bazel: _Bazel, platform: str, options: tuple[str, ...], *args: str
) -> subprocess.CompletedProcess[str]:
  flags = [*options, *PLATFORM_FLAGS, f"--platforms={platform}"]
  return bazel("build", *flags, *args, capture=True)


def _bundle(
  args: argparse.Namespace,
  name: str,
  directory: str,
  version: str,
  src: Path,
  work: Path,
) -> int:
  online = _Bazel(args.bazel, src, work / "online", work / "cache")
  targets = _targets(online, src, directory)
  quoted = " ".join(f'"{target}"' for target in targets)
  expression = f"deps(set({quoted}))"
  online.query(expression)
  generators = _generators(online)
  for repository in generators:
    online.fetch(repository)

  # Toolchain resolution reaches repositories the query never loads, which it
  # fetches as it weighs every candidate.
  platforms = _platforms(online)
  for platform in platforms:
    for options in ANALYSIS_OPTIONS:
      _analyse(online, platform, options, *targets)

  offline = _Bazel(args.bazel, src, work / "offline", work / "cache")
  try:
    offline.query(expression, "--repository_disable_download")
  except RuntimeError:
    print(f"error: {name} does not load offline", file=sys.stderr)
    return RETCODE_ERR
  try:
    for repository in generators:
      offline.fetch(repository, "--repository_disable_download")
  except RuntimeError:
    print(f"error: {name} misses a cargo-bazel", file=sys.stderr)
    return RETCODE_ERR
  for platform in platforms:
    for options in ANALYSIS_OPTIONS:
      result = _analyse(
        offline, platform, options, "--repository_disable_download", *targets
      )
      if "download is disabled" in result.stderr:
        sys.stderr.write(result.stderr)
        print(
          f"error: {name} misses a repository on {platform}", file=sys.stderr
        )
        return RETCODE_ERR
      if args.analyze and result.returncode != 0:
        sys.stderr.write(result.stderr)
        print(
          f"error: {name} does not analyse offline for {platform}",
          file=sys.stderr,
        )
        return RETCODE_ERR

  out = args.out / f"{name}-{version}-graph.tar.gz"
  _archive(work / "cache", out)
  digest = hashlib.sha256(out.read_bytes()).hexdigest()
  files = [p for p in (work / "cache").rglob("*") if p.is_file()]
  raw = sum(p.stat().st_size for p in files)
  size = out.stat().st_size
  fields = [out.name, len(targets), len(files), raw, size, digest]
  print("\t".join(str(field) for field in fields), flush=True)
  return RETCODE_PASS


def main() -> int:
  parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  parser.add_argument(
    "crates", nargs="+", help="package names, such as dash-pkc"
  )
  parser.add_argument(
    "--rev", default="HEAD", help="git revision to bundle (default HEAD)"
  )
  parser.add_argument(
    "--out",
    type=Path,
    default=ROOT / "target" / "graphs",
    help="directory of the bundles",
  )
  parser.add_argument(
    "--work",
    type=Path,
    help="scratch directory, a fresh temporary one by default",
  )
  parser.add_argument(
    "--bazel", default="bazel", help="Bazel to run (default `bazel` on PATH)"
  )
  parser.add_argument(
    "--analyze",
    action="store_true",
    help="require every platform to analyse offline",
  )
  args = parser.parse_args()

  crates = _crates(args.rev)
  unknown = [name for name in args.crates if name not in crates]
  if unknown:
    print(
      f"error: no published crate named {', '.join(unknown)}", file=sys.stderr
    )
    return RETCODE_ERR
  args.out.mkdir(parents=True, exist_ok=True)
  # Bazel runs in the extracted tree, where a relative path would resolve.
  scratch = args.work.absolute() if args.work else None
  base = Path(tempfile.mkdtemp(prefix="bundle-graph-", dir=scratch))
  try:
    src = base / "src"
    src.mkdir()
    archive = subprocess.Popen(  # noqa: S603
      [require_bin("git"), "-C", str(ROOT), "archive", args.rev],
      stdout=subprocess.PIPE,
    )
    with tarfile.open(fileobj=archive.stdout, mode="r|") as tar:
      tar.extractall(src, filter="tar")
    if archive.wait() != 0:
      return RETCODE_ERR
    status = RETCODE_PASS
    for name in args.crates:
      directory, version = crates[name]
      work = base / name
      try:
        status |= _bundle(args, name, directory, version, src, work)
      except RuntimeError as error:
        print(f"error: {name}: {error}", file=sys.stderr)
        status = RETCODE_ERR
      finally:
        _remove(work)
    return status
  finally:
    _remove(base)


if __name__ == "__main__":
  sys.exit(main())
