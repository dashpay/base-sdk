#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Write the BLS12-381 corpus of blind signatures under SageMath.

Hashes into G2 by the reference code of RFC 9380, which has to reproduce the
vectors of its suite first, and blinds, signs and unblinds over SageMath.
Nothing is written unless the corpus is computed.

Usage:

  ./pkgs/pkc/contrib/regen_bls12_blind.py
  ./pkgs/pkc/contrib/regen_bls12_blind.py --corpus /tmp/bls12
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import sys
import tempfile
from pathlib import Path

from common import fetch_submodule, git_out, submodule_pin, write_atomic

HERE = Path(__file__).resolve().parent

# The repository root, which holds the submodules' pins.
ROOT = HERE.parents[2]

# The reference code of RFC 9380.
SUBMODULE = "third_party/draft-irtf-cfrg-hash-to-curve"
POC = ROOT / SUBMODULE / "poc"

# The suite of the vectors of appendix J.10.1 of RFC 9380, which signatures of
# the IETF schemes hash by.
SUITE = "BLS12381G2_XMD:SHA-256_SSWU_RO_"

# Where the corpus is written by default.
CORPUS = HERE.parent / "corpus"

# Where SageMath keeps its state, which is ~/.sage when unset.
DOT_SAGE = ROOT / "target" / "bls12-corpus" / "sage"

# The field, the order of the groups and the constant `b` of section 4.2.1 of
# draft-irtf-cfrg-pairing-friendly-curves-16.
P = int(
  "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab",
  16,
)
R = int("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)
B = 4

# The generators of G1 and G2 of section 4.2.1, x then y.
G1 = (
  "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
  "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1",
)
G2 = (
  (
    "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
    "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e",
  ),
  (
    "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801",
    "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
  ),
)

# The tag that blinded messages hash under, which no signature uses.
BLIND_DST = "DASH_PKC_TEST_BLIND_"

# The tag of the scalars of `scalar`.
SCALAR_DST = b"DASH_PKC_TEST_SCALAR_"

# The message that every row blinds, abc of appendix J of RFC 9380.
MESSAGE = b"abc"


class RegenError(Exception):
  """A step that failed."""


def require(ok: bool, what: str) -> None:
  """Raise `RegenError` naming *what* unless *ok* holds."""
  if not ok:
    raise RegenError(what)


def checkout() -> None:
  """Check the reference code out at its pin."""
  pin = submodule_pin(ROOT, SUBMODULE)
  fetch_submodule(ROOT, SUBMODULE, pin, ["/*"])
  head = git_out(ROOT / SUBMODULE, "rev-parse", "HEAD")
  if head != pin:
    raise RegenError(f"{SUBMODULE} has {head} checked out, not its pin {pin}")
  print(f"regen_bls12_blind: {SUBMODULE} at {pin}", file=sys.stderr)


class Curve:
  """BLS12-381 over SageMath, with the encodings of section 5.3 of
  draft-irtf-cfrg-pairing-friendly-curves-16."""

  def __init__(self, build: Path) -> None:
    from sage.all__sagemath_schemes import GF, EllipticCurve
    from sage.repl.preparse import preparse_file

    package = build / "sagelib"
    package.mkdir()
    (package / "__init__.py").write_text("")
    for source in POC.glob("*.sage"):
      header = "from sage.all__sagemath_schemes import *\n"
      text = header + preparse_file(source.read_text())
      (package / f"{source.stem}.py").write_text(text)
    sys.path[:0] = [str(build), str(POC)]
    suite = importlib.import_module("sagelib.h2c_suite")
    sswu = importlib.import_module("sagelib.sswu_generic").GenericSSWU
    iso = importlib.import_module("sagelib.iso_values").iso_bls12381g2
    self.expander = importlib.import_module("hash_to_field").XMDExpander

    self.fp = GF(P)
    # The name of the root of -1 is that of the reference code, as SageMath
    # tells fields apart by it.
    self.fp2 = GF(P**2, modulus=[1, 0, 1], names=("II",))
    u = self.fp2.gen()
    self.e1 = EllipticCurve(self.fp, [0, B])
    self.e2 = EllipticCurve(self.fp2, [0, B * (1 + u)])
    self.g1 = self.e1([int(c, 16) for c in G1])
    self.g2 = self.e2([self.read_fp2(c) for c in G2])
    for g in (self.g1, self.g2):
      require((R * g).is_zero() and not g.is_zero(), "a generator has order r")

    # The suite of `suite_bls12381g2.sage`, under any tag.
    h2 = int(
      "5d543a95414e7f1091d50792876a202cd91de4547085abaa68a205b2e5a7ddfa628f1cb4d9e82ef21537e293a6691ae1616ec6e786f0c70cf1c38e31c7238e5",
      16,
    )
    ell = 0xD201000000010000
    self.h2 = h2
    self.h_eff = h2 * (3 * ell**2 - 3)
    self.iso = iso()
    self.make = suite.IsoH2CSuite
    self.svdw_def = suite.BasicH2CSuiteDef
    self.iso_def = suite.IsoH2CSuiteDef
    self.sswu = sswu
    self.ap, self.bp = self.fp2(240 * u), self.fp2(1012 * (1 + u))
    self.suites: dict = {}

  def read_fp2(self, coefficients: tuple[str, str]) -> object:
    c0, c1 = (int(c, 16) for c in coefficients)
    return self.fp2([c0, c1])

  def suite_of(self, dst: str) -> object:
    """Return the suite of the reference code under the tag *dst*."""
    if dst not in self.suites:
      expander = self.expander(dst, hashlib.sha256, 128)
      base = self.svdw_def(
        "BLS12-381 G2",
        self.fp2,
        0,
        self.e2.a6(),
        expander,
        hashlib.sha256,
        64,
        self.sswu,
        self.h_eff,
        128,
        True,
        expander.dst,
      )
      self.suites[dst] = self.make(
        SUITE, self.iso_def(base, self.ap, self.bp, self.iso)
      )
    return self.suites[dst]

  def hash(self, msg: bytes, dst: str) -> object:
    """Return hash_to_curve of *msg* under *dst*, in G2."""
    point = self.e2(self.suite_of(dst).hash(msg))
    require((R * point).is_zero(), "a hash left G2")
    return point

  def check_vectors(self) -> None:
    """Stop unless the suite reproduces appendix J.10.1 of RFC 9380."""
    vectors = json.loads((POC / "vectors" / f"{SUITE}.json").read_text())
    require(len(vectors["vectors"]) == 5, "the suite has other vectors")
    for vector in vectors["vectors"]:
      point = self.hash(vector["msg"].encode(), vectors["dst"])
      x, y = (
        self.read_fp2(tuple(c[2:] for c in vector["P"][axis].split(",")))
        for axis in ("x", "y")
      )
      msg = vector["msg"]
      require(point == self.e2([x, y]), f"the suite hashes {msg!r} elsewhere")

  @staticmethod
  def larger(y: int) -> bool:
    return y > (P - 1) // 2

  def encode_g1(self, point: object) -> str:
    """The compressed encoding of a point of G1."""
    x, y = (int(c) for c in point.xy())
    flags = 0x80 | (0x20 if self.larger(y) else 0)
    out = bytearray(x.to_bytes(48, "big"))
    out[0] |= flags
    return out.hex()

  def encode_g2(self, point: object) -> str:
    """The compressed encoding of a point of G2, `x1` before `x0`."""
    x, y = ([*map(int, c.polynomial().list()), 0, 0][:2] for c in point.xy())
    larger = self.larger(y[1]) if y[1] else self.larger(y[0])
    out = bytearray(x[1].to_bytes(48, "big") + x[0].to_bytes(48, "big"))
    out[0] |= 0x80 | (0x20 if larger else 0)
    return out.hex()

  def small_order(self) -> object:
    """Return a point of order 13 on the curve of G2, which lies outside G2.

    The point of the least abscissa in Fp whose multiple qualifies, with the
    ordinate that is not the larger, times the order of G2 and the cofactor
    over 13^2. The points of order 13 are two groups of order 13.
    """
    require(self.h2 % 169 == 0, "13^2 does not divide the cofactor")
    for n in range(1, 100):
      if not self.e2.is_x_coord(self.fp2(n)):
        continue
      point = self.e2.lift_x(self.fp2(n))
      y = [*map(int, point.xy()[1].polynomial().list()), 0, 0][:2]
      if self.larger(y[1]) if y[1] else self.larger(y[0]):
        point = -point
      small = (self.h2 // 169) * (R * point)
      if not small.is_zero():
        require((13 * small).is_zero(), "the point is not of order 13")
        return small
    raise RegenError("no point of order 13 at a small abscissa")

  def scalar(self, index: int) -> int:
    """Return a scalar that depends on *index* alone.

    `hash_to_field` of RFC 9380, section 5.2, into the scalars. The message is
    the four bytes of *index* and the tag is `DASH_PKC_TEST_SCALAR_`.
    """
    expander = self.expander(SCALAR_DST, hashlib.sha256, 128)
    uniform = expander.expand_message(index.to_bytes(4, "big"), 64)
    return int.from_bytes(uniform, "big") % R


def blinds(c: Curve) -> dict:
  """Return the blinded message, the answer and the signature of each row.

  `H` hashes the encoded key `pk` before the message. The factor `r` blinds
  `H(pk || msg)` into `r H(pk || msg)`, the key `k` answers `k r H(pk || msg)`,
  and the inverse of `r` unblinds the answer into `k H(pk || msg)`. A row
  keyed by an expression carries the value as well.

  A row carries what a signer and a user refuse as well. `moved_blinded` and
  `moved_answer` are the blinded message and the answer plus a point of order
  13, which leaves G2. `other_answer` is the answer of the key `k + 1`. The
  key 13 and the inverse of the factor 1 / 13 take the point to infinity.
  """
  from gen_bls24_curve import Key

  keys = [c.scalar(i) for i in range(2)]
  small = c.small_order()
  signers = [("1", 1), ("13", 13), (None, keys[0])]
  factors = [
    ("1", 1),
    ("r - 1", R - 1),
    ("1 / 13", pow(13, -1, R)),
    (None, keys[1]),
  ]

  def keyed(name: str | None, k: int, field: str) -> tuple[str, dict]:
    if name is not None:
      return name, {field: f"{k:064x}"}
    return Key(f"{k:064x}", f"scalar {keys.index(k)}"), {}

  out: dict = {}
  for signer, sk in signers:
    key, sk_row = keyed(signer, sk, "sk")
    pk = c.encode_g1(sk * c.g1)
    base = c.hash(bytes.fromhex(pk) + MESSAGE, BLIND_DST)
    for factor_name, factor in factors:
      name, factor_row = keyed(factor_name, factor, "factor")
      answer = sk * factor * base
      sig = sk * base
      require(pow(factor, -1, R) * answer == sig, "the answer does not unblind")
      moved = [factor * base + small, answer + small]
      other = (sk + 1) * factor * base
      for point in moved:
        require(not (R * point).is_zero(), "a moved point is in G2")
      require(not other.is_zero() and other != answer, "k + 1 answers as k")
      out.setdefault(key, {})[name] = {
        **sk_row,
        **factor_row,
        "msg": MESSAGE.hex(),
        "dst": BLIND_DST,
        "pk": pk,
        "blinded": c.encode_g2(factor * base),
        "answer": c.encode_g2(answer),
        "sig": c.encode_g2(sig),
        "moved_blinded": c.encode_g2(moved[0]),
        "moved_answer": c.encode_g2(moved[1]),
        "other_answer": c.encode_g2(other),
      }
  return out


def render() -> str:
  """Return the text of the corpus."""
  # The submodule stays as checked out, without bytecode caches.
  sys.dont_write_bytecode = True
  sys.path.insert(0, str(ROOT / "pkgs" / "bells" / "contrib"))
  from gen_bls24_curve import dump

  with tempfile.TemporaryDirectory() as build:
    c = Curve(Path(build))
    c.check_vectors()
    return dump({"blind": blinds(c)}) + "\n"


def parse_args() -> argparse.Namespace:
  parser = argparse.ArgumentParser(
    description=__doc__.splitlines()[0] if __doc__ else None
  )
  parser.add_argument(
    "--corpus",
    type=Path,
    default=CORPUS,
    help="directory to write the corpus to, by default the crate's",
  )
  return parser.parse_args()


def main() -> None:
  args = parse_args()
  checkout()
  os.environ.setdefault("DOT_SAGE", str(DOT_SAGE))
  text = render()
  args.corpus.mkdir(parents=True, exist_ok=True)
  write_atomic(args.corpus / "bls12_blind.json5", text.encode())


if __name__ == "__main__":
  try:
    main()
  except (RegenError, RuntimeError, OSError) as err:
    sys.exit(f"regen_bls12_blind: {err}")
