#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Capture the quorums of one cycle from a node, or check captures against it.

The capture holds the commitments that the chain carries, the members that the
node selects and the masternode lists that they are drawn from. Blocks are
named by height, so a later run writes the same bytes.

A check reads the cycle from the node again. The members of the JSON must equal
those that the corpus file converts to, and the file must hold the bytes that
the JSON converts to.

Usage:

  ./pkgs/llmq/contrib/quorums.py \\
    --node 127.0.0.1:19998 ~/.dashcore/testnet3/.cookie \\
    --type 6 --height 1200000 \\
    --output pkgs/llmq/corpus/quorums_test_6_1200000.bin

  ./pkgs/llmq/contrib/quorums.py \\
    --node 127.0.0.1:19998 ~/.dashcore/testnet3/.cookie \\
    --check pkgs/llmq/corpus/quorums_test_*.bin
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from rpc_client import Node, RpcError, connect, field, node_option

if TYPE_CHECKING:
  from collections.abc import Callable, Iterator

# Workspace that builds `bsdk-util`.
ROOT = Path(__file__).resolve().parents[3]

# Blocks from the base block of a cycle to the one its members are drawn from.
WORK_BLOCK_DEPTH = 8

# Cycles that a rotated quorum takes a quarter of its members from.
ROTATION_CYCLES = 4


class QuorumType(NamedTuple):
  """Parameters of a quorum type that the capture depends on."""

  size: int
  interval: int
  window_end: int
  # Quorums of a cycle, zero for a type that does not rotate.
  rotated: int = 0


# Quorum types by number.
TYPES = {
  1: QuorumType(size=50, interval=24, window_end=18),
  2: QuorumType(size=400, interval=288, window_end=28),
  3: QuorumType(size=400, interval=576, window_end=48),
  4: QuorumType(size=100, interval=24, window_end=18),
  5: QuorumType(size=60, interval=288, window_end=50, rotated=32),
  6: QuorumType(size=25, interval=24, window_end=18),
}


def bits(size: int, data: str) -> dict:
  """Return a bitset of *size* bits, whose bytes *data* holds in hex."""
  return {"numBits": size, "data": data}


def pack_bits(flags: list) -> dict:
  """Return the bitset of *flags*, the lowest bit of each byte first."""
  data = bytearray((len(flags) + 7) // 8)
  for i, flag in enumerate(flags):
    data[i // 8] |= bool(flag) << (i % 8)
  return bits(len(flags), data.hex())


def convert_payload(tx: dict, size: int) -> dict:
  """Return the commitment payload of *tx* as the SDK spells it."""
  payload = field(tx, "qcTx", dict)
  commitment = dict(field(payload, "commitment", dict))
  version = field(commitment, "version", int)
  # The SDK derives the counts, and holds no index for versions without one.
  for name in ("signers", "validMembers"):
    data = field(commitment, name, str)
    count = sum(byte.bit_count() for byte in bytes.fromhex(data))
    if field(commitment, f"{name}Count", int) != count:
      raise RpcError(f"{name}Count is not {count} in {commitment!r:.300}")
    del commitment[f"{name}Count"]
    commitment[name] = bits(size, data)
  if version not in {2, 4}:
    if field(commitment, "quorumIndex", int) != 0:
      raise RpcError(f"version {version} has an index in {commitment!r:.300}")
    commitment["quorumIndex"] = None
  return {
    "version": field(payload, "version", int),
    "height": field(payload, "height", int),
    "commitment": commitment,
  }


def convert_snapshot(snapshot: dict) -> dict:
  """Return the rotation *snapshot* as the SDK spells it."""
  return {
    "activeQuorumMembers": pack_bits(
      field(snapshot, "activeQuorumMembers", list)
    ),
    "mnSkipListMode": field(snapshot, "mnSkipListMode", int),
    "mnSkipList": field(snapshot, "mnSkipList", list),
  }


class Chain:
  """The reads of one node that a capture needs."""

  def __init__(self, node: Node) -> None:
    self.node = node
    info = node.call("getblockchaininfo")
    self.name = field(info, "chain", str)
    self.tip = field(info, "blocks", int)
    deployments = field(node.call("getdeploymentinfo"), "deployments", dict)
    self.v20 = field(field(deployments, "v20", dict), "height", int)

  def block(self, height: int) -> dict:
    """Return the height and hash of the block at *height*."""
    return {"height": height, "hash": self.node.call("getblockhash", height)}

  def transactions(self, height: int) -> list[dict]:
    """Return the transactions of the block at *height*."""
    block_hash = self.node.call("getblockhash", height)
    return field(self.node.call("getblock", block_hash, 2), "tx", list)

  def masternodes(self, height: int) -> list[dict]:
    """Return the masternode list at *height*."""
    diff = self.node.call("protx", "diff", 1, height)
    return [
      {
        "proTxHash": field(entry, "proRegTxHash", str),
        "confirmedHash": field(entry, "confirmedHash", str),
        "pubKeyOperator": field(entry, "pubKeyOperator", str),
        "isLegacy": field(entry, "nVersion", int) == 1,
        "isValid": field(entry, "isValid", bool),
        "isEvo": field(entry, "nType", int) == 1,
      }
      for entry in field(diff, "mnList", list)
    ]

  def cycle(self, base: int, kind: QuorumType, snapshot: dict | None) -> dict:
    """Return what the cycle at *base* draws its members from."""
    work = base - WORK_BLOCK_DEPTH
    # Types that do not rotate take the list and the seed of the base block
    # until v20 is active, each judged at its own block.
    listed = work if kind.rotated or base + 1 >= self.v20 else base
    seed = work if kind.rotated or work + 1 >= self.v20 else base
    sig = None
    if work + 1 >= self.v20:
      coinbase = field(self.transactions(work)[0], "cbTx", dict)
      sig = coinbase.get("bestCLSignature")
      if sig is None or set(sig) == {"0"}:
        sig = None
    return {
      "base": self.block(base),
      "seed": self.block(seed),
      "chainLockSig": sig,
      "masternodes": self.masternodes(listed),
      "snapshot": snapshot,
    }

  def snapshots(self, base: int, interval: int) -> list[dict]:
    """Return the snapshots of the cycle at *base* and the three before it."""
    # The node leaves out the snapshot of the cycle that is asked for.
    after = self.node.call("getblockhash", base + interval)
    info = self.node.call("quorum", "rotationinfo", after, True)
    names = ("C", "2C", "3C", "4C")
    return [
      convert_snapshot(field(info, f"quorumSnapshotAtHMinus{name}", dict))
      for name in names
    ]

  def quorums(self, number: int, base: int, kind: QuorumType) -> list[dict]:
    """Return the quorums of the cycle at *base* that formed."""
    bases = {}
    for height in range(base, base + max(kind.rotated, 1)):
      block = self.block(height)
      bases[block["hash"]] = block
    found = {}
    for height in range(base, base + kind.window_end + 1):
      for tx in self.transactions(height):
        if "qcTx" not in tx:
          continue
        payload = convert_payload(tx, kind.size)
        commitment = payload["commitment"]
        quorum_hash = field(commitment, "quorumHash", str)
        llmq_type = field(commitment, "llmqType", int)
        if llmq_type != number or quorum_hash not in bases:
          continue
        # A null commitment stands for a session that failed.
        if set(field(commitment, "quorumPublicKey", str)) == {"0"}:
          continue
        info = self.node.call("quorum", "info", number, quorum_hash)
        found[bases[quorum_hash]["height"]] = {
          "base": bases[quorum_hash],
          "minedHeight": height,
          "members": [
            field(member, "proTxHash", str)
            for member in field(info, "members", list)
          ],
          "raw": field(tx, "extraPayload", str),
          "payload": payload,
        }
    return [found[height] for height in sorted(found)]


def capture(chain: Chain, number: int, height: int, kind: QuorumType) -> dict:
  """Return the capture of the cycle of type *number* at *height*."""
  if past := height % kind.interval:
    raise RpcError(f"no cycle starts at {height}, try {height - past}")
  if height + 2 * kind.interval > chain.tip:
    raise RpcError(f"the cycle at {height} is too close to the tip")
  quorums = chain.quorums(number, height, kind)
  if not quorums:
    raise RpcError(f"no quorum of the cycle at {height} formed")
  if kind.rotated:
    snapshots = chain.snapshots(height, kind.interval)
    cycles = [
      chain.cycle(height - i * kind.interval, kind, snapshots[i])
      for i in range(ROTATION_CYCLES)
    ]
  else:
    cycles = [chain.cycle(height, kind, None)]
  return {
    "chain": chain.name,
    "llmqType": number,
    "cycles": cycles,
    "quorums": quorums,
  }


def convert(command: str, kind: str, source: Path, output: Path) -> None:
  """Write *source* to *output* with the *command* of `bsdk-util`."""
  cargo = ["cargo", "run", "--quiet", "--locked", "--package", "dash-dev"]
  cargo += ["--features", "bin", "--bin", "bsdk-util", "--"]
  done = subprocess.run(  # noqa: S603
    [*cargo, command, kind, str(source.resolve()), str(output.resolve())],
    cwd=ROOT,
    check=False,
    capture_output=True,
    encoding="utf-8",
  )
  if done.returncode != 0:
    raise RpcError(f"bsdk-util {command}: {done.stderr.strip():.2000}")


def pack(kind: str, value: dict, output: Path) -> None:
  """Write the capture *value* to *output* in CBOR."""
  with tempfile.TemporaryDirectory() as folder:
    source = Path(folder) / "capture.json"
    source.write_text(json.dumps(value), encoding="ascii")
    convert("pack", kind, source, output)


def unpack(kind: str, source: Path) -> dict:
  """Return the capture that *source* holds in CBOR."""
  with tempfile.TemporaryDirectory() as folder:
    output = Path(folder) / "capture.json"
    convert("unpack", kind, source, output)
    return json.loads(output.read_bytes())


def differences(held: object, read: object, at: str = "") -> Iterator[str]:
  """Yield the place of each value that differs in *held* and *read*."""
  if isinstance(held, dict) and isinstance(read, dict):
    for key in sorted(held.keys() | read.keys()):
      if key in held and key in read:
        yield from differences(held[key], read[key], f"{at}.{key}")
      else:
        yield f"{at}.{key}"
  elif isinstance(held, list) and isinstance(read, list):
    if len(held) != len(read):
      yield f"{at}.length"
    for i, (one, two) in enumerate(zip(held, read, strict=False)):
      yield from differences(one, two, f"{at}[{i}]")
  elif type(held) is not type(read) or held != read:
    yield at


def reread(chain: Chain, held: dict) -> dict:
  """Return the cycle that *held* captures as the node tells it."""
  if held["chain"] != chain.name:
    raise RpcError(f"the capture is of {held['chain']}, not {chain.name}")
  number, height = held["llmqType"], held["cycles"][0]["base"]["height"]
  if number not in TYPES:
    raise RpcError(f"no capture is made of type {number}")
  return capture(chain, number, height, TYPES[number])


def agree(kind: str, file: Path, held: dict, read: dict) -> str:
  """Check that *file*, which holds *held*, is what *read* converts to.

  Return the SHA-256 of the file.
  """
  if places := list(differences(held, read)):
    raise RpcError(f"{len(places)} values differ, first at {places[0]}")
  with tempfile.TemporaryDirectory() as folder:
    output = Path(folder) / "capture.bin"
    pack(kind, read, output)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
  if hashlib.sha256(file.read_bytes()).hexdigest() != digest:
    raise RpcError(f"the chain gives a file with SHA-256 {digest}")
  return digest


def check(chain: Chain, file: Path) -> None:
  """Check that the capture *file* holds what the node of *chain* tells."""
  held = unpack("quorums", file)
  digest = agree("quorums", file, held, reread(chain, held))
  print(f"{file}: {len(held['quorums'])} quorums match, SHA-256 {digest}")


def check_all(
  chain: Chain, files: list[Path], one: Callable[[Chain, Path], None]
) -> None:
  """Check each of *files* with *one*, and fail after the last if any fails."""
  failed = 0
  for file in files:
    try:
      one(chain, file)
    except RpcError as err:
      print(f"{file}: {err}", file=sys.stderr)
      failed += 1
  if failed:
    raise RpcError(f"{failed} of {len(files)} captures were refused")


def capture_options(
  parser: argparse.ArgumentParser, *, height: str
) -> argparse.Namespace:
  """Add the options that name what to capture or check, and parse them."""
  node_option(parser)
  parser.add_argument("--type", type=int, choices=TYPES, help="quorum type")
  parser.add_argument("--height", type=int, help=height)
  action = parser.add_mutually_exclusive_group(required=True)
  action.add_argument("--output", type=Path, help="corpus file to write")
  action.add_argument(
    "--check", type=Path, nargs="+", help="corpus files to check"
  )
  args = parser.parse_args()
  if args.output and (args.type is None or args.height is None):
    parser.error("--output needs --type and --height")
  return args


def main() -> None:
  parser = argparse.ArgumentParser(
    description=__doc__.splitlines()[0] if __doc__ else None
  )
  args = capture_options(parser, height="first block of the cycle")
  chain = Chain(connect(args.node))
  if args.check:
    check_all(chain, args.check, check)
    return
  value = capture(chain, args.type, args.height, TYPES[args.type])
  pack("quorums", value, args.output)


if __name__ == "__main__":
  try:
    main()
  except (RpcError, OSError, ValueError) as err:
    sys.exit(f"quorums: {err}")
