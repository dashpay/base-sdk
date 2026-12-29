#!/usr/bin/env python3
# coding: latin-1

#
# Copyright (c) 2026-present, The Dash Core developers
# SPDX-License-Identifier: MIT
# See the accompanying file LICENSE or https://opensource.org/license/MIT
#

"""Capture the session of a quorum from recorded messages, or check captures.

The node runs with `-watchquorums` and `-capturemessages`, and writes what it
receives to `message_capture` in its data directory. Members send the messages
of a session once.

A check reads the quorum that came of the session from the node again. The
chain keeps no message, and the tests of `dash-llmq` hold those against the
commitment that was mined.

Usage:

  ./pkgs/llmq/contrib/sessions.py \\
    --node 127.0.0.1:19998 ~/.dashcore/testnet3/.cookie \\
    --recorded ~/.dashcore/testnet3/message_capture \\
    --type 6 --height 1200000 \\
    --output pkgs/llmq/corpus/session_test_6_1200000.bin

  ./pkgs/llmq/contrib/sessions.py \\
    --node 127.0.0.1:19998 ~/.dashcore/testnet3/.cookie \\
    --check pkgs/llmq/corpus/session_test_*.bin
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from quorums import (
  TYPES,
  Chain,
  agree,
  capture,
  capture_options,
  check_all,
  pack,
  reread,
  unpack,
)
from rpc_client import RpcError, connect

if TYPE_CHECKING:
  from collections.abc import Iterator

# Time in microseconds, name and length of a recorded message.
RECORD = struct.Struct("<Q12sI")

# Messages that name a quorum by type and hash, in the order that a session and
# the quorum after it send them.
COMMANDS = (
  "qcontrib",
  "qcomplaint",
  "qjustify",
  "qpcommit",
  "qsigrec",
  "qdata",
)

# Longest message that a node takes from a peer.
MAX_LENGTH = 3 * 1024 * 1024

# Recovered signatures to keep, as a quorum may sign thousands of requests.
MAX_RECOVERED = 16


def records(folder: Path) -> Iterator[tuple[int, str, bytes]]:
  """Yield the time, name and payload of each message under *folder*."""
  for path in sorted(folder.glob("*/msgs_recv.dat")):
    with path.open("rb") as file:
      while len(head := file.read(RECORD.size)) == RECORD.size:
        time, name, length = RECORD.unpack(head)
        if length > MAX_LENGTH:
          raise ValueError(f"{path} declares a message of {length} bytes")
        payload = file.read(length)
        # The node may still be writing the last record.
        if len(payload) == length:
          yield time, name.rstrip(b"\0").decode("ascii"), payload


def session_messages(folder: Path, prefix: bytes) -> list[dict]:
  """Return the messages under *folder* whose payload starts with *prefix*."""
  first = {}
  for time, name, payload in records(folder):
    if name in COMMANDS and payload.startswith(prefix):
      key = (COMMANDS.index(name), payload)
      first[key] = min(time, first.get(key, time))
  # Several peers send one message, whose first arrival gives its place.
  ordered = sorted(first, key=lambda key: (key[0], first[key], key[1]))
  recovered = COMMANDS.index("qsigrec")
  excess = {key for key in ordered if key[0] == recovered}
  excess -= set([key for key in ordered if key in excess][:MAX_RECOVERED])
  kept = [key for key in ordered if key not in excess]
  for place, name in enumerate(COMMANDS):
    count = sum(key[0] == place for key in kept)
    print(f"{name}: {count} of {sum(key[0] == place for key in ordered)}")
  return [
    {"command": COMMANDS[place], "payload": payload.hex()}
    for place, payload in kept
  ]


def only(cycle: dict, height: int) -> dict:
  """Return the capture *cycle* with the quorum at *height* alone."""
  quorums = [q for q in cycle["quorums"] if q["base"]["height"] == height]
  if not quorums:
    raise RpcError(f"no quorum formed from the session at {height}")
  return {**cycle, "quorums": quorums}


def session(chain: Chain, number: int, height: int, folder: Path) -> dict:
  """Return the capture of the session at *height* from *folder*."""
  kind = TYPES[number]
  cycle = capture(chain, number, height - height % kind.interval, kind)
  quorum = only(cycle, height)
  quorum_hash = quorum["quorums"][0]["base"]["hash"]
  prefix = bytes([number]) + bytes.fromhex(quorum_hash)[::-1]
  messages = session_messages(folder, prefix)
  if not messages:
    raise RpcError(f"no message of the session at {height} was recorded")
  return {"quorum": quorum, "messages": messages}


def check(chain: Chain, file: Path) -> None:
  """Check that the quorum in *file* is what the node of *chain* tells."""
  held = unpack("session", file)
  height = held["quorum"]["quorums"][0]["base"]["height"]
  read = {**held, "quorum": only(reread(chain, held["quorum"]), height)}
  digest = agree("session", file, held, read)
  count = len(held["messages"])
  print(f"{file}: the quorum matches, SHA-256 {digest}")
  print(f"{file}: {count} messages are left to the tests")


def main() -> None:
  parser = argparse.ArgumentParser(
    description=__doc__.splitlines()[0] if __doc__ else None
  )
  parser.add_argument(
    "--recorded", type=Path, help="folder of recorded messages"
  )
  args = capture_options(parser, height="base block of the quorum")
  if args.output and args.recorded is None:
    parser.error("--output needs --recorded")
  chain = Chain(connect(args.node))
  if args.check:
    check_all(chain, args.check, check)
    return
  value = session(chain, args.type, args.height, args.recorded)
  pack("session", value, args.output)


if __name__ == "__main__":
  try:
    main()
  except (RpcError, OSError, ValueError) as err:
    sys.exit(f"sessions: {err}")
