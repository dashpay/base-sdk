//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

// Writes chacha20_keystream.json5, the ChaCha20 keystream under each seed.

#include "util/common.hpp"

#include <crypto/chacha20.h>

using namespace corpus;

namespace {
//! Five blocks, one more than generators commonly buffer.
constexpr size_t kLength = 5 * ChaCha20Aligned::BLOCKLEN;

//! Where the seeds in kPublished come from.
constexpr Source kSource = {
  "Keys of the ChaCha20 block function test vectors in RFC 8439.",
  "https://www.rfc-editor.org/rfc/rfc8439#appendix-A.1",
};
constexpr std::array<const char*, 3> kPublished = {{
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000001",
  "00ff000000000000000000000000000000000000000000000000000000000000",
}};

/**
 * @param[in] seed  Key of the cipher, under a nonce of zero.
 *
 * @return The row holding @p seed and its keystream from the first block.
 */
Json Row(const Bytes& seed)
{
  Bytes keystream(kLength);
  ChaCha20(MakeByteSpan(seed)).Keystream(MakeWritableByteSpan(keystream));
  Json row = Json::Object();
  row.Set("seed", Json::Str(Hex(seed)));
  row.Set("keystream", Json::Str(Hex(keystream)));
  return row;
}

/**
 * Writes the corpus to stdout.
 *
 * @return The exit code.
 */
int WriteCorpus()
{
  Json root = Json::Object();
  Json& rows = root.Set("from_seed", Json::List());
  for (const char* seed : kPublished) {
    rows.Push(Row(Unhex(seed)));
  }
  rows.Item(0).Cite(kSource);

  Bytes counting(ChaCha20::KEYLEN);
  for (size_t i = 0; i < counting.size(); ++i) {
    counting[i] = static_cast<uint8_t>(i);
  }
  rows.Push(Row(counting)).Note("Every byte of the seed differs.");
  rows.Push(Row(Fill(0xff, ChaCha20::KEYLEN))).Note("Every bit of the seed is set.");
  return Print(root);
}
} // anonymous namespace

int main()
{
  return Run(WriteCorpus);
}
