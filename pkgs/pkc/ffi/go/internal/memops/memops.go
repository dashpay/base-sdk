//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package memops

import "bytes"

// First is the address of a list's first item, or nil when it has none.
func First[T any](items []T) *T {
	if len(items) == 0 {
		return nil
	}
	return &items[0]
}

// Joined lays items end to end in one buffer of their total size, returning
// the bytes and each item's length.
func Joined[L ~uint32 | ~uint64](items [][]byte) ([]byte, []L) {
	lens := make([]L, len(items))
	total := 0
	for i, item := range items {
		lens[i] = L(len(item))
		total += len(item)
	}
	all := make([]byte, 0, total)
	for _, item := range items {
		all = append(all, item...)
	}
	return all, lens
}

// CloneAll copies each of items into a list of its own.
func CloneAll(items [][]byte) [][]byte {
	out := make([][]byte, len(items))
	for i, item := range items {
		out[i] = bytes.Clone(item)
	}
	return out
}
