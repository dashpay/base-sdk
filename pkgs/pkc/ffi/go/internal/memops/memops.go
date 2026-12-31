//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package memops

import (
	"bytes"
	"slices"
)

// First is the address of a list's first item, or nil when it has none.
func First[T any](items []T) *T {
	if len(items) == 0 {
		return nil
	}
	return &items[0]
}

// Joined concatenates lists, and returns the result with the length of each
// list.
func Joined[L ~uint32 | ~uint64, T any](lists [][]T) ([]T, []L) {
	lens := make([]L, len(lists))
	for i, list := range lists {
		lens[i] = L(len(list))
	}
	return slices.Concat(lists...), lens
}

// CloneAll copies each of items into a list of its own.
func CloneAll(items [][]byte) [][]byte {
	out := make([][]byte, len(items))
	for i, item := range items {
		out[i] = bytes.Clone(item)
	}
	return out
}
