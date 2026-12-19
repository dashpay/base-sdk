//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls24

// #include <dashpay/pkc/bls24.h>
import "C"

import (
	"bytes"
)

// Bls24PublicKey is a point in G2 other than the identity.
type Bls24PublicKey struct {
	c C.dashpkc_bls24_pk
}

// Bls24PublicKeyFromBytes parses a 256-byte compressed key.
func Bls24PublicKeyFromBytes(data []byte) (*Bls24PublicKey, error) {
	if len(data) != PublicKeySize {
		return nil, ErrInvalidSize
	}
	var pk Bls24PublicKey
	if err := check(C.dashpkc_bls24_pk_from_bytes(ptr(data), &pk.c)); err != nil {
		return nil, err
	}
	return &pk, nil
}

// ToBytes returns the 256-byte compressed encoding of pk.
func (pk *Bls24PublicKey) ToBytes() []byte {
	return bytes.Clone(view(&pk.c.bytes[0], PublicKeySize))
}

// Equal reports whether pk and other are one point.
func (pk *Bls24PublicKey) Equal(other *Bls24PublicKey) bool {
	return pk.c == other.c
}

// point returns the storage of pk, or nil for a nil pk, which the native
// library refuses with ErrFFIInvalidInput.
func (pk *Bls24PublicKey) point() *C.dashpkc_bls24_pk {
	if pk == nil {
		return nil
	}
	return &pk.c
}
