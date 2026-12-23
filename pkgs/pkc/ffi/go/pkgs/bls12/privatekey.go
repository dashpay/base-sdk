//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls12

// #include <dashpay/pkc.h>
import "C"

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"unsafe"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
)

// PrivateKey is a nonzero scalar below the group order. Copies of a
// PrivateKey share one key, which Destroy zeroes for all of them.
type PrivateKey struct {
	// An unsafe.Pointer, which fmt prints as an address under every verb and
	// never as the key bytes.
	c unsafe.Pointer
}

// PrivateKeyFromBytes parses a 32-byte big-endian key. With modOrder, any 32
// bytes reduce modulo the group order rather than failing above it.
func PrivateKeyFromBytes(data []byte, modOrder bool) (*PrivateKey, error) {
	if len(data) != PrivateKeySize {
		return nil, ErrInvalidSize
	}
	sk := newPrivateKey()
	if err := check(C.dashpkc_bls12_sk_from_bytes(basic, ptr(data), C.bool(modOrder), sk.key())); err != nil {
		return nil, err
	}
	return sk, nil
}

// PrivateKeyAggregate sums keys, giving the key that signs the aggregate of
// their signatures. It returns nil for no keys or a zero sum.
func PrivateKeyAggregate(sks ...*PrivateKey) *PrivateKey {
	in := skList(sks)
	defer clear(in)
	sk := newPrivateKey()
	if check(C.dashpkc_bls12_sk_aggregate(memops.First(in), C.size_t(len(in)), sk.key())) != nil {
		return nil
	}
	return sk
}

// G1Element returns the public key of sk.
func (sk *PrivateKey) G1Element() (*G1Element, error) {
	var pk G1Element
	if err := check(C.dashpkc_bls12_sk_to_pk(sk.key(), &pk.c)); err != nil {
		return nil, err
	}
	return &pk, nil
}

// Serialize returns the 32-byte big-endian encoding of sk.
func (sk *PrivateKey) Serialize() []byte {
	return bytes.Clone(sk.bytes())
}

// EqualTo reports whether sk and other are one key, in constant time.
func (sk *PrivateKey) EqualTo(other *PrivateKey) bool {
	return subtle.ConstantTimeCompare(sk.bytes(), other.bytes()) == 1
}

// HexString returns the encoding of sk in hex. Go cannot wipe a string, so the
// copy outlives Destroy.
func (sk *PrivateKey) HexString() string {
	return hex.EncodeToString(sk.bytes())
}

// Destroy zeroes sk, after which every operation refuses it.
func (sk *PrivateKey) Destroy() {
	C.dashpkc_bls12_sk_wipe(sk.key())
}

// Format prints a placeholder for every verb, so formatting never leaks sk.
func (PrivateKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "bls12.PrivateKey(..)")
}

func newPrivateKey() *PrivateKey {
	return &PrivateKey{c: unsafe.Pointer(new(C.dashpkc_bls12_sk))}
}

// key returns the storage of sk, or new zeroed storage for the zero value.
func (sk *PrivateKey) key() *C.dashpkc_bls12_sk {
	if sk.c == nil {
		return new(C.dashpkc_bls12_sk)
	}
	return (*C.dashpkc_bls12_sk)(sk.c)
}

func (sk *PrivateKey) bytes() []byte {
	return view(&sk.key().bytes[0], PrivateKeySize)
}

func skList(sks []*PrivateKey) []C.dashpkc_bls12_sk {
	out := make([]C.dashpkc_bls12_sk, len(sks))
	for i, sk := range sks {
		out[i] = *sk.key()
	}
	return out
}
