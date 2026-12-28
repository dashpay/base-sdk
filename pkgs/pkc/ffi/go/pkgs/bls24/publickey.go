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
	"runtime"
	"unsafe"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
)

// pkHandle owns a public key the native library allocated, for every copy of a
// Bls24PublicKey.
type pkHandle struct {
	// An unsafe.Pointer, which reflect.DeepEqual compares as an address. It
	// finds any two values of an incomplete C type equal.
	c unsafe.Pointer
}

// Bls24PublicKey is a point in G2 other than the identity.
type Bls24PublicKey struct {
	h *pkHandle
}

// newBls24PublicKey takes over c, freed once no copy is reachable.
func newBls24PublicKey(c *C.dashpkc_bls24_pk) *Bls24PublicKey {
	h := &pkHandle{c: unsafe.Pointer(c)}
	runtime.AddCleanup(h, func(c *C.dashpkc_bls24_pk) { C.dashpkc_bls24_pk_free(c) }, c)
	return &Bls24PublicKey{h: h}
}

// Bls24PublicKeyFromBytes parses a 256-byte compressed key.
func Bls24PublicKeyFromBytes(data []byte) (*Bls24PublicKey, error) {
	if len(data) != PublicKeySize {
		return nil, ErrInvalidSize
	}
	var pk *C.dashpkc_bls24_pk
	if err := check(C.dashpkc_bls24_pk_from_bytes(ptr(data), &pk)); err != nil {
		return nil, err
	}
	return newBls24PublicKey(pk), nil
}

// Bls24PublicKeyAggregate sums keys. The sum admits rogue keys, so verify each
// key's proof of possession first.
func Bls24PublicKeyAggregate(pks []*Bls24PublicKey) (*Bls24PublicKey, error) {
	in := pkList(pks)
	defer runtime.KeepAlive(pks)
	var out *C.dashpkc_bls24_pk
	if err := check(C.dashpkc_bls24_pk_aggregate(memops.First(in), C.size_t(len(in)), &out)); err != nil {
		return nil, err
	}
	return newBls24PublicKey(out), nil
}

// ToBytes returns the 256-byte compressed encoding of pk, or nil for
// the zero value.
func (pk *Bls24PublicKey) ToBytes() []byte {
	defer runtime.KeepAlive(pk)
	return bytes.Clone(view(C.dashpkc_bls24_pk_as_bytes(pk.point()), PublicKeySize))
}

// Equal reports whether pk and other are one point.
func (pk *Bls24PublicKey) Equal(other *Bls24PublicKey) bool {
	return bytes.Equal(pk.ToBytes(), other.ToBytes())
}

// point returns the native value of pk, or nil for a nil or zero pk, which the
// native library refuses with ErrFFIInvalidInput.
func (pk *Bls24PublicKey) point() *C.dashpkc_bls24_pk {
	if pk == nil || pk.h == nil {
		return nil
	}
	return (*C.dashpkc_bls24_pk)(pk.h.c)
}

// VerifyDigest checks sig over a 32-byte digest, returning ErrVerifyFailed
// when it does not verify.
func (pk *Bls24PublicKey) VerifyDigest(digest [DigestSize]byte, sig *Bls24Signature) error {
	defer runtime.KeepAlive(pk)
	defer runtime.KeepAlive(sig)
	return check(C.dashpkc_bls24_pk_verify_digest(pk.point(), ptr(digest[:]), sig.point()))
}

// VerifyMessage checks sig over msg, returning ErrVerifyFailed when it does
// not verify.
func (pk *Bls24PublicKey) VerifyMessage(msg []byte, sig *Bls24Signature) error {
	defer runtime.KeepAlive(pk)
	defer runtime.KeepAlive(sig)
	return check(C.dashpkc_bls24_pk_verify_message(pk.point(), ptr(msg), C.size_t(len(msg)), sig.point()))
}

// VerifyPossession checks the proof of possession pop, returning
// ErrVerifyFailed when it does not verify.
func (pk *Bls24PublicKey) VerifyPossession(pop *Bls24Signature) error {
	defer runtime.KeepAlive(pk)
	defer runtime.KeepAlive(pop)
	return check(C.dashpkc_bls24_pk_verify_possession(pk.point(), pop.point()))
}

// AddTweak returns pk plus the generator times tweak, the public key of
// Bls24SecretKey.AddTweak.
func (pk *Bls24PublicKey) AddTweak(tweak []byte) (*Bls24PublicKey, error) {
	defer runtime.KeepAlive(pk)
	if len(tweak) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	var out *C.dashpkc_bls24_pk
	if err := check(C.dashpkc_bls24_pk_add_tweak(pk.point(), ptr(tweak), &out)); err != nil {
		return nil, err
	}
	return newBls24PublicKey(out), nil
}

// MulTweak returns pk times tweak, the public key of Bls24SecretKey.MulTweak.
func (pk *Bls24PublicKey) MulTweak(tweak []byte) (*Bls24PublicKey, error) {
	defer runtime.KeepAlive(pk)
	if len(tweak) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	var out *C.dashpkc_bls24_pk
	if err := check(C.dashpkc_bls24_pk_mul_tweak(pk.point(), ptr(tweak), &out)); err != nil {
		return nil, err
	}
	return newBls24PublicKey(out), nil
}

// Negate returns the negation of pk, the public key of Bls24SecretKey.Negate.
func (pk *Bls24PublicKey) Negate() (*Bls24PublicKey, error) {
	defer runtime.KeepAlive(pk)
	var out *C.dashpkc_bls24_pk
	if err := check(C.dashpkc_bls24_pk_negate(pk.point(), &out)); err != nil {
		return nil, err
	}
	return newBls24PublicKey(out), nil
}

// pkList lists the native values of pks, which the caller keeps alive.
func pkList(pks []*Bls24PublicKey) []*C.dashpkc_bls24_pk {
	out := make([]*C.dashpkc_bls24_pk, len(pks))
	for i, pk := range pks {
		out[i] = pk.point()
	}
	return out
}
