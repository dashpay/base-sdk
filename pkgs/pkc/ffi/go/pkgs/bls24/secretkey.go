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
	"crypto/subtle"
	"fmt"
	"io"
	"runtime"
	"unsafe"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
)

// Bls24SecretKey is a nonzero scalar below the group order. Copies of a
// Bls24SecretKey share one key, which Zeroize zeroes for all of them.
type Bls24SecretKey struct {
	// An unsafe.Pointer, which fmt prints as an address under every verb and
	// never as the key bytes.
	c unsafe.Pointer
}

// Bls24SecretKeyFromBytes parses a 52-byte big-endian key.
func Bls24SecretKeyFromBytes(data []byte) (*Bls24SecretKey, error) {
	if len(data) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	sk := newBls24SecretKey()
	if err := check(C.dashpkc_bls24_sk_from_bytes(ptr(data), sk.key())); err != nil {
		return nil, err
	}
	return sk, nil
}

// Bls24SecretKeyFromIkm derives a key by KeyGen from at least 32 bytes of
// keying material.
func Bls24SecretKeyFromIkm(ikm []byte) (*Bls24SecretKey, error) {
	sk := newBls24SecretKey()
	if err := check(C.dashpkc_bls24_sk_from_ikm(ptr(ikm), C.size_t(len(ikm)), sk.key())); err != nil {
		return nil, err
	}
	return sk, nil
}

// Bls24SecretKeyGenerate generates a key from the operating system's random
// source.
func Bls24SecretKeyGenerate() (*Bls24SecretKey, error) {
	sk := newBls24SecretKey()
	if err := check(C.dashpkc_bls24_sk_generate(sk.key())); err != nil {
		return nil, err
	}
	return sk, nil
}

// Bls24SecretKeyAggregate sums keys modulo the group order, giving the key
// behind the sum of their signatures.
func Bls24SecretKeyAggregate(sks []*Bls24SecretKey) (*Bls24SecretKey, error) {
	in, err := skList(sks)
	if err != nil {
		return nil, err
	}
	defer clear(in)
	out := newBls24SecretKey()
	if err := check(C.dashpkc_bls24_sk_aggregate(memops.First(in), C.size_t(len(in)), out.key())); err != nil {
		return nil, err
	}
	return out, nil
}

// ToBytes returns the 52-byte big-endian encoding of sk.
func (sk *Bls24SecretKey) ToBytes() []byte {
	return bytes.Clone(sk.bytes())
}

// PublicKey returns the public key of sk.
func (sk *Bls24SecretKey) PublicKey() (*Bls24PublicKey, error) {
	var pk *C.dashpkc_bls24_pk
	if err := check(C.dashpkc_bls24_sk_public_key(sk.key(), &pk)); err != nil {
		return nil, err
	}
	return newBls24PublicKey(pk), nil
}

// VerifyPubkey reports whether pk is the public key of sk.
func (sk *Bls24SecretKey) VerifyPubkey(pk *Bls24PublicKey) bool {
	defer runtime.KeepAlive(pk)
	return C.dashpkc_bls24_sk_verify_pubkey(sk.key(), pk.point()) == C.DASHPKC_OK
}

// SignDigest signs a 32-byte digest.
func (sk *Bls24SecretKey) SignDigest(digest [DigestSize]byte) (*Bls24Signature, error) {
	var sig *C.dashpkc_bls24_sig
	if err := check(C.dashpkc_bls24_sk_sign_digest(sk.key(), ptr(digest[:]), &sig)); err != nil {
		return nil, err
	}
	return newBls24Signature(sig), nil
}

// SignMessage signs msg, hashed to the curve.
func (sk *Bls24SecretKey) SignMessage(msg []byte) (*Bls24Signature, error) {
	var sig *C.dashpkc_bls24_sig
	if err := check(C.dashpkc_bls24_sk_sign_message(sk.key(), ptr(msg), C.size_t(len(msg)), &sig)); err != nil {
		return nil, err
	}
	return newBls24Signature(sig), nil
}

// ProvePossession signs the public key of sk, proving sk is known.
func (sk *Bls24SecretKey) ProvePossession() (*Bls24Signature, error) {
	var pop *C.dashpkc_bls24_sig
	if err := check(C.dashpkc_bls24_sk_prove_possession(sk.key(), &pop)); err != nil {
		return nil, err
	}
	return newBls24Signature(pop), nil
}

// AddTweak returns sk plus tweak modulo the group order, the tweak being 52
// bytes, a big-endian integer below the order.
func (sk *Bls24SecretKey) AddTweak(tweak []byte) (*Bls24SecretKey, error) {
	if len(tweak) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	out := newBls24SecretKey()
	if err := check(C.dashpkc_bls24_sk_add_tweak(sk.key(), ptr(tweak), out.key())); err != nil {
		return nil, err
	}
	return out, nil
}

// MulTweak returns sk times tweak modulo the group order, the tweak being 52
// bytes, a nonzero big-endian integer below the order.
func (sk *Bls24SecretKey) MulTweak(tweak []byte) (*Bls24SecretKey, error) {
	if len(tweak) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	out := newBls24SecretKey()
	if err := check(C.dashpkc_bls24_sk_mul_tweak(sk.key(), ptr(tweak), out.key())); err != nil {
		return nil, err
	}
	return out, nil
}

// Negate returns the negation of sk modulo the group order.
func (sk *Bls24SecretKey) Negate() (*Bls24SecretKey, error) {
	out := newBls24SecretKey()
	if err := check(C.dashpkc_bls24_sk_negate(sk.key(), out.key())); err != nil {
		return nil, err
	}
	return out, nil
}

// Equal reports whether sk and other are one key, in constant time.
func (sk *Bls24SecretKey) Equal(other *Bls24SecretKey) bool {
	return subtle.ConstantTimeCompare(sk.bytes(), other.bytes()) == 1
}

// Zeroize zeroes sk. ToBytes then returns 52 zero bytes, Equal compares
// them, VerifyPubkey reports false, and every other operation refuses sk.
func (sk *Bls24SecretKey) Zeroize() {
	C.dashpkc_bls24_sk_zeroize(sk.key())
}

// Format prints the placeholder bls24.Bls24SecretKey(..) under every verb.
func (Bls24SecretKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "bls24.Bls24SecretKey(..)")
}

func newBls24SecretKey() *Bls24SecretKey {
	return &Bls24SecretKey{c: unsafe.Pointer(new(C.dashpkc_bls24_sk))}
}

// key returns the storage of sk, new zeroed storage for the zero value, or
// nil for a nil sk, which the native library refuses with ErrFFIInvalidInput.
func (sk *Bls24SecretKey) key() *C.dashpkc_bls24_sk {
	switch {
	case sk == nil:
		return nil
	case sk.c == nil:
		return new(C.dashpkc_bls24_sk)
	}
	return (*C.dashpkc_bls24_sk)(sk.c)
}

func (sk *Bls24SecretKey) bytes() []byte {
	return view(&sk.key().bytes[0], SecretKeySize)
}

func skList(sks []*Bls24SecretKey) ([]C.dashpkc_bls24_sk, error) {
	out := make([]C.dashpkc_bls24_sk, len(sks))
	for i, sk := range sks {
		if sk == nil {
			clear(out)
			return nil, ErrFFIInvalidInput
		}
		out[i] = *sk.key()
	}
	return out, nil
}
