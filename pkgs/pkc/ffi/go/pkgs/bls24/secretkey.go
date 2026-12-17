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

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
)

// Bls24SecretKey is a nonzero scalar below the group order.
type Bls24SecretKey struct {
	c C.dashpkc_bls24_sk
}

// Bls24SecretKeyFromBytes parses a 52-byte big-endian key.
func Bls24SecretKeyFromBytes(data []byte) (*Bls24SecretKey, error) {
	if len(data) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	var sk Bls24SecretKey
	if err := check(C.dashpkc_bls24_sk_from_bytes(ptr(data), &sk.c)); err != nil {
		return nil, err
	}
	return &sk, nil
}

// Bls24SecretKeyFromIkm derives a key by KeyGen from at least 32 bytes of
// keying material.
func Bls24SecretKeyFromIkm(ikm []byte) (*Bls24SecretKey, error) {
	var sk Bls24SecretKey
	if err := check(C.dashpkc_bls24_sk_from_ikm(ptr(ikm), C.size_t(len(ikm)), &sk.c)); err != nil {
		return nil, err
	}
	return &sk, nil
}

// Bls24SecretKeyGenerate generates a key from the operating system's random
// source. The process aborts when the source fails.
func Bls24SecretKeyGenerate() *Bls24SecretKey {
	var sk Bls24SecretKey
	if err := check(C.dashpkc_bls24_sk_generate(&sk.c)); err != nil {
		panic(err)
	}
	return &sk
}

// Bls24SecretKeyAggregate sums keys modulo the group order, giving the key
// behind the sum of their signatures.
func Bls24SecretKeyAggregate(sks []*Bls24SecretKey) (*Bls24SecretKey, error) {
	in := skList(sks)
	defer clear(in)
	var out Bls24SecretKey
	if err := check(C.dashpkc_bls24_sk_aggregate(memops.First(in), C.size_t(len(in)), &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

// ToBytes returns the 52-byte big-endian encoding of sk.
func (sk *Bls24SecretKey) ToBytes() []byte {
	return bytes.Clone(sk.bytes())
}

// PublicKey returns the public key of sk.
func (sk *Bls24SecretKey) PublicKey() (*Bls24PublicKey, error) {
	var pk Bls24PublicKey
	if err := check(C.dashpkc_bls24_sk_public_key(&sk.c, &pk.c)); err != nil {
		return nil, err
	}
	return &pk, nil
}

// VerifyPubkey reports whether pk is the public key of sk.
func (sk *Bls24SecretKey) VerifyPubkey(pk *Bls24PublicKey) bool {
	return C.dashpkc_bls24_sk_verify_pubkey(&sk.c, &pk.c) == C.DASHPKC_OK
}

// SignDigest signs a 32-byte digest.
func (sk *Bls24SecretKey) SignDigest(digest [DigestSize]byte) (*Bls24Signature, error) {
	var sig Bls24Signature
	if err := check(C.dashpkc_bls24_sk_sign_digest(&sk.c, ptr(digest[:]), &sig.c)); err != nil {
		return nil, err
	}
	return &sig, nil
}

// SignMessage signs msg, hashed to the curve.
func (sk *Bls24SecretKey) SignMessage(msg []byte) (*Bls24Signature, error) {
	var sig Bls24Signature
	if err := check(C.dashpkc_bls24_sk_sign_message(&sk.c, ptr(msg), C.size_t(len(msg)), &sig.c)); err != nil {
		return nil, err
	}
	return &sig, nil
}

// ProvePossession signs the public key of sk, proving sk is known.
func (sk *Bls24SecretKey) ProvePossession() (*Bls24Signature, error) {
	var pop Bls24Signature
	if err := check(C.dashpkc_bls24_sk_prove_possession(&sk.c, &pop.c)); err != nil {
		return nil, err
	}
	return &pop, nil
}

// AddTweak returns sk plus tweak modulo the group order, the tweak being 52
// bytes, a big-endian integer below the order.
func (sk *Bls24SecretKey) AddTweak(tweak []byte) (*Bls24SecretKey, error) {
	if len(tweak) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	var out Bls24SecretKey
	if err := check(C.dashpkc_bls24_sk_add_tweak(&sk.c, ptr(tweak), &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

// MulTweak returns sk times tweak modulo the group order, the tweak being 52
// bytes, a nonzero big-endian integer below the order.
func (sk *Bls24SecretKey) MulTweak(tweak []byte) (*Bls24SecretKey, error) {
	if len(tweak) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	var out Bls24SecretKey
	if err := check(C.dashpkc_bls24_sk_mul_tweak(&sk.c, ptr(tweak), &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

// Negate returns the negation of sk modulo the group order.
func (sk *Bls24SecretKey) Negate() (*Bls24SecretKey, error) {
	var out Bls24SecretKey
	if err := check(C.dashpkc_bls24_sk_negate(&sk.c, &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

// Equal reports whether sk and other are one key, in constant time.
func (sk *Bls24SecretKey) Equal(other *Bls24SecretKey) bool {
	return subtle.ConstantTimeCompare(sk.bytes(), other.bytes()) == 1
}

// Zeroize zeroes sk, after which every operation refuses it.
func (sk *Bls24SecretKey) Zeroize() {
	C.dashpkc_bls24_sk_zeroize(&sk.c)
}

// Format prints a placeholder for every verb, so formatting never leaks sk.
func (Bls24SecretKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "bls24.Bls24SecretKey(..)")
}

func (sk *Bls24SecretKey) bytes() []byte {
	return view(&sk.c.bytes[0], SecretKeySize)
}

func skList(sks []*Bls24SecretKey) []C.dashpkc_bls24_sk {
	out := make([]C.dashpkc_bls24_sk, len(sks))
	for i, sk := range sks {
		out[i] = sk.c
	}
	return out
}
