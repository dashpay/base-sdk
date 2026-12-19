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

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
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

// Bls24PublicKeyAggregate sums keys. The sum admits rogue keys, so verify each
// key's proof of possession first.
func Bls24PublicKeyAggregate(pks []*Bls24PublicKey) (*Bls24PublicKey, error) {
	in, err := pkList(pks)
	if err != nil {
		return nil, err
	}
	var out Bls24PublicKey
	if err := check(C.dashpkc_bls24_pk_aggregate(memops.First(in), C.size_t(len(in)), &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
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

// VerifyDigest checks sig over a 32-byte digest, returning ErrVerifyFailed
// when it does not verify.
func (pk *Bls24PublicKey) VerifyDigest(digest [DigestSize]byte, sig *Bls24Signature) error {
	return check(C.dashpkc_bls24_pk_verify_digest(pk.point(), ptr(digest[:]), sig.point()))
}

// VerifyMessage checks sig over msg, returning ErrVerifyFailed when it does
// not verify.
func (pk *Bls24PublicKey) VerifyMessage(msg []byte, sig *Bls24Signature) error {
	return check(C.dashpkc_bls24_pk_verify_message(pk.point(), ptr(msg), C.size_t(len(msg)), sig.point()))
}

// VerifyPossession checks the proof of possession pop, returning
// ErrVerifyFailed when it does not verify.
func (pk *Bls24PublicKey) VerifyPossession(pop *Bls24Signature) error {
	return check(C.dashpkc_bls24_pk_verify_possession(pk.point(), pop.point()))
}

// AddTweak returns pk plus the generator times tweak, the public key of
// Bls24SecretKey.AddTweak.
func (pk *Bls24PublicKey) AddTweak(tweak []byte) (*Bls24PublicKey, error) {
	if len(tweak) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	var out Bls24PublicKey
	if err := check(C.dashpkc_bls24_pk_add_tweak(pk.point(), ptr(tweak), &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

// MulTweak returns pk times tweak, the public key of Bls24SecretKey.MulTweak.
func (pk *Bls24PublicKey) MulTweak(tweak []byte) (*Bls24PublicKey, error) {
	if len(tweak) != SecretKeySize {
		return nil, ErrInvalidSize
	}
	var out Bls24PublicKey
	if err := check(C.dashpkc_bls24_pk_mul_tweak(pk.point(), ptr(tweak), &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

// Negate returns the negation of pk, the public key of Bls24SecretKey.Negate.
func (pk *Bls24PublicKey) Negate() (*Bls24PublicKey, error) {
	var out Bls24PublicKey
	if err := check(C.dashpkc_bls24_pk_negate(pk.point(), &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

func pkList(pks []*Bls24PublicKey) ([]C.dashpkc_bls24_pk, error) {
	out := make([]C.dashpkc_bls24_pk, len(pks))
	for i, pk := range pks {
		if pk == nil {
			return nil, ErrFFIInvalidInput
		}
		out[i] = pk.c
	}
	return out, nil
}
