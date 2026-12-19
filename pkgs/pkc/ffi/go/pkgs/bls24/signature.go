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

// Bls24Signature is a point in G1 other than the identity, a signature or a
// proof of possession.
type Bls24Signature struct {
	c C.dashpkc_bls24_sig
}

// Bls24SignatureFromBytes parses a 64-byte compressed signature.
func Bls24SignatureFromBytes(data []byte) (*Bls24Signature, error) {
	if len(data) != SignatureSize {
		return nil, ErrInvalidSize
	}
	var sig Bls24Signature
	if err := check(C.dashpkc_bls24_sig_from_bytes(ptr(data), &sig.c)); err != nil {
		return nil, err
	}
	return &sig, nil
}

// ToBytes returns the 64-byte compressed encoding of sig.
func (sig *Bls24Signature) ToBytes() []byte {
	return bytes.Clone(view(&sig.c.bytes[0], SignatureSize))
}

// Equal reports whether sig and other are one point.
func (sig *Bls24Signature) Equal(other *Bls24Signature) bool {
	return sig.c == other.c
}

// point returns the storage of sig, or nil for a nil sig, which the native
// library refuses with ErrFFIInvalidInput.
func (sig *Bls24Signature) point() *C.dashpkc_bls24_sig {
	if sig == nil {
		return nil
	}
	return &sig.c
}
