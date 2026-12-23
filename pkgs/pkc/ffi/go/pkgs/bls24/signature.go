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
	"unsafe"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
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

// Bls24SignatureAggregate sums signatures.
func Bls24SignatureAggregate(sigs []*Bls24Signature) (*Bls24Signature, error) {
	in, err := sigList(sigs)
	if err != nil {
		return nil, err
	}
	var out Bls24Signature
	if err := check(C.dashpkc_bls24_sig_aggregate(memops.First(in), C.size_t(len(in)), &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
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

// SubInsecure subtracts other from sig. When sig aggregates other, the result
// aggregates the rest.
func (sig *Bls24Signature) SubInsecure(other *Bls24Signature) (*Bls24Signature, error) {
	var out Bls24Signature
	if err := check(C.dashpkc_bls24_sig_sub_insecure(sig.point(), other.point(), &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyAggregatesDigests checks sig aggregates one signature per key in pks,
// each over the digest at that key's index, returning ErrVerifyFailed when it
// does not verify. Verify each key's proof of possession first.
func (sig *Bls24Signature) VerifyAggregatesDigests(digests [][DigestSize]byte, pks []*Bls24PublicKey) error {
	if len(digests) != len(pks) {
		return ErrCountMismatch
	}
	keys, err := pkList(pks)
	if err != nil {
		return err
	}
	return check(C.dashpkc_bls24_sig_verify_aggregates_digests(
		sig.point(), (*C.uint8_t)(unsafe.Pointer(memops.First(digests))), C.size_t(len(digests)),
		memops.First(keys), C.size_t(len(keys)),
	))
}

// VerifyAggregatesMessages checks sig aggregates one signature per key in
// pks, each over the message at that key's index, returning ErrVerifyFailed
// when it does not verify. Verify each key's proof of possession first.
func (sig *Bls24Signature) VerifyAggregatesMessages(msgs [][]byte, pks []*Bls24PublicKey) error {
	if len(msgs) != len(pks) {
		return ErrCountMismatch
	}
	keys, err := pkList(pks)
	if err != nil {
		return err
	}
	all, lens := memops.Joined[C.size_t](msgs)
	return check(C.dashpkc_bls24_sig_verify_aggregates_messages(
		sig.point(), ptr(all), memops.First(lens), C.size_t(len(lens)), memops.First(keys), C.size_t(len(keys)),
	))
}

// FastVerifyAggregatesDigest checks sig aggregates one signature per key in
// pks, every one over digest, returning ErrVerifyFailed when it does not
// verify. Only the sum of pks is bound, so verify each proof of possession
// first.
func (sig *Bls24Signature) FastVerifyAggregatesDigest(digest [DigestSize]byte, pks []*Bls24PublicKey) error {
	keys, err := pkList(pks)
	if err != nil {
		return err
	}
	return check(C.dashpkc_bls24_sig_fast_verify_aggregates_digest(
		sig.point(), ptr(digest[:]), memops.First(keys), C.size_t(len(keys)),
	))
}

// FastVerifyAggregatesMessage checks sig aggregates one signature per key in
// pks, every one over msg, returning ErrVerifyFailed when it does not verify.
// Only the sum of pks is bound, so verify each proof of possession first.
func (sig *Bls24Signature) FastVerifyAggregatesMessage(msg []byte, pks []*Bls24PublicKey) error {
	keys, err := pkList(pks)
	if err != nil {
		return err
	}
	return check(C.dashpkc_bls24_sig_fast_verify_aggregates_message(
		sig.point(), ptr(msg), C.size_t(len(msg)), memops.First(keys), C.size_t(len(keys)),
	))
}

func sigList(sigs []*Bls24Signature) ([]C.dashpkc_bls24_sig, error) {
	out := make([]C.dashpkc_bls24_sig, len(sigs))
	for i, sig := range sigs {
		if sig == nil {
			return nil, ErrFFIInvalidInput
		}
		out[i] = sig.c
	}
	return out, nil
}
