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
	in := sigList(sigs)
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

// SubInsecure subtracts other from the aggregate sig, leaving the aggregate
// of the rest. Nothing checks that other is part of sig.
func (sig *Bls24Signature) SubInsecure(other *Bls24Signature) (*Bls24Signature, error) {
	var out Bls24Signature
	if err := check(C.dashpkc_bls24_sig_sub_insecure(&sig.c, &other.c, &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyAggregatesDigests checks sig aggregates one signature per key in pks,
// each over the digest at that key's index, returning ErrVerifyFailed when it
// does not verify. Verify each key's proof of possession first.
func (sig *Bls24Signature) VerifyAggregatesDigests(digests [][DigestSize]byte, pks []*Bls24PublicKey) error {
	keys := pkList(pks)
	return check(C.dashpkc_bls24_sig_verify_aggregates_digests(
		&sig.c, (*C.uint8_t)(unsafe.Pointer(memops.First(digests))), C.size_t(len(digests)),
		memops.First(keys), C.size_t(len(keys)),
	))
}

// VerifyAggregatesMessages checks sig aggregates one signature per key in
// pks, each over the message at that key's index, returning ErrVerifyFailed
// when it does not verify. Verify each key's proof of possession first.
func (sig *Bls24Signature) VerifyAggregatesMessages(msgs [][]byte, pks []*Bls24PublicKey) error {
	keys := pkList(pks)
	all, lens := memops.Joined[C.size_t](msgs)
	return check(C.dashpkc_bls24_sig_verify_aggregates_messages(
		&sig.c, ptr(all), memops.First(lens), C.size_t(len(lens)), memops.First(keys), C.size_t(len(keys)),
	))
}

// FastVerifyAggregatesDigest checks sig aggregates one signature per key in
// pks, every one over digest, returning ErrVerifyFailed when it does not
// verify. Only the sum of pks is bound, so verify each proof of possession
// first.
func (sig *Bls24Signature) FastVerifyAggregatesDigest(digest [DigestSize]byte, pks []*Bls24PublicKey) error {
	keys := pkList(pks)
	return check(C.dashpkc_bls24_sig_fast_verify_aggregates_digest(
		&sig.c, ptr(digest[:]), memops.First(keys), C.size_t(len(keys)),
	))
}

// FastVerifyAggregatesMessage checks sig aggregates one signature per key in
// pks, every one over msg, returning ErrVerifyFailed when it does not verify.
// Only the sum of pks is bound, so verify each proof of possession first.
func (sig *Bls24Signature) FastVerifyAggregatesMessage(msg []byte, pks []*Bls24PublicKey) error {
	keys := pkList(pks)
	return check(C.dashpkc_bls24_sig_fast_verify_aggregates_message(
		&sig.c, ptr(msg), C.size_t(len(msg)), memops.First(keys), C.size_t(len(keys)),
	))
}

func sigList(sigs []*Bls24Signature) []C.dashpkc_bls24_sig {
	out := make([]C.dashpkc_bls24_sig, len(sigs))
	for i, sig := range sigs {
		out[i] = sig.c
	}
	return out
}
