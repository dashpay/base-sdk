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

// sigHandle owns a signature the native library allocated, for every copy of a
// Bls24Signature.
type sigHandle struct {
	// An unsafe.Pointer, which reflect.DeepEqual compares as an address. It
	// finds any two values of an incomplete C type equal.
	c unsafe.Pointer
}

// Bls24Signature is a point in G1 other than the identity, a signature or a
// proof of possession.
type Bls24Signature struct {
	h *sigHandle
}

// newBls24Signature takes over c, freed once no copy is reachable.
func newBls24Signature(c *C.dashpkc_bls24_sig) *Bls24Signature {
	h := &sigHandle{c: unsafe.Pointer(c)}
	runtime.AddCleanup(h, func(c *C.dashpkc_bls24_sig) { C.dashpkc_bls24_sig_free(c) }, c)
	return &Bls24Signature{h: h}
}

// Bls24SignatureFromBytes parses a 64-byte compressed signature.
func Bls24SignatureFromBytes(data []byte) (*Bls24Signature, error) {
	if len(data) != SignatureSize {
		return nil, ErrInvalidSize
	}
	var sig *C.dashpkc_bls24_sig
	if err := check(C.dashpkc_bls24_sig_from_bytes(ptr(data), &sig)); err != nil {
		return nil, err
	}
	return newBls24Signature(sig), nil
}

// Bls24SignatureAggregate sums signatures.
func Bls24SignatureAggregate(sigs []*Bls24Signature) (*Bls24Signature, error) {
	in := sigList(sigs)
	defer runtime.KeepAlive(sigs)
	var out *C.dashpkc_bls24_sig
	if err := check(C.dashpkc_bls24_sig_aggregate(memops.First(in), C.size_t(len(in)), &out)); err != nil {
		return nil, err
	}
	return newBls24Signature(out), nil
}

// Bls24SignatureVerifyBatchDigests verifies each signature by the key and
// digest at its index, in one batch. It returns an error for each signature,
// nil when the signature is valid.
func Bls24SignatureVerifyBatchDigests(
	pks []*Bls24PublicKey, digests [][DigestSize]byte, sigs []*Bls24Signature,
) ([]error, error) {
	if len(pks) != len(digests) || len(pks) != len(sigs) {
		return nil, ErrCountMismatch
	}
	keys, points := pkList(pks), sigList(sigs)
	defer runtime.KeepAlive(pks)
	defer runtime.KeepAlive(sigs)
	statuses := make([]C.dashpkc_status, len(sigs))
	if err := check(C.dashpkc_bls24_sig_verify_batch_digests(
		memops.First(keys), (*C.uint8_t)(unsafe.Pointer(memops.First(digests))), memops.First(points),
		C.size_t(len(points)), memops.First(statuses),
	)); err != nil {
		return nil, err
	}
	return results(statuses), nil
}

// ToBytes returns the 64-byte compressed encoding of sig, or nil for
// the zero value.
func (sig *Bls24Signature) ToBytes() []byte {
	defer runtime.KeepAlive(sig)
	return bytes.Clone(view(C.dashpkc_bls24_sig_as_bytes(sig.point()), SignatureSize))
}

// Equal reports whether sig and other are one point.
func (sig *Bls24Signature) Equal(other *Bls24Signature) bool {
	return bytes.Equal(sig.ToBytes(), other.ToBytes())
}

// point returns the native value of sig, or nil for a nil or zero sig, which the
// native library refuses with ErrFFIInvalidInput.
func (sig *Bls24Signature) point() *C.dashpkc_bls24_sig {
	if sig == nil || sig.h == nil {
		return nil
	}
	return (*C.dashpkc_bls24_sig)(sig.h.c)
}

// SubInsecure subtracts other from sig. When sig aggregates other, the result
// aggregates the rest.
func (sig *Bls24Signature) SubInsecure(other *Bls24Signature) (*Bls24Signature, error) {
	defer runtime.KeepAlive(sig)
	defer runtime.KeepAlive(other)
	var out *C.dashpkc_bls24_sig
	if err := check(C.dashpkc_bls24_sig_sub_insecure(sig.point(), other.point(), &out)); err != nil {
		return nil, err
	}
	return newBls24Signature(out), nil
}

// VerifyAggregatesDigests checks sig aggregates one signature per key in pks,
// each over the digest at that key's index, returning ErrVerifyFailed when it
// does not verify. Verify each key's proof of possession first.
func (sig *Bls24Signature) VerifyAggregatesDigests(digests [][DigestSize]byte, pks []*Bls24PublicKey) error {
	defer runtime.KeepAlive(sig)
	if len(digests) != len(pks) {
		return ErrCountMismatch
	}
	keys := pkList(pks)
	defer runtime.KeepAlive(pks)
	return check(C.dashpkc_bls24_sig_verify_aggregates_digests(
		sig.point(), (*C.uint8_t)(unsafe.Pointer(memops.First(digests))), C.size_t(len(digests)),
		memops.First(keys), C.size_t(len(keys)),
	))
}

// VerifyAggregatesMessages checks sig aggregates one signature per key in
// pks, each over the message at that key's index, returning ErrVerifyFailed
// when it does not verify. Verify each key's proof of possession first.
func (sig *Bls24Signature) VerifyAggregatesMessages(msgs [][]byte, pks []*Bls24PublicKey) error {
	defer runtime.KeepAlive(sig)
	if len(msgs) != len(pks) {
		return ErrCountMismatch
	}
	keys := pkList(pks)
	defer runtime.KeepAlive(pks)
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
	defer runtime.KeepAlive(sig)
	keys := pkList(pks)
	defer runtime.KeepAlive(pks)
	return check(C.dashpkc_bls24_sig_fast_verify_aggregates_digest(
		sig.point(), ptr(digest[:]), memops.First(keys), C.size_t(len(keys)),
	))
}

// FastVerifyAggregatesMessage checks sig aggregates one signature per key in
// pks, every one over msg, returning ErrVerifyFailed when it does not verify.
// Only the sum of pks is bound, so verify each proof of possession first.
func (sig *Bls24Signature) FastVerifyAggregatesMessage(msg []byte, pks []*Bls24PublicKey) error {
	defer runtime.KeepAlive(sig)
	keys := pkList(pks)
	defer runtime.KeepAlive(pks)
	return check(C.dashpkc_bls24_sig_fast_verify_aggregates_message(
		sig.point(), ptr(msg), C.size_t(len(msg)), memops.First(keys), C.size_t(len(keys)),
	))
}

// sigList lists the native values of sigs, which the caller keeps alive.
func sigList(sigs []*Bls24Signature) []*C.dashpkc_bls24_sig {
	out := make([]*C.dashpkc_bls24_sig, len(sigs))
	for i, sig := range sigs {
		out[i] = sig.point()
	}
	return out
}
