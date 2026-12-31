//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls12

// #include <dashpay/pkc.h>
import "C"

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
)

// HashSize is the size of a Hash.
const HashSize = sha256.Size

// Hash is a 32-byte digest, also used as a threshold participant id. An id
// reads as a big-endian integer.
type Hash [HashSize]byte

// HashFromString reads a hash from 64 hex digits that list its bytes in
// reverse.
func HashFromString(hexString string) (Hash, error) {
	var hash Hash
	data, err := hex.DecodeString(hexString)
	if err != nil {
		return hash, fmt.Errorf("bls12: %w", err)
	}
	if len(data) != HashSize {
		return hash, ErrInvalidSize
	}
	for i, d := range data {
		hash[HashSize-(i+1)] = d
	}
	return hash, nil
}

// ThresholdSign signs hash with sk under legacy rules, keeping the IETF
// encoding of sk. It panics on a zero-value key, which no constructor returns.
func ThresholdSign(sk *PrivateKey, hash Hash) *G2Element {
	var sig G2Element
	must(struct{}{}, check(C.dashpkc_bls12_sign_as(sk.key(), ptr(hash[:]), HashSize, &sig.c)))
	return &sig
}

// ThresholdVerify reports whether sig is the legacy rules signature of pk over
// hash.
func ThresholdVerify(pk *G1Element, hash Hash, sig *G2Element) bool {
	return C.dashpkc_bls12_verify_as(&pk.c, ptr(hash[:]), HashSize, &sig.c) == C.DASHPKC_OK
}

// ThresholdPrivateKeyShare evaluates the secret polynomial with coefficients
// sks at the participant id hash.
func ThresholdPrivateKeyShare(sks []*PrivateKey, hash Hash) (*PrivateKey, error) {
	in, id := skList(sks), toID(hash)
	defer clear(in)
	sk := newPrivateKey()
	if err := check(C.dashpkc_bls12_sk_share(memops.First(in), C.size_t(len(in)), &id, sk.key())); err != nil {
		return nil, err
	}
	return sk, nil
}

// ThresholdPublicKeyShare evaluates the polynomial with coefficients pks at
// the participant id hash.
func ThresholdPublicKeyShare(pks []*G1Element, hash Hash) (*G1Element, error) {
	in, id := pkList(pks), toID(hash)
	var pk G1Element
	if err := check(C.dashpkc_bls12_pk_share(memops.First(in), C.size_t(len(in)), &id, &pk.c)); err != nil {
		return nil, err
	}
	return &pk, nil
}

// ThresholdSignatureShare evaluates the polynomial with coefficients sigs, all
// over one message, at the participant id hash.
func ThresholdSignatureShare(sigs []*G2Element, hash Hash) (*G2Element, error) {
	in, id := sigList(sigs), toID(hash)
	var sig G2Element
	if err := check(C.dashpkc_bls12_sig_share(memops.First(in), C.size_t(len(in)), &id, &sig.c)); err != nil {
		return nil, err
	}
	return &sig, nil
}

// ThresholdPrivateKeyRecover interpolates key shares back to the master key.
// Any shares yield a key, so compare its public key to a trusted one.
func ThresholdPrivateKeyRecover(sks []*PrivateKey, hashes []Hash) (*PrivateKey, error) {
	if len(sks) != len(hashes) {
		return nil, ErrCountMismatch
	}
	in, ids := skList(sks), toIDs(hashes)
	defer clear(in)
	sk := newPrivateKey()
	if err := check(C.dashpkc_bls12_sk_recover(
		memops.First(in), memops.First(ids), C.size_t(len(in)), sk.key(),
	)); err != nil {
		return nil, err
	}
	return sk, nil
}

// ThresholdPublicKeyRecover interpolates public key shares back to the master
// public key.
func ThresholdPublicKeyRecover(pks []*G1Element, hashes []Hash) (*G1Element, error) {
	if len(pks) != len(hashes) {
		return nil, ErrCountMismatch
	}
	in, ids := pkList(pks), toIDs(hashes)
	var pk G1Element
	if err := check(C.dashpkc_bls12_pk_recover(
		memops.First(in), memops.First(ids), C.size_t(len(in)), &pk.c,
	)); err != nil {
		return nil, err
	}
	return &pk, nil
}

// ThresholdSignatureRecover interpolates signature shares back to the master
// signature.
func ThresholdSignatureRecover(sigs []*G2Element, hashes []Hash) (*G2Element, error) {
	if len(sigs) != len(hashes) {
		return nil, ErrCountMismatch
	}
	in, ids := sigList(sigs), toIDs(hashes)
	var sig G2Element
	if err := check(C.dashpkc_bls12_sig_recover(
		memops.First(in), memops.First(ids), C.size_t(len(in)), &sig.c,
	)); err != nil {
		return nil, err
	}
	return &sig, nil
}

// ThresholdVerifyBatchShares verifies the key shares that many dealers made for
// the participant id hash. The master public keys of each dealer start with the
// constant term. It returns an error for each share, nil when it is valid.
func ThresholdVerifyBatchShares(hash Hash, masters [][]*G1Element, sks []*PrivateKey) ([]error, error) {
	if len(masters) != len(sks) {
		return nil, ErrCountMismatch
	}
	flat, lens := memops.Joined[C.size_t](masters)
	if slices.Contains(flat, nil) || slices.Contains(sks, nil) {
		return nil, ErrFFIInvalidInput
	}
	pks, in, id := pkList(flat), skList(sks), toID(hash)
	defer clear(in)
	statuses := make([]C.dashpkc_status, len(in))
	if err := check(C.dashpkc_bls12_pk_verify_batch_shares(
		&id, memops.First(pks), memops.First(lens), memops.First(in), C.size_t(len(in)), memops.First(statuses),
	)); err != nil {
		return nil, err
	}
	return results(statuses), nil
}

func toID(hash Hash) C.dashpkc_bls_id {
	var id C.dashpkc_bls_id
	copy(view(&id.bytes[0], HashSize), hash[:])
	return id
}

func toIDs(hashes []Hash) []C.dashpkc_bls_id {
	out := make([]C.dashpkc_bls_id, len(hashes))
	for i, hash := range hashes {
		out[i] = toID(hash)
	}
	return out
}
