//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls24

// #include <dashpay/pkc/bls24.h>
import "C"

import (
	"runtime"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
)

// IDSize is the size of a threshold participant id.
const IDSize = C.DASHPKC_BLS_ID_SIZE

// BlsShareID is a threshold participant id, read as a big-endian integer.
type BlsShareID [IDSize]byte

// Bls24SkShare is a participant's secret key share.
type Bls24SkShare struct {
	id BlsShareID
	sk *Bls24SecretKey
}

// NewBls24SkShare pairs a secret key share with its participant id.
func NewBls24SkShare(id BlsShareID, sk *Bls24SecretKey) *Bls24SkShare {
	return &Bls24SkShare{id: id, sk: sk}
}

// ID returns the participant id of s.
func (s *Bls24SkShare) ID() BlsShareID {
	return s.id
}

// SecretKey returns the secret key of s.
func (s *Bls24SkShare) SecretKey() *Bls24SecretKey {
	return s.sk
}

// SignDigest signs a 32-byte digest, giving a signature share.
func (s *Bls24SkShare) SignDigest(digest [DigestSize]byte) (*Bls24SigShare, error) {
	sig, err := s.sk.SignDigest(digest)
	if err != nil {
		return nil, err
	}
	return NewBls24SigShare(s.id, sig), nil
}

// SignMessage signs msg, hashed to the curve, giving a signature share.
func (s *Bls24SkShare) SignMessage(msg []byte) (*Bls24SigShare, error) {
	sig, err := s.sk.SignMessage(msg)
	if err != nil {
		return nil, err
	}
	return NewBls24SigShare(s.id, sig), nil
}

// Bls24PkShare is a participant's public key share.
type Bls24PkShare struct {
	id BlsShareID
	pk *Bls24PublicKey
}

// NewBls24PkShare pairs a public key share with its participant id.
func NewBls24PkShare(id BlsShareID, pk *Bls24PublicKey) *Bls24PkShare {
	return &Bls24PkShare{id: id, pk: pk}
}

// ID returns the participant id of s.
func (s *Bls24PkShare) ID() BlsShareID {
	return s.id
}

// PublicKey returns the public key of s.
func (s *Bls24PkShare) PublicKey() *Bls24PublicKey {
	return s.pk
}

// Bls24SigShare is a participant's signature share.
type Bls24SigShare struct {
	id  BlsShareID
	sig *Bls24Signature
}

// NewBls24SigShare pairs a signature share with its participant id.
func NewBls24SigShare(id BlsShareID, sig *Bls24Signature) *Bls24SigShare {
	return &Bls24SigShare{id: id, sig: sig}
}

// ID returns the participant id of s.
func (s *Bls24SigShare) ID() BlsShareID {
	return s.id
}

// Signature returns the signature of s.
func (s *Bls24SigShare) Signature() *Bls24Signature {
	return s.sig
}

// Split splits sk into one share per id, any threshold of which recover it.
// The polynomial draws from the operating system's random source.
func (sk *Bls24SecretKey) Split(threshold int, ids []BlsShareID) ([]*Bls24SkShare, error) {
	if threshold < 0 {
		return nil, ErrInvalidThreshold
	}
	in := idList(ids)
	out := make([]C.dashpkc_bls24_sk, len(ids))
	defer clear(out)
	if err := check(C.dashpkc_bls24_sk_split(
		sk.key(), C.size_t(threshold), memops.First(in), C.size_t(len(in)), memops.First(out),
	)); err != nil {
		return nil, err
	}
	shares := make([]*Bls24SkShare, len(ids))
	for i, id := range ids {
		share := newBls24SecretKey()
		*share.key() = out[i]
		shares[i] = NewBls24SkShare(id, share)
	}
	return shares, nil
}

// Bls24SecretKeyDeriveShare evaluates the secret polynomial with coefficients
// masters, constant term first, at id.
func Bls24SecretKeyDeriveShare(masters []*Bls24SecretKey, id BlsShareID) (*Bls24SecretKey, error) {
	in, err := skList(masters)
	if err != nil {
		return nil, err
	}
	defer clear(in)
	cid := id.native()
	out := newBls24SecretKey()
	if err := check(C.dashpkc_bls24_sk_derive_share(memops.First(in), C.size_t(len(in)), &cid, out.key())); err != nil {
		return nil, err
	}
	return out, nil
}

// Bls24SecretKeyRecoverShares interpolates secret key shares back to the
// constant term. Any shares yield a key, so compare its public key against a
// trusted one before relying on it.
func Bls24SecretKeyRecoverShares(shares []*Bls24SkShare) (*Bls24SecretKey, error) {
	sks := make([]C.dashpkc_bls24_sk, len(shares))
	defer clear(sks)
	ids := make([]C.dashpkc_bls_id, len(shares))
	for i, share := range shares {
		if share == nil || share.sk == nil {
			return nil, ErrFFIInvalidInput
		}
		sks[i], ids[i] = *share.sk.key(), share.id.native()
	}
	out := newBls24SecretKey()
	if err := check(C.dashpkc_bls24_sk_recover_shares(
		memops.First(sks), memops.First(ids), C.size_t(len(sks)), out.key(),
	)); err != nil {
		return nil, err
	}
	return out, nil
}

// Bls24PublicKeyDeriveShare evaluates the polynomial with coefficients masters,
// constant term first, at id.
func Bls24PublicKeyDeriveShare(masters []*Bls24PublicKey, id BlsShareID) (*Bls24PublicKey, error) {
	in := pkList(masters)
	defer runtime.KeepAlive(masters)
	cid := id.native()
	var out *C.dashpkc_bls24_pk
	if err := check(C.dashpkc_bls24_pk_derive_share(memops.First(in), C.size_t(len(in)), &cid, &out)); err != nil {
		return nil, err
	}
	return newBls24PublicKey(out), nil
}

// Bls24PublicKeyRecoverShares interpolates public key shares back to the
// constant term.
func Bls24PublicKeyRecoverShares(shares []*Bls24PkShare) (*Bls24PublicKey, error) {
	defer runtime.KeepAlive(shares)
	pks := make([]*C.dashpkc_bls24_pk, len(shares))
	ids := make([]C.dashpkc_bls_id, len(shares))
	for i, share := range shares {
		if share == nil {
			return nil, ErrFFIInvalidInput
		}
		pks[i], ids[i] = share.pk.point(), share.id.native()
	}
	var out *C.dashpkc_bls24_pk
	if err := check(C.dashpkc_bls24_pk_recover_shares(
		memops.First(pks), memops.First(ids), C.size_t(len(pks)), &out,
	)); err != nil {
		return nil, err
	}
	return newBls24PublicKey(out), nil
}

// Bls24PublicKeyVerifyBatchShares verifies the secret key shares that many
// dealers made for id. The master public keys of each dealer start with the
// constant term. It returns an error for each share, nil when it is valid.
func Bls24PublicKeyVerifyBatchShares(
	id BlsShareID, masters [][]*Bls24PublicKey, shares []*Bls24SecretKey,
) ([]error, error) {
	if len(masters) != len(shares) {
		return nil, ErrCountMismatch
	}
	in, err := skList(shares)
	if err != nil {
		return nil, err
	}
	defer clear(in)
	flat, lens := memops.Joined[C.size_t](masters)
	pks, cid := pkList(flat), id.native()
	defer runtime.KeepAlive(masters)
	statuses := make([]C.dashpkc_status, len(shares))
	if err := check(C.dashpkc_bls24_pk_verify_batch_shares(
		&cid, memops.First(pks), memops.First(lens), memops.First(in), C.size_t(len(in)), memops.First(statuses),
	)); err != nil {
		return nil, err
	}
	return results(statuses), nil
}

// Bls24SignatureDeriveShare evaluates the polynomial with coefficients masters,
// constant term first, at id. When every master covers one message, the
// result is the signature the matching secret key share makes over it.
func Bls24SignatureDeriveShare(masters []*Bls24Signature, id BlsShareID) (*Bls24Signature, error) {
	in := sigList(masters)
	defer runtime.KeepAlive(masters)
	cid := id.native()
	var out *C.dashpkc_bls24_sig
	if err := check(C.dashpkc_bls24_sig_derive_share(memops.First(in), C.size_t(len(in)), &cid, &out)); err != nil {
		return nil, err
	}
	return newBls24Signature(out), nil
}

// Bls24SignatureRecoverShares interpolates signature shares back to the
// constant term.
func Bls24SignatureRecoverShares(shares []*Bls24SigShare) (*Bls24Signature, error) {
	defer runtime.KeepAlive(shares)
	sigs := make([]*C.dashpkc_bls24_sig, len(shares))
	ids := make([]C.dashpkc_bls_id, len(shares))
	for i, share := range shares {
		if share == nil {
			return nil, ErrFFIInvalidInput
		}
		sigs[i], ids[i] = share.sig.point(), share.id.native()
	}
	var out *C.dashpkc_bls24_sig
	if err := check(C.dashpkc_bls24_sig_recover_shares(
		memops.First(sigs), memops.First(ids), C.size_t(len(sigs)), &out,
	)); err != nil {
		return nil, err
	}
	return newBls24Signature(out), nil
}

func (id BlsShareID) native() C.dashpkc_bls_id {
	var out C.dashpkc_bls_id
	copy(view(&out.bytes[0], IDSize), id[:])
	return out
}

func idList(ids []BlsShareID) []C.dashpkc_bls_id {
	out := make([]C.dashpkc_bls_id, len(ids))
	for i, id := range ids {
		out[i] = id.native()
	}
	return out
}
