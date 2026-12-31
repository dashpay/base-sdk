//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test_bls12

import (
	"math/big"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls12"
)

// quorum is m master keys, their public keys and their basic signatures over
// msg, with n participant ids.
type quorum struct {
	ids  []bls12.Hash
	sks  []*bls12.PrivateKey
	pks  []*bls12.G1Element
	sigs []*bls12.G2Element
}

func newQuorum(n, m int, msg []byte) quorum {
	var q quorum
	for i := range n {
		// The bytes differ, so reading the id in the wrong order changes it.
		q.ids = append(q.ids, bls12.Hash{byte(i + 1), 2})
	}
	for i := range m {
		sk := keyFromBytes(seed(byte(i+11)), true)
		q.sks = append(q.sks, sk)
		q.pks = append(q.pks, pubKey(sk))
		q.sigs = append(q.sigs, bls12.NewBasicSchemeMPL().Sign(sk, msg))
	}
	return q
}

var _ = Describe("Share", func() {
	scheme := bls12.NewBasicSchemeMPL()
	msg := []byte{1, 2, 3, 4}

	It("reads an id as a big-endian integer for every share", func() {
		q := newQuorum(5, 3, msg)
		r, _ := new(big.Int).SetString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", 16)
		id := q.ids[1]
		x := new(big.Int).SetBytes(id[:])
		want := new(big.Int)
		for i := len(q.sks) - 1; i >= 0; i-- {
			want.Mul(want, x).Add(want, new(big.Int).SetBytes(q.sks[i].Serialize())).Mod(want, r)
		}

		share, err := bls12.ThresholdPrivateKeyShare(q.sks, id)
		Expect(err).NotTo(HaveOccurred())
		Expect(new(big.Int).SetBytes(share.Serialize())).To(Equal(want))

		pkShare, err := bls12.ThresholdPublicKeyShare(q.pks, id)
		Expect(err).NotTo(HaveOccurred())
		Expect(pkShare.EqualTo(pubKey(share))).To(BeTrue())
		sigShare, err := bls12.ThresholdSignatureShare(q.sigs, id)
		Expect(err).NotTo(HaveOccurred())
		Expect(sigShare.EqualTo(scheme.Sign(share, msg))).To(BeTrue())
	})

	It("refuses a polynomial of one coefficient or a zero id", func() {
		q := newQuorum(5, 3, msg)
		_, err := bls12.ThresholdPrivateKeyShare(q.sks[:1], q.ids[0])
		Expect(err).To(MatchError(bls12.ErrInsufficientCoefficients))
		_, err = bls12.ThresholdSignatureShare(q.sigs, bls12.Hash{})
		Expect(err).To(MatchError(bls12.ErrZeroScalar))
	})

	It("reports each dealer of a batch, of any threshold", func() {
		q := newQuorum(5, 3, msg)
		id := q.ids[1]
		of2, err := bls12.ThresholdPrivateKeyShare(q.sks[:2], id)
		Expect(err).NotTo(HaveOccurred())
		of3, err := bls12.ThresholdPrivateKeyShare(q.sks, id)
		Expect(err).NotTo(HaveOccurred())
		masters := [][]*bls12.G1Element{q.pks[:2], q.pks, q.pks[:2], q.pks[:1]}
		shares := []*bls12.PrivateKey{of2, of3, of3, of2}
		results, err := bls12.ThresholdVerifyBatchShares(id, masters, shares)
		Expect(err).NotTo(HaveOccurred())
		Expect(results).To(HaveExactElements(
			BeNil(), BeNil(), MatchError(bls12.ErrVerifyFailed), MatchError(bls12.ErrInsufficientCoefficients),
		))

		_, err = bls12.ThresholdVerifyBatchShares(id, masters[:1], shares)
		Expect(err).To(MatchError(bls12.ErrCountMismatch))
		_, err = bls12.ThresholdVerifyBatchShares(bls12.Hash{}, masters, shares)
		Expect(err).To(MatchError(bls12.ErrZeroScalar))
	})

	It("refuses a batch that holds a nil or empty value", func() {
		q := newQuorum(5, 3, msg)
		verify := func(pk *bls12.G1Element, sk *bls12.PrivateKey) error {
			masters := [][]*bls12.G1Element{{q.pks[0], pk}}
			_, err := bls12.ThresholdVerifyBatchShares(q.ids[1], masters, []*bls12.PrivateKey{sk})
			return err
		}
		Expect(verify(q.pks[1], q.sks[0])).To(Succeed())
		Expect(verify(nil, q.sks[0])).To(MatchError(bls12.ErrFFIInvalidInput))
		Expect(verify(q.pks[1], nil)).To(MatchError(bls12.ErrFFIInvalidInput))
		Expect(verify(&bls12.G1Element{}, q.sks[0])).To(MatchError(bls12.ErrInvalidPublicKey))
		Expect(verify(q.pks[1], &bls12.PrivateKey{})).To(MatchError(bls12.ErrInvalidSecretKey))
	})
})
