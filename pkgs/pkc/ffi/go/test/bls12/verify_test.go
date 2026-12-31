//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test_bls12

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls12"
)

var _ = Describe("Verify", func() {
	scheme := bls12.NewBasicSchemeMPL()
	msg := []byte{100, 2, 254, 88, 90, 45, 23}

	It("accepts a signature over its own message only", func() {
		sk := keyGen(seed(1))
		sig := scheme.Sign(sk, msg)
		Expect(scheme.Verify(scheme.SkToG1(sk), msg, sig)).To(BeTrue())
		Expect(scheme.Verify(scheme.SkToG1(sk), msg[1:], sig)).To(BeFalse())
	})

	It("refuses a signature by another key", func() {
		sk1, sk2 := keyGen(seed(0)), keyGen(seed(1))
		Expect(scheme.Verify(pubKey(sk1), msg, scheme.Sign(sk2, msg))).To(BeFalse())
	})

	It("checks legacy and basic signatures each under its own rules", func() {
		sk := keyGen(seed(4))
		pk := pubKey(sk)
		hash := hashOf(9)
		legacy := bls12.ThresholdSign(sk, hash)
		basic := scheme.Sign(sk, hash[:])

		Expect(bls12.ThresholdVerify(pk, hash, legacy)).To(BeTrue())
		Expect(scheme.Verify(pk, hash[:], legacy)).To(BeFalse())
		Expect(scheme.Verify(pk, hash[:], basic)).To(BeTrue())
		Expect(bls12.ThresholdVerify(pk, hash, basic)).To(BeFalse())
	})

	It("reports a result for each item of a batch", func() {
		sk1, sk2 := keyGen(seed(1)), keyGen(seed(2))
		hash1, hash2 := hashOf(9), hashOf(8)
		pks := []*bls12.G1Element{pubKey(sk1), pubKey(sk2), pubKey(sk1)}
		hashes := []bls12.Hash{hash1, hash2, hash2}
		sigs := []*bls12.G2Element{scheme.Sign(sk1, hash1[:]), scheme.Sign(sk2, hash1[:]), scheme.Sign(sk1, hash2[:])}
		results, err := scheme.VerifyBatchDigests(pks, hashes, sigs)
		Expect(err).NotTo(HaveOccurred())
		Expect(results).To(HaveExactElements(BeNil(), MatchError(bls12.ErrVerifyFailed), BeNil()))

		_, err = scheme.VerifyBatchDigests(pks, hashes[:2], sigs)
		Expect(err).To(MatchError(bls12.ErrCountMismatch))
		Expect(scheme.VerifyBatchDigests(nil, nil, nil)).To(BeEmpty())
	})

	It("refuses a batch that holds a nil or empty value", func() {
		sk, hash := keyGen(seed(1)), hashOf(9)
		pk, sig := pubKey(sk), scheme.Sign(sk, hash[:])
		verify := func(pk *bls12.G1Element, sig *bls12.G2Element) error {
			_, err := scheme.VerifyBatchDigests([]*bls12.G1Element{pk}, []bls12.Hash{hash}, []*bls12.G2Element{sig})
			return err
		}
		Expect(verify(pk, sig)).To(Succeed())
		Expect(verify(nil, sig)).To(MatchError(bls12.ErrFFIInvalidInput))
		Expect(verify(pk, nil)).To(MatchError(bls12.ErrFFIInvalidInput))
		Expect(verify(&bls12.G1Element{}, sig)).To(MatchError(bls12.ErrInvalidPublicKey))
		Expect(verify(pk, &bls12.G2Element{})).To(MatchError(bls12.ErrInvalidSignature))
	})
})
