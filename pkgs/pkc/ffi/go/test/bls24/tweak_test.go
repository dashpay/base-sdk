//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	"bytes"
	"math/big"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls24"
)

// scalar is the 52-byte big-endian encoding of v.
func scalar(v byte) []byte {
	out := make([]byte, bls24.SecretKeySize)
	out[len(out)-1] = v
	return out
}

// minusOne is r - 1, the negation of one.
func minusOne() []byte {
	r := new(big.Int).SetBytes(order)
	return r.Sub(r, big.NewInt(1)).FillBytes(make([]byte, bls24.SecretKeySize))
}

// signedBy is SageMath's first case under secret key sk.
func signedBy(sk []byte) signCase {
	for _, c := range signs {
		if bytes.Equal(c.Sk, sk) {
			return c
		}
	}
	Fail("no SageMath case under the key")
	return signCase{}
}

var _ = Describe("Tweaks", func() {
	It("move the public key as they move the secret key", func() {
		sk, tweak := keyOf(1), scalar(5)
		pk := pubOf(sk)

		sum, err := sk.AddTweak(tweak)
		Expect(err).NotTo(HaveOccurred())
		Expect(pk.AddTweak(tweak)).To(encodeAs(pubOf(sum)))

		product, err := sk.MulTweak(tweak)
		Expect(err).NotTo(HaveOccurred())
		Expect(pk.MulTweak(tweak)).To(encodeAs(pubOf(product)))

		negation, err := sk.Negate()
		Expect(err).NotTo(HaveOccurred())
		Expect(pk.Negate()).To(encodeAs(pubOf(negation)))
	})

	It("negate one into r - 1, whose public key SageMath derives", func() {
		one, neg := signedBy(scalar(1)), signedBy(minusOne())
		negation, err := secretKey(one.Sk).Negate()
		Expect(err).NotTo(HaveOccurred())
		Expect(negation.ToBytes()).To(Equal([]byte(neg.Sk)))
		Expect(publicKey(one.Pk).Negate()).To(encodeAs(publicKey(neg.Pk)))
	})

	DescribeTable("refuse", refuses,
		Entry("the group order as a secret key tweak", func() (any, error) {
			return secretKey(scalar(1)).AddTweak(order)
		}, bls24.ErrInvalidTweak),
		Entry("the group order as a public key tweak", func() (any, error) {
			return publicKey(signedBy(scalar(1)).Pk).MulTweak(order)
		}, bls24.ErrInvalidTweak),
		Entry("a sum of zero", func() (any, error) {
			return secretKey(scalar(1)).AddTweak(minusOne())
		}, bls24.ErrInvalidTweak),
		Entry("a sum at the identity", func() (any, error) {
			return publicKey(signedBy(scalar(1)).Pk).AddTweak(minusOne())
		}, bls24.ErrInvalidTweak),
		Entry("a zero factor", func() (any, error) {
			return secretKey(scalar(1)).MulTweak(scalar(0))
		}, bls24.ErrInvalidTweak),
		Entry("a short tweak", func() (any, error) {
			return publicKey(signedBy(scalar(1)).Pk).AddTweak(scalar(1)[1:])
		}, bls24.ErrInvalidSize),
	)
})
