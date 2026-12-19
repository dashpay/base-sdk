//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls24"
)

// digestCases are SageMath's signatures of 32-byte messages. SignDigest gives
// the same signature for the message as a digest.
func digestCases() []signCase {
	var cases []signCase
	for _, c := range signs {
		if len(c.Msg) == bls24.DigestSize {
			cases = append(cases, c)
		}
	}
	return cases
}

func digestOf(c signCase) [bls24.DigestSize]byte {
	return [bls24.DigestSize]byte(c.Msg)
}

var _ = Describe("SignMessage", func() {
	DescribeTable("matches SageMath's signature, which verifies",
		func(c signCase) {
			sig, err := secretKey(c.Sk).SignMessage(c.Msg)
			Expect(err).NotTo(HaveOccurred())
			Expect(sig.ToBytes()).To(Equal([]byte(c.Sig)))
			Expect(publicKey(c.Pk).VerifyMessage(c.Msg, sig)).To(Succeed())
		},
		entriesOf(signs),
	)

	It("is refused over another message or under another key", func() {
		c := signs[1]
		sig := signature(c.Sig)
		Expect(publicKey(c.Pk).VerifyMessage(append(c.Msg, 0), sig)).To(MatchError(bls24.ErrVerifyFailed))
		Expect(pubOf(keyOf(1)).VerifyMessage(c.Msg, sig)).To(MatchError(bls24.ErrVerifyFailed))
	})

	It("refuses a nil signature", func() {
		Expect(pubOf(keyOf(1)).VerifyMessage(nil, nil)).To(MatchError(bls24.ErrFFIInvalidInput))
	})

	It("refuses a zeroized key", func() {
		sk := keyOf(1)
		sk.Zeroize()
		sig, err := sk.SignMessage(signs[1].Msg)
		Expect(sig).To(BeNil())
		Expect(err).To(MatchError(bls24.ErrInvalidSecretKey))
	})
})

var _ = Describe("SignDigest", func() {
	DescribeTable("matches SageMath's signature of the 32-byte message, which verifies",
		func(c signCase) {
			sig, err := secretKey(c.Sk).SignDigest(digestOf(c))
			Expect(err).NotTo(HaveOccurred())
			Expect(sig.ToBytes()).To(Equal([]byte(c.Sig)))
			Expect(publicKey(c.Pk).VerifyDigest(digestOf(c), sig)).To(Succeed())
		},
		entriesOf(digestCases()),
	)

	It("reads the four cases of 32-byte messages", func() {
		Expect(digestCases()).To(HaveLen(4))
	})

	It("is refused over another digest", func() {
		c := digestCases()[0]
		other := digestOf(c)
		other[0] ^= 1
		Expect(publicKey(c.Pk).VerifyDigest(other, signature(c.Sig))).To(MatchError(bls24.ErrVerifyFailed))
	})
})

var _ = Describe("ProvePossession", func() {
	DescribeTable("matches SageMath's proof, which verifies",
		func(c signCase) {
			pop, err := secretKey(c.Sk).ProvePossession()
			Expect(err).NotTo(HaveOccurred())
			Expect(pop.ToBytes()).To(Equal([]byte(c.Pop)))
			Expect(publicKey(c.Pk).VerifyPossession(pop)).To(Succeed())
		},
		entriesOf(signs),
	)

	It("is refused for a signature over a message or another key", func() {
		c := signs[1]
		Expect(publicKey(c.Pk).VerifyPossession(signature(c.Sig))).To(MatchError(bls24.ErrVerifyFailed))
		Expect(pubOf(keyOf(1)).VerifyPossession(signature(c.Pop))).To(MatchError(bls24.ErrVerifyFailed))
	})
})
