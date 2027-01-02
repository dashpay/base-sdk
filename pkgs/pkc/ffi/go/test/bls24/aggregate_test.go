//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	"bytes"
	"encoding/json"
	"strconv"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls24"
)

// aggregateCase is SageMath's verdict on a signature aggregating one message
// per key.
type aggregateCase struct {
	named
	Pks  []hexBytes `json:"pks"`
	Msgs []hexBytes `json:"msgs"`
	Sig  hexBytes   `json:"sig"`
	Out  string     `json:"out"`
}

// aggregateCases are SageMath's aggregates, a list named by index.
type aggregateCases []aggregateCase

func (cases *aggregateCases) UnmarshalJSON(data []byte) error {
	var list []aggregateCase
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	for i := range list {
		list[i].key = strconv.Itoa(i)
	}
	*cases = list
	return nil
}

func publicKeys(encodings []hexBytes) []*bls24.Bls24PublicKey {
	pks := make([]*bls24.Bls24PublicKey, len(encodings))
	for i, b := range encodings {
		pks[i] = publicKey(b)
	}
	return pks
}

func messages(msgs []hexBytes) [][]byte {
	out := make([][]byte, len(msgs))
	for i, msg := range msgs {
		out[i] = msg
	}
	return out
}

func signed(sk *bls24.Bls24SecretKey, digest [bls24.DigestSize]byte) *bls24.Bls24Signature {
	sig, err := sk.SignDigest(digest)
	Expect(err).NotTo(HaveOccurred())
	return sig
}

var _ = Describe("VerifyAggregatesMessages", func() {
	DescribeTable("agrees with SageMath",
		func(c aggregateCase) {
			pks, msgs, sig := publicKeys(c.Pks), messages(c.Msgs), signature(c.Sig)
			want := Succeed()
			if c.Out != "valid" {
				want = MatchError(bls24.ErrVerifyFailed)
			}
			Expect(sig.VerifyAggregatesMessages(msgs, pks)).To(want)
			shared := true
			for _, msg := range msgs {
				shared = shared && bytes.Equal(msg, msgs[0])
			}
			if shared {
				Expect(sig.FastVerifyAggregatesMessage(msgs[0], pks)).To(want)
			}
		},
		entriesOf(aggregates),
	)

	It("refuses differing key and message counts", func() {
		c := aggregates[0]
		msgs, pks := messages(c.Msgs[:1]), append(publicKeys(c.Pks), &bls24.Bls24PublicKey{})
		Expect(signature(c.Sig).VerifyAggregatesMessages(msgs, pks)).To(MatchError(bls24.ErrCountMismatch))
	})
})

var _ = Describe("Aggregate", func() {
	It("sums public keys as it sums their secret keys", func() {
		a, b := keyOf(1), keyOf(2)
		sum, err := bls24.Bls24SecretKeyAggregate([]*bls24.Bls24SecretKey{a, b})
		Expect(err).NotTo(HaveOccurred())
		Expect(bls24.Bls24PublicKeyAggregate([]*bls24.Bls24PublicKey{pubOf(a), pubOf(b)})).To(encodeAs(pubOf(sum)))
	})

	It("sums signatures over one digest into one that verifies", func() {
		digest := digestOf(digestCases()[0])
		a, b := keyOf(1), keyOf(2)
		agg, err := bls24.Bls24SignatureAggregate([]*bls24.Bls24Signature{signed(a, digest), signed(b, digest)})
		Expect(err).NotTo(HaveOccurred())
		pks := []*bls24.Bls24PublicKey{pubOf(a), pubOf(b)}
		Expect(agg.FastVerifyAggregatesDigest(digest, pks)).To(Succeed())
		Expect(agg.VerifyAggregatesDigests([][bls24.DigestSize]byte{digest, digest}, pks)).To(Succeed())
		pks[1] = pubOf(keyOf(3))
		Expect(agg.FastVerifyAggregatesDigest(digest, pks)).To(MatchError(bls24.ErrVerifyFailed))
		Expect(agg.VerifyAggregatesDigests([][bls24.DigestSize]byte{digest, digest}, pks)).
			To(MatchError(bls24.ErrVerifyFailed))
	})

	It("verifies signatures over distinct digests in the order of their keys", func() {
		first := digestOf(digestCases()[0])
		second := first
		second[0] ^= 1
		a, b := keyOf(1), keyOf(2)
		agg, err := bls24.Bls24SignatureAggregate([]*bls24.Bls24Signature{signed(a, first), signed(b, second)})
		Expect(err).NotTo(HaveOccurred())
		pks := []*bls24.Bls24PublicKey{pubOf(a), pubOf(b)}
		Expect(agg.VerifyAggregatesDigests([][bls24.DigestSize]byte{first, second}, pks)).To(Succeed())
		Expect(agg.VerifyAggregatesDigests([][bls24.DigestSize]byte{second, first}, pks)).
			To(MatchError(bls24.ErrVerifyFailed))
		Expect(agg.VerifyAggregatesDigests([][bls24.DigestSize]byte{first}, pks)).
			To(MatchError(bls24.ErrCountMismatch))
	})

	It("takes a signature back out with SubInsecure", func() {
		digest := digestOf(digestCases()[0])
		a, b := signed(keyOf(1), digest), signed(keyOf(2), digest)
		agg, err := bls24.Bls24SignatureAggregate([]*bls24.Bls24Signature{a, b})
		Expect(err).NotTo(HaveOccurred())
		Expect(agg.SubInsecure(b)).To(encodeAs(a))
	})

	DescribeTable("refuses", refuses,
		Entry("no secret keys", func() (any, error) {
			return bls24.Bls24SecretKeyAggregate(nil)
		}, bls24.ErrEmptyAggregation),
		Entry("no public keys", func() (any, error) {
			return bls24.Bls24PublicKeyAggregate(nil)
		}, bls24.ErrEmptyAggregation),
		Entry("no signatures", func() (any, error) {
			return bls24.Bls24SignatureAggregate(nil)
		}, bls24.ErrEmptyAggregation),
		Entry("no keys to verify under", func() (any, error) {
			c := aggregates[0]
			return nil, signature(c.Sig).FastVerifyAggregatesMessage(c.Msgs[0], nil)
		}, bls24.ErrEmptyAggregation),
		Entry("secret keys that cancel", func() (any, error) {
			return bls24.Bls24SecretKeyAggregate([]*bls24.Bls24SecretKey{secretKey(scalar(1)), secretKey(minusOne())})
		}, bls24.ErrInvalidSecretKey),
		Entry("public keys that cancel", func() (any, error) {
			one, neg := signedBy(scalar(1)), signedBy(minusOne())
			return bls24.Bls24PublicKeyAggregate([]*bls24.Bls24PublicKey{publicKey(one.Pk), publicKey(neg.Pk)})
		}, bls24.ErrInvalidPublicKey),
		Entry("a signature less itself", func() (any, error) {
			sig := signature(aggregates[0].Sig)
			return sig.SubInsecure(sig)
		}, bls24.ErrInvalidSignature),
		Entry("a nil secret key", func() (any, error) {
			return bls24.Bls24SecretKeyAggregate([]*bls24.Bls24SecretKey{keyOf(1), nil})
		}, bls24.ErrFFIInvalidInput),
		Entry("a nil public key", func() (any, error) {
			return bls24.Bls24PublicKeyAggregate([]*bls24.Bls24PublicKey{pubOf(keyOf(1)), nil})
		}, bls24.ErrFFIInvalidInput),
		Entry("a nil signature", func() (any, error) {
			return bls24.Bls24SignatureAggregate([]*bls24.Bls24Signature{signature(aggregates[0].Sig), nil})
		}, bls24.ErrFFIInvalidInput),
	)
})

var _ = Describe("Bls24SignatureVerifyBatchDigests", func() {
	first := func() [bls24.DigestSize]byte { return digestOf(digestCases()[0]) }

	It("reports a result for each item", func() {
		second := first()
		second[0] ^= 1
		a, b := keyOf(1), keyOf(2)
		pks := []*bls24.Bls24PublicKey{pubOf(a), pubOf(b), pubOf(a)}
		digests := [][bls24.DigestSize]byte{first(), second, second}
		sigs := []*bls24.Bls24Signature{signed(a, first()), signed(b, first()), signed(a, second)}
		results, err := bls24.Bls24SignatureVerifyBatchDigests(pks, digests, sigs)
		Expect(err).NotTo(HaveOccurred())
		Expect(results).To(HaveExactElements(BeNil(), MatchError(bls24.ErrVerifyFailed), BeNil()))
	})

	It("reports nothing for no items", func() {
		Expect(bls24.Bls24SignatureVerifyBatchDigests(nil, nil, nil)).To(BeEmpty())
	})

	DescribeTable("refuses",
		func(digests int, sig func() *bls24.Bls24Signature, want error) {
			results, err := bls24.Bls24SignatureVerifyBatchDigests(
				[]*bls24.Bls24PublicKey{pubOf(keyOf(1))}, make([][bls24.DigestSize]byte, digests),
				[]*bls24.Bls24Signature{sig()},
			)
			Expect(results).To(BeNil())
			Expect(err).To(MatchError(want))
		},
		Entry("differing counts", 2, func() *bls24.Bls24Signature { return signed(keyOf(1), first()) },
			bls24.ErrCountMismatch),
		Entry("a nil signature", 1, func() *bls24.Bls24Signature { return nil }, bls24.ErrFFIInvalidInput),
	)
})
