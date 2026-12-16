//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	"bytes"
	"encoding/json"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls24"
)

// thresholdCase is RELIC's shares of the master keys at each id, and the
// signature every quorum recovers.
type thresholdCase struct {
	named
	Msg       hexBytes   `json:"msg"`
	IDs       []hexBytes `json:"ids"`
	MasterPks []hexBytes `json:"master_pks"`
	PkShares  []hexBytes `json:"pk_shares"`
	SigShares []hexBytes `json:"sig_shares"`
	Sig       hexBytes   `json:"sig"`
}

// thresholdCases are RELIC's cases by threshold, then count of shares.
type thresholdCases []thresholdCase

func (cases *thresholdCases) UnmarshalJSON(data []byte) error {
	var section map[string]map[string]thresholdCase
	if err := json.Unmarshal(data, &section); err != nil {
		return err
	}
	for _, threshold := range keysOf(section) {
		for _, count := range keysOf(section[threshold]) {
			c := section[threshold][count]
			c.key = threshold + " of " + count
			*cases = append(*cases, c)
		}
	}
	return nil
}

// RELIC's threshold shares, from bls24_509_relic.json5.
var thresholds = load[struct {
	Threshold thresholdCases `json:"threshold"`
}]("bls24_509_relic").Threshold

// narrowIDs narrows the ids of c, 52-byte big-endian scalars, to ShareIDs. It
// reports false when one needs more than IDSize bytes.
func (c thresholdCase) narrowIDs() ([]bls24.BlsShareID, bool) {
	ids := make([]bls24.BlsShareID, len(c.IDs))
	for i, id := range c.IDs {
		head := len(id) - bls24.IDSize
		if !bytes.Equal(id[:head], make([]byte, head)) {
			return nil, false
		}
		ids[i] = bls24.BlsShareID(id[head:])
	}
	return ids, true
}

// narrowThresholds are RELIC's cases whose ids each fit a BlsShareID.
func narrowThresholds() []thresholdCase {
	var cases []thresholdCase
	for _, c := range thresholds {
		if _, ok := c.narrowIDs(); ok {
			cases = append(cases, c)
		}
	}
	return cases
}

func shareID(v byte) bls24.BlsShareID {
	return bls24.BlsShareID{bls24.IDSize - 1: v}
}

func shareIDs(vs ...byte) []bls24.BlsShareID {
	ids := make([]bls24.BlsShareID, len(vs))
	for i, v := range vs {
		ids[i] = shareID(v)
	}
	return ids
}

var _ = Describe("Threshold", func() {
	DescribeTable("agrees with RELIC",
		func(c thresholdCase) {
			pks := publicKeys(c.MasterPks)
			ids, _ := c.narrowIDs()
			for i, id := range ids {
				Expect(bls24.Bls24PublicKeyDeriveShare(pks, id)).To(Equal(publicKey(c.PkShares[i])))
				Expect(publicKey(c.PkShares[i]).VerifyMessage(c.Msg, signature(c.SigShares[i]))).To(Succeed())
			}
			for start := 0; start+len(pks) <= len(ids); start++ {
				var pkQuorum []*bls24.Bls24PkShare
				var sigQuorum []*bls24.Bls24SigShare
				for i := start; i < start+len(pks); i++ {
					pkQuorum = append(pkQuorum, bls24.NewBls24PkShare(ids[i], publicKey(c.PkShares[i])))
					sigQuorum = append(sigQuorum, bls24.NewBls24SigShare(ids[i], signature(c.SigShares[i])))
				}
				Expect(bls24.Bls24PublicKeyRecoverShares(pkQuorum)).To(Equal(pks[0]))
				Expect(bls24.Bls24SignatureRecoverShares(sigQuorum)).To(Equal(signature(c.Sig)))
			}
		},
		entriesOf(narrowThresholds()),
	)

	It("splits a key that any quorum recovers", func() {
		sk, msg := keyOf(1), []byte("msg")
		shares, err := sk.Split(2, shareIDs(1, 2, 3))
		Expect(err).NotTo(HaveOccurred())
		want, err := sk.SignMessage(msg)
		Expect(err).NotTo(HaveOccurred())
		for _, quorum := range [][]*bls24.Bls24SkShare{shares[:2], shares[1:], {shares[2], shares[0]}} {
			recovered, err := bls24.Bls24SecretKeyRecoverShares(quorum)
			Expect(err).NotTo(HaveOccurred())
			Expect(recovered.Equal(sk)).To(BeTrue())
			sigQuorum := make([]*bls24.Bls24SigShare, len(quorum))
			for i, share := range quorum {
				sigQuorum[i], err = share.SignMessage(msg)
				Expect(err).NotTo(HaveOccurred())
				Expect(sigQuorum[i].ID()).To(Equal(share.ID()))
			}
			Expect(bls24.Bls24SignatureRecoverShares(sigQuorum)).To(Equal(want))
		}
	})

	It("derives shares that agree across keys and signatures", func() {
		digest := digestOf(digestCases()[0])
		masters := []*bls24.Bls24SecretKey{keyOf(1), keyOf(2)}
		share, err := bls24.Bls24SecretKeyDeriveShare(masters, shareID(5))
		Expect(err).NotTo(HaveOccurred())
		pks := []*bls24.Bls24PublicKey{pubOf(masters[0]), pubOf(masters[1])}
		Expect(bls24.Bls24PublicKeyDeriveShare(pks, shareID(5))).To(Equal(pubOf(share)))
		sigs := []*bls24.Bls24Signature{signed(masters[0], digest), signed(masters[1], digest)}
		Expect(bls24.Bls24SignatureDeriveShare(sigs, shareID(5))).To(Equal(signed(share, digest)))
		sigShare, err := bls24.NewBls24SkShare(shareID(5), share).SignDigest(digest)
		Expect(err).NotTo(HaveOccurred())
		Expect(sigShare.Signature()).To(Equal(signed(share, digest)))
	})

	DescribeTable("refuses", refuses,
		Entry("a threshold of one", func() (any, error) {
			return keyOf(1).Split(1, shareIDs(1, 2))
		}, bls24.ErrInvalidThreshold),
		Entry("a threshold above the id count", func() (any, error) {
			return keyOf(1).Split(3, shareIDs(1, 2))
		}, bls24.ErrInvalidThreshold),
		Entry("a negative threshold", func() (any, error) {
			return keyOf(1).Split(-1, shareIDs(1, 2))
		}, bls24.ErrInvalidThreshold),
		Entry("a zero id", func() (any, error) {
			return keyOf(1).Split(2, shareIDs(0, 1))
		}, bls24.ErrZeroScalar),
		Entry("a repeated id", func() (any, error) {
			return keyOf(1).Split(2, shareIDs(1, 1))
		}, bls24.ErrDuplicateShareID),
		Entry("one master secret key", func() (any, error) {
			return bls24.Bls24SecretKeyDeriveShare([]*bls24.Bls24SecretKey{keyOf(1)}, shareID(1))
		}, bls24.ErrInsufficientCoefficients),
		Entry("one master public key", func() (any, error) {
			return bls24.Bls24PublicKeyDeriveShare(publicKeys(thresholds[0].MasterPks[:1]), shareID(1))
		}, bls24.ErrInsufficientCoefficients),
		Entry("one master signature", func() (any, error) {
			return bls24.Bls24SignatureDeriveShare([]*bls24.Bls24Signature{signature(thresholds[0].Sig)}, shareID(1))
		}, bls24.ErrInsufficientCoefficients),
		Entry("deriving at the id zero", func() (any, error) {
			return bls24.Bls24PublicKeyDeriveShare(publicKeys(thresholds[0].MasterPks), shareID(0))
		}, bls24.ErrZeroScalar),
		Entry("one secret key share", func() (any, error) {
			return bls24.Bls24SecretKeyRecoverShares([]*bls24.Bls24SkShare{bls24.NewBls24SkShare(shareID(1), keyOf(1))})
		}, bls24.ErrInsufficientShares),
		Entry("public key shares at one id", func() (any, error) {
			share := bls24.NewBls24PkShare(shareID(1), publicKey(thresholds[0].MasterPks[0]))
			return bls24.Bls24PublicKeyRecoverShares([]*bls24.Bls24PkShare{share, share})
		}, bls24.ErrDuplicateShareID),
		Entry("a signature share at the id zero", func() (any, error) {
			c := thresholds[0]
			return bls24.Bls24SignatureRecoverShares([]*bls24.Bls24SigShare{
				bls24.NewBls24SigShare(shareID(0), signature(c.SigShares[0])),
				bls24.NewBls24SigShare(shareID(1), signature(c.SigShares[1])),
			})
		}, bls24.ErrZeroScalar),
	)
})
