//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	"encoding/json"
	"slices"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls24"
)

// thresholdCase is SageMath's shares of the master keys at each id, and the
// signature every quorum recovers.
type thresholdCase struct {
	named
	Msg       hexBytes   `json:"msg"`
	IDs       []hexBytes `json:"ids"`
	MasterSks []hexBytes `json:"master_sks"`
	MasterPks []hexBytes `json:"master_pks"`
	SkShares  []hexBytes `json:"sk_shares"`
	PkShares  []hexBytes `json:"pk_shares"`
	SigShares []hexBytes `json:"sig_shares"`
	Sig       hexBytes   `json:"sig"`
}

// thresholdCases are SageMath's cases by threshold, then count of shares.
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

// wideIDCase is the case with an id of 509 bits, which no 32-byte BlsShareID
// holds.
const wideIDCase = "3 of 5"

// narrowIDs narrows the ids of c, 52-byte big-endian scalars, to BlsShareIDs
// of their low IDSize bytes. It skips wideIDCase.
func (c thresholdCase) narrowIDs() []bls24.BlsShareID {
	if c.key == wideIDCase {
		Skip("an id of " + wideIDCase + " has 509 bits, past the 32 bytes of a BlsShareID")
	}
	ids := make([]bls24.BlsShareID, len(c.IDs))
	for i, id := range c.IDs {
		head := len(id) - bls24.IDSize
		Expect([]byte(id[:head])).To(Equal(make([]byte, head)), "id %d of %s", i, c.key)
		ids[i] = bls24.BlsShareID(id[head:])
	}
	return ids
}

// quorums lists each run of threshold consecutive indices below count.
func quorums(threshold, count int) [][]int {
	var out [][]int
	for start := 0; start+threshold <= count; start++ {
		quorum := make([]int, threshold)
		for i := range quorum {
			quorum[i] = start + i
		}
		out = append(out, quorum)
	}
	return out
}

func secretKeys(encodings []hexBytes) []*bls24.Bls24SecretKey {
	sks := make([]*bls24.Bls24SecretKey, len(encodings))
	for i, b := range encodings {
		sks[i] = secretKey(b)
	}
	return sks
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
	DescribeTable("derives SageMath's shares at each id",
		func(c thresholdCase) {
			ids := c.narrowIDs()
			masterSks, masterPks := secretKeys(c.MasterSks), publicKeys(c.MasterPks)
			masterSigs := make([]*bls24.Bls24Signature, len(masterSks))
			for i, sk := range masterSks {
				var err error
				masterSigs[i], err = sk.SignMessage(c.Msg)
				Expect(err).NotTo(HaveOccurred())
			}
			for i, id := range ids {
				sk, err := bls24.Bls24SecretKeyDeriveShare(masterSks, id)
				Expect(err).NotTo(HaveOccurred())
				Expect(sk.ToBytes()).To(Equal([]byte(c.SkShares[i])))
				Expect(bls24.Bls24PublicKeyDeriveShare(masterPks, id)).To(encodeAs(publicKey(c.PkShares[i])))
				Expect(bls24.Bls24SignatureDeriveShare(masterSigs, id)).To(encodeAs(signature(c.SigShares[i])))
				sigShare, err := bls24.NewBls24SkShare(id, sk).SignMessage(c.Msg)
				Expect(err).NotTo(HaveOccurred())
				Expect(sigShare.ID()).To(Equal(id))
				Expect(sigShare.Signature()).To(encodeAs(signature(c.SigShares[i])))
				Expect(publicKey(c.PkShares[i]).VerifyMessage(c.Msg, sigShare.Signature())).To(Succeed())
			}
		},
		entriesOf(thresholds),
	)

	DescribeTable("recovers SageMath's masters and signature from each quorum",
		func(c thresholdCase) {
			ids := c.narrowIDs()
			for _, quorum := range quorums(len(c.MasterSks), len(ids)) {
				var skQuorum []*bls24.Bls24SkShare
				var pkQuorum []*bls24.Bls24PkShare
				var sigQuorum []*bls24.Bls24SigShare
				for _, i := range quorum {
					skQuorum = append(skQuorum, bls24.NewBls24SkShare(ids[i], secretKey(c.SkShares[i])))
					pkQuorum = append(pkQuorum, bls24.NewBls24PkShare(ids[i], publicKey(c.PkShares[i])))
					sigQuorum = append(sigQuorum, bls24.NewBls24SigShare(ids[i], signature(c.SigShares[i])))
				}
				sk, err := bls24.Bls24SecretKeyRecoverShares(skQuorum)
				Expect(err).NotTo(HaveOccurred())
				Expect(sk.ToBytes()).To(Equal([]byte(c.MasterSks[0])))
				Expect(bls24.Bls24PublicKeyRecoverShares(pkQuorum)).To(encodeAs(publicKey(c.MasterPks[0])))
				Expect(bls24.Bls24SignatureRecoverShares(sigQuorum)).To(encodeAs(signature(c.Sig)))
			}
		},
		entriesOf(thresholds),
	)

	DescribeTable("splits SageMath's master key into shares each quorum recovers",
		func(c thresholdCase) {
			ids, threshold := c.narrowIDs(), len(c.MasterSks)
			shares, err := secretKey(c.MasterSks[0]).Split(threshold, ids)
			Expect(err).NotTo(HaveOccurred())
			reversed := slices.Clone(shares)
			slices.Reverse(reversed)
			for _, quorum := range [][]*bls24.Bls24SkShare{shares[:threshold], reversed[:threshold]} {
				sk, err := bls24.Bls24SecretKeyRecoverShares(quorum)
				Expect(err).NotTo(HaveOccurred())
				Expect(sk.ToBytes()).To(Equal([]byte(c.MasterSks[0])))
				sigQuorum := make([]*bls24.Bls24SigShare, len(quorum))
				for i, share := range quorum {
					sigQuorum[i], err = share.SignMessage(c.Msg)
					Expect(err).NotTo(HaveOccurred())
				}
				Expect(bls24.Bls24SignatureRecoverShares(sigQuorum)).To(encodeAs(signature(c.Sig)))
			}
		},
		entriesOf(thresholds),
	)

	It("derives shares that agree across keys and signatures", func() {
		digest := digestOf(digestCases()[0])
		masters := []*bls24.Bls24SecretKey{keyOf(1), keyOf(2)}
		share, err := bls24.Bls24SecretKeyDeriveShare(masters, shareID(5))
		Expect(err).NotTo(HaveOccurred())
		pks := []*bls24.Bls24PublicKey{pubOf(masters[0]), pubOf(masters[1])}
		Expect(bls24.Bls24PublicKeyDeriveShare(pks, shareID(5))).To(encodeAs(pubOf(share)))
		sigs := []*bls24.Bls24Signature{signed(masters[0], digest), signed(masters[1], digest)}
		Expect(bls24.Bls24SignatureDeriveShare(sigs, shareID(5))).To(encodeAs(signed(share, digest)))
		sigShare, err := bls24.NewBls24SkShare(shareID(5), share).SignDigest(digest)
		Expect(err).NotTo(HaveOccurred())
		Expect(sigShare.Signature()).To(encodeAs(signed(share, digest)))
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
		Entry("a secret key share without its key", func() (any, error) {
			return bls24.Bls24SecretKeyRecoverShares([]*bls24.Bls24SkShare{
				bls24.NewBls24SkShare(shareID(1), keyOf(1)), bls24.NewBls24SkShare(shareID(2), nil),
			})
		}, bls24.ErrFFIInvalidInput),
		Entry("a nil public key share", func() (any, error) {
			share := bls24.NewBls24PkShare(shareID(1), publicKey(thresholds[0].MasterPks[0]))
			return bls24.Bls24PublicKeyRecoverShares([]*bls24.Bls24PkShare{share, nil})
		}, bls24.ErrFFIInvalidInput),
		Entry("a signature share without its signature", func() (any, error) {
			share := bls24.NewBls24SigShare(shareID(1), signature(thresholds[0].Sig))
			return bls24.Bls24SignatureRecoverShares([]*bls24.Bls24SigShare{share, bls24.NewBls24SigShare(shareID(2), nil)})
		}, bls24.ErrFFIInvalidInput),
		Entry("signing with a share without its key", func() (any, error) {
			return bls24.NewBls24SkShare(shareID(1), nil).SignMessage([]byte("msg"))
		}, bls24.ErrFFIInvalidInput),
		Entry("a signature share at the id zero", func() (any, error) {
			c := thresholds[0]
			return bls24.Bls24SignatureRecoverShares([]*bls24.Bls24SigShare{
				bls24.NewBls24SigShare(shareID(0), signature(c.SigShares[0])),
				bls24.NewBls24SigShare(shareID(1), signature(c.SigShares[1])),
			})
		}, bls24.ErrZeroScalar),
	)
})

var _ = Describe("Bls24PublicKeyVerifyBatchShares", func() {
	id := shareID(2)
	dealt := func(masters ...*bls24.Bls24SecretKey) ([]*bls24.Bls24PublicKey, *bls24.Bls24SecretKey) {
		pks := make([]*bls24.Bls24PublicKey, len(masters))
		for i, sk := range masters {
			pks[i] = pubOf(sk)
		}
		share, err := bls24.Bls24SecretKeyDeriveShare(masters, id)
		Expect(err).NotTo(HaveOccurred())
		return pks, share
	}

	It("reports each dealer, of any threshold", func() {
		pks1, share1 := dealt(keyOf(1), keyOf(2))
		pks2, share2 := dealt(keyOf(3), keyOf(4), keyOf(5))
		results, err := bls24.Bls24PublicKeyVerifyBatchShares(
			id, [][]*bls24.Bls24PublicKey{pks1, pks2, pks1, pks2[:1]},
			[]*bls24.Bls24SecretKey{share1, share2, share2, share1},
		)
		Expect(err).NotTo(HaveOccurred())
		Expect(results).To(HaveExactElements(
			BeNil(), BeNil(), MatchError(bls24.ErrVerifyFailed), MatchError(bls24.ErrInsufficientCoefficients),
		))
	})

	It("refuses differing counts, a nil share and the id zero", func() {
		pks, share := dealt(keyOf(1), keyOf(2))
		masters := [][]*bls24.Bls24PublicKey{pks}
		_, err := bls24.Bls24PublicKeyVerifyBatchShares(id, masters, nil)
		Expect(err).To(MatchError(bls24.ErrCountMismatch))
		_, err = bls24.Bls24PublicKeyVerifyBatchShares(id, masters, []*bls24.Bls24SecretKey{nil})
		Expect(err).To(MatchError(bls24.ErrFFIInvalidInput))
		_, err = bls24.Bls24PublicKeyVerifyBatchShares(shareID(0), masters, []*bls24.Bls24SecretKey{share})
		Expect(err).To(MatchError(bls24.ErrZeroScalar))
	})
})
