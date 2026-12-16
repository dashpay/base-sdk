//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls24"
)

// mulCase is RELIC's multiple of the generator by k.
type mulCase struct {
	named
	K   hexBytes `json:"k"`
	Out hexBytes `json:"out"`
}

// mulCases are RELIC's multiples by k. A case without k is keyed by k in hex.
type mulCases []mulCase

func (cases *mulCases) UnmarshalJSON(data []byte) error {
	var section map[string]mulCase
	if err := json.Unmarshal(data, &section); err != nil {
		return err
	}
	for _, key := range keysOf(section) {
		c := section[key]
		c.key = key
		if c.K == nil {
			c.K = fromHex(key)
		}
		*cases = append(*cases, c)
	}
	return nil
}

// RELIC's multiples of the G2 generator, from bls24_509_relic.json5.
var g2Multiples = load[struct {
	MulG2 mulCases `json:"mul_g2"`
}]("bls24_509_relic").MulG2

// The ciphertexts of "msg" under "aad" that dash-pkc pins, sealed to keyOf(1)
// under the ephemeral key keyOf(3), at recipient index 0 and 1.
const (
	sealedAt0 = "b9a7cac4e72ab9e8841ea5bcaea8f4d244fe90"
	sealedAt1 = "7a61906ff61a444c24a30098dd562bd5c0b986"
)

var aad = []byte("aad")

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	Expect(err).NotTo(HaveOccurred())
	return b
}

// secretMultiples are the multiples whose k is a secret key.
func secretMultiples() []mulCase {
	var cases []mulCase
	for _, c := range g2Multiples {
		if !bytes.Equal(c.K, scalar(0)) {
			cases = append(cases, c)
		}
	}
	return cases
}

func encrypted(pk *bls24.Bls24PublicKey, plaintext []byte) *bls24.Bls24EsEnvelope {
	envelope, err := pk.EncryptEsAes256GcmHkdfSha256(plaintext, aad)
	Expect(err).NotTo(HaveOccurred())
	return envelope
}

var _ = Describe("DhExchange", func() {
	DescribeTable("agrees with RELIC on multiples of the generator",
		func(c mulCase) {
			shared, err := secretKey(c.K).DhExchange(publicKey(signedBy(scalar(1)).Pk))
			Expect(err).NotTo(HaveOccurred())
			Expect(shared.ToBytes()).To(Equal([]byte(c.Out)))
		},
		entriesOf(secretMultiples()),
	)

	It("gives both peers one key", func() {
		a, b := keyOf(1), keyOf(2)
		ab, err := a.DhExchange(pubOf(b))
		Expect(err).NotTo(HaveOccurred())
		ba, err := b.DhExchange(pubOf(a))
		Expect(err).NotTo(HaveOccurred())
		Expect(ab.Equal(ba)).To(BeTrue())
		ab.Zeroize()
		Expect(ab.ToBytes()).To(Equal(make([]byte, bls24.SharedSize)))
		Expect(fmt.Sprintf("%v %x", *ba, *ba)).To(Equal("bls24.Bls24Shared(..) bls24.Bls24Shared(..)"))
	})

	It("refuses a zeroized key", func() {
		sk := keyOf(1)
		sk.Zeroize()
		_, err := sk.DhExchange(pubOf(keyOf(2)))
		Expect(err).To(MatchError(bls24.ErrInvalidSecretKey))
	})
})

var _ = Describe("Bls24EsEnvelope", func() {
	DescribeTable("opens what dash-pkc pins",
		func(index int, sealed string) {
			envelope, err := bls24.NewBls24EsEnvelope(pubOf(keyOf(3)), unhex(sealed))
			Expect(err).NotTo(HaveOccurred())
			Expect(keyOf(1).DecryptEsAes256GcmHkdfSha256(envelope, index, aad)).To(Equal([]byte("msg")))
		},
		Entry("at index 0", 0, sealedAt0),
		Entry("at index 1", 1, sealedAt1),
	)

	DescribeTable("round trips",
		func(plaintext []byte) {
			sk := keyOf(1)
			envelope := encrypted(pubOf(sk), plaintext)
			Expect(envelope.Ciphertext()).To(HaveLen(len(plaintext) + bls24.TagSize))
			Expect(sk.DecryptEsAes256GcmHkdfSha256(envelope, 0, aad)).To(Equal(plaintext))
			rebuilt, err := bls24.NewBls24EsEnvelope(envelope.EphemeralPK(), envelope.Ciphertext())
			Expect(err).NotTo(HaveOccurred())
			Expect(rebuilt).To(Equal(envelope))
		},
		Entry("an empty plaintext", []byte{}),
		Entry("a short plaintext", []byte("msg")),
		Entry("a plaintext of many blocks", bytes.Repeat([]byte{7}, 1000)),
	)

	DescribeTable("refuses to open",
		func(sk *bls24.Bls24SecretKey, index int, aad []byte, want error) {
			envelope := encrypted(pubOf(keyOf(1)), []byte("msg"))
			plaintext, err := sk.DecryptEsAes256GcmHkdfSha256(envelope, index, aad)
			Expect(plaintext).To(BeNil())
			Expect(err).To(MatchError(want))
		},
		Entry("under another key", keyOf(2), 0, aad, bls24.ErrDecryptFailed),
		Entry("at another index", keyOf(1), 1, aad, bls24.ErrDecryptFailed),
		Entry("under other associated data", keyOf(1), 0, []byte("other"), bls24.ErrDecryptFailed),
		Entry("at a negative index", keyOf(1), -1, aad, bls24.ErrIndexTooLarge),
		Entry("past the recipient bound", keyOf(1), bls24.MaxMultiRecipients, aad, bls24.ErrIndexTooLarge),
	)

	It("refuses a ciphertext shorter than a tag", func() {
		envelope, err := bls24.NewBls24EsEnvelope(pubOf(keyOf(3)), make([]byte, bls24.TagSize-1))
		Expect(envelope).To(BeNil())
		Expect(err).To(MatchError(bls24.ErrInvalidCiphertextLength))
	})

	It("refuses a plaintext past the envelope bound", func() {
		envelope, err := pubOf(keyOf(1)).EncryptEsAes256GcmHkdfSha256(make([]byte, bls24.MaxEnvelopeSize), aad)
		Expect(envelope).To(BeNil())
		Expect(err).To(MatchError(bls24.ErrEnvelopeTooLarge))
	})

	It("refuses a ciphertext past the envelope bound", func() {
		envelope, err := bls24.NewBls24EsEnvelope(pubOf(keyOf(3)), make([]byte, bls24.MaxEnvelopeSize+1))
		Expect(envelope).To(BeNil())
		Expect(err).To(MatchError(bls24.ErrEnvelopeTooLarge))
	})
})

var _ = Describe("Bls24EsMultiEnvelope", func() {
	It("opens each recipient at its index, whole or lifted out", func() {
		a, b := keyOf(1), keyOf(2)
		plaintexts := [][]byte{[]byte("first"), []byte("second"), []byte("first")}
		multi, err := bls24.Bls24PublicKeyEncryptMultiEsAes256GcmHkdfSha256(
			[]*bls24.Bls24PublicKey{pubOf(a), pubOf(b), pubOf(a)}, plaintexts, aad,
		)
		Expect(err).NotTo(HaveOccurred())
		Expect(multi.Ciphertexts()[0]).NotTo(Equal(multi.Ciphertexts()[2]))
		for index, sk := range []*bls24.Bls24SecretKey{a, b, a} {
			Expect(sk.DecryptMultiEsAes256GcmHkdfSha256(multi, index, aad)).To(Equal(plaintexts[index]))
			envelope, ok := multi.ToEnvelope(index)
			Expect(ok).To(BeTrue())
			Expect(sk.DecryptEsAes256GcmHkdfSha256(envelope, index, aad)).To(Equal(plaintexts[index]))
		}
		_, err = b.DecryptMultiEsAes256GcmHkdfSha256(multi, 0, aad)
		Expect(err).To(MatchError(bls24.ErrDecryptFailed))
		_, ok := multi.ToEnvelope(len(plaintexts))
		Expect(ok).To(BeFalse())
		rebuilt, err := bls24.NewBls24EsMultiEnvelope(multi.EphemeralPK(), multi.Ciphertexts())
		Expect(err).NotTo(HaveOccurred())
		Expect(rebuilt).To(Equal(multi))
	})

	DescribeTable("refuses", refuses,
		Entry("differing recipient and plaintext counts", func() (any, error) {
			return bls24.Bls24PublicKeyEncryptMultiEsAes256GcmHkdfSha256(
				[]*bls24.Bls24PublicKey{pubOf(keyOf(1))}, [][]byte{[]byte("a"), []byte("b")}, aad,
			)
		}, bls24.ErrCountMismatch),
		Entry("differing counts, past the recipient bound", func() (any, error) {
			return bls24.Bls24PublicKeyEncryptMultiEsAes256GcmHkdfSha256(
				make([]*bls24.Bls24PublicKey, bls24.MaxMultiRecipients+1), [][]byte{[]byte("a")}, aad,
			)
		}, bls24.ErrCountMismatch),
		Entry("plaintexts that total past the envelope bound", func() (any, error) {
			pk, half := pubOf(keyOf(1)), make([]byte, bls24.MaxEnvelopeSize/2)
			return bls24.Bls24PublicKeyEncryptMultiEsAes256GcmHkdfSha256(
				[]*bls24.Bls24PublicKey{pk, pk}, [][]byte{half, half}, aad,
			)
		}, bls24.ErrEnvelopeTooLarge),
		Entry("more recipients than the bound", func() (any, error) {
			return bls24.NewBls24EsMultiEnvelope(pubOf(keyOf(3)), make([][]byte, bls24.MaxMultiRecipients+1))
		}, bls24.ErrIndexTooLarge),
		Entry("ciphertexts that total past the envelope bound", func() (any, error) {
			half := make([]byte, bls24.MaxEnvelopeSize/2+1)
			return bls24.NewBls24EsMultiEnvelope(pubOf(keyOf(3)), [][]byte{half, half})
		}, bls24.ErrEnvelopeTooLarge),
		Entry("a ciphertext shorter than a tag", func() (any, error) {
			return bls24.NewBls24EsMultiEnvelope(pubOf(keyOf(3)), [][]byte{make([]byte, bls24.TagSize), {}})
		}, bls24.ErrInvalidCiphertextLength),
		Entry("an index past the last recipient", func() (any, error) {
			multi, err := bls24.NewBls24EsMultiEnvelope(pubOf(keyOf(3)), [][]byte{unhex(sealedAt0)})
			Expect(err).NotTo(HaveOccurred())
			return keyOf(1).DecryptMultiEsAes256GcmHkdfSha256(multi, 1, aad)
		}, bls24.ErrIndexOutOfRange),
	)
})
