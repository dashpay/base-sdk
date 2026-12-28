//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls24"
)

// keygenCase is a key KeyGen derives from ikm, salt and key_info.
type keygenCase struct {
	named
	Ikm     hexBytes `json:"-"`
	Salt    hexBytes `json:"-"`
	KeyInfo hexBytes `json:"-"`
	Sk      hexBytes `json:"sk"`
}

// keygenCases are the KeyGen cases by ikm, then salt, then key_info.
type keygenCases []keygenCase

func (cases *keygenCases) UnmarshalJSON(data []byte) error {
	var section map[string]map[string]map[string]keygenCase
	if err := json.Unmarshal(data, &section); err != nil {
		return err
	}
	for _, ikm := range keysOf(section) {
		for _, salt := range keysOf(section[ikm]) {
			for _, info := range keysOf(section[ikm][salt]) {
				c := section[ikm][salt][info]
				c.key = ikm + ", " + salt + ", " + info
				c.Ikm, c.Salt, c.KeyInfo = fromHex(ikm), fromHex(salt), fromHex(info)
				*cases = append(*cases, c)
			}
		}
	}
	return nil
}

// signCase is a key SageMath derives, with its signature of msg and its proof.
type signCase struct {
	named
	Sk  hexBytes `json:"sk"`
	Msg hexBytes `json:"-"`
	Pk  hexBytes `json:"pk"`
	Sig hexBytes `json:"sig"`
	Pop hexBytes `json:"pop"`
}

// signCases are SageMath's cases by secret key, then message. A case without
// sk is keyed by the secret key in hex.
type signCases []signCase

func (cases *signCases) UnmarshalJSON(data []byte) error {
	var section map[string]map[string]signCase
	if err := json.Unmarshal(data, &section); err != nil {
		return err
	}
	for _, key := range keysOf(section) {
		for _, msg := range keysOf(section[key]) {
			c := section[key][msg]
			c.key, c.Msg = key+", "+msg, fromHex(msg)
			if c.Sk == nil {
				c.Sk = fromHex(key)
			}
			*cases = append(*cases, c)
		}
	}
	return nil
}

// decodeCase is an encoding RELIC accepts as valid, or refuses.
type decodeCase struct {
	named
	In  hexBytes `json:"in"`
	Out string   `json:"out"`
}

// decodeCases are RELIC's verdicts by abscissa, then by whether the ordinate is
// the larger.
type decodeCases []decodeCase

func (cases *decodeCases) UnmarshalJSON(data []byte) error {
	var section map[string]map[string]decodeCase
	if err := json.Unmarshal(data, &section); err != nil {
		return err
	}
	for _, x := range keysOf(section) {
		for _, larger := range keysOf(section[x]) {
			c := section[x][larger]
			c.key = x + ", " + larger
			*cases = append(*cases, c)
		}
	}
	return nil
}

// defaultSalt is the salt KeyGen takes when given none.
var defaultSalt = sha512.Sum512([]byte("BLS-SIG-KEYGEN-SALT-"))

// defaultKeygens are the KeyGen cases under the default salt and no key_info.
func defaultKeygens() []keygenCase {
	var cases []keygenCase
	for _, c := range keygens {
		if bytes.Equal(c.Salt, defaultSalt[:]) && len(c.KeyInfo) == 0 {
			cases = append(cases, c)
		}
	}
	return cases
}

var _ = Describe("Bls24SecretKeyFromIkm", func() {
	DescribeTable("matches KeyGen",
		func(c keygenCase) {
			sk, err := bls24.Bls24SecretKeyFromIkm(c.Ikm)
			Expect(err).NotTo(HaveOccurred())
			Expect(sk.ToBytes()).To(Equal([]byte(c.Sk)))
		},
		entriesOf(defaultKeygens()),
	)

	It("reads the three KeyGen cases under the default salt", func() {
		Expect(defaultKeygens()).To(HaveLen(3))
	})

	It("refuses keying material shorter than 32 bytes", func() {
		sk, err := bls24.Bls24SecretKeyFromIkm(keygens[0].Ikm[:31])
		Expect(sk).To(BeNil())
		Expect(err).To(MatchError(bls24.ErrInvalidKeyMaterial))
	})
})

var _ = Describe("Bls24SecretKeyFromBytes", func() {
	DescribeTable("derives the public key SageMath derives",
		func(c signCase) {
			Expect(pubOf(secretKey(c.Sk))).To(encodeAs(publicKey(c.Pk)))
		},
		entriesOf(signs),
	)

	DescribeTable("refuses",
		func(in []byte, want error) {
			sk, err := bls24.Bls24SecretKeyFromBytes(in)
			Expect(sk).To(BeNil())
			Expect(err).To(MatchError(want))
		},
		Entry("zero", make([]byte, bls24.SecretKeySize), bls24.ErrInvalidSecretKey),
		Entry("the group order", []byte(order), bls24.ErrInvalidSecretKey),
		Entry("a short encoding", make([]byte, bls24.SecretKeySize-1), bls24.ErrInvalidSize),
	)
})

var _ = Describe("Bls24SecretKeyGenerate", func() {
	It("draws a fresh key each call", func() {
		sk, err := bls24.Bls24SecretKeyGenerate()
		Expect(err).NotTo(HaveOccurred())
		other, err := bls24.Bls24SecretKeyGenerate()
		Expect(err).NotTo(HaveOccurred())
		Expect(sk.Equal(other)).To(BeFalse())
		Expect(sk.VerifyPubkey(pubOf(sk))).To(BeTrue())
	})
})

var _ = Describe("Bls24SecretKey", func() {
	It("recognises its own public key only", func() {
		sk := keyOf(1)
		Expect(sk.VerifyPubkey(pubOf(sk))).To(BeTrue())
		Expect(sk.VerifyPubkey(pubOf(keyOf(2)))).To(BeFalse())
	})

	It("is refused once zeroized", func() {
		sk := keyOf(1)
		sk.Zeroize()
		Expect(sk.ToBytes()).To(Equal(make([]byte, bls24.SecretKeySize)))
		pk, err := sk.PublicKey()
		Expect(pk).To(BeNil())
		Expect(err).To(MatchError(bls24.ErrInvalidSecretKey))
	})

	It("shares its key with its copies", func() {
		sk := keyOf(1)
		copied := *sk
		sk.Zeroize()
		Expect(copied.ToBytes()).To(Equal(make([]byte, bls24.SecretKeySize)))
	})

	It("is refused as a zero value", func() {
		var sk bls24.Bls24SecretKey
		sk.Zeroize()
		Expect(sk.ToBytes()).To(Equal(make([]byte, bls24.SecretKeySize)))
		pk, err := sk.PublicKey()
		Expect(pk).To(BeNil())
		Expect(err).To(MatchError(bls24.ErrInvalidSecretKey))
	})

	It("formats as a placeholder", func() {
		sk := keyOf(1)
		for _, verb := range []string{"%v", "%+v", "%x", "%s"} {
			Expect(fmt.Sprintf(verb, sk)).To(Equal("bls24.Bls24SecretKey(..)"))
		}
	})

	It("keeps its bytes from fmt inside an unexported field", func() {
		sk := keyOf(1)
		held := struct{ key bls24.Bls24SecretKey }{*sk}
		for _, verb := range []string{"%v", "%+v", "%#v", "%d", "%p", "%s", "%x", "%X"} {
			out := fmt.Sprintf(verb, held)
			for _, form := range byteForms(sk.ToBytes()) {
				Expect(out).NotTo(ContainSubstring(form), "under %s", verb)
			}
		}
	})
})

var _ = Describe("Bls24PublicKeyFromBytes", func() {
	DescribeTable("agrees with RELIC",
		func(c decodeCase) {
			pk, err := bls24.Bls24PublicKeyFromBytes(c.In)
			if c.Out == "valid" {
				Expect(err).NotTo(HaveOccurred())
				Expect(pk.ToBytes()).To(Equal([]byte(c.In)))
			} else {
				Expect(pk).To(BeNil())
				Expect(err).To(MatchError(bls24.ErrInvalidPublicKey))
			}
		},
		entriesOf(g2Encodings),
	)

	It("refuses a short encoding", func() {
		pk, err := bls24.Bls24PublicKeyFromBytes(signs[0].Pk[1:])
		Expect(pk).To(BeNil())
		Expect(err).To(MatchError(bls24.ErrInvalidSize))
	})
})

var _ = Describe("Bls24SignatureFromBytes", func() {
	DescribeTable("agrees with RELIC",
		func(c decodeCase) {
			sig, err := bls24.Bls24SignatureFromBytes(c.In)
			if c.Out == "valid" {
				Expect(err).NotTo(HaveOccurred())
				Expect(sig.ToBytes()).To(Equal([]byte(c.In)))
			} else {
				Expect(sig).To(BeNil())
				Expect(err).To(MatchError(bls24.ErrInvalidSignature))
			}
		},
		entriesOf(g1Encodings),
	)

	It("refuses a short encoding", func() {
		sig, err := bls24.Bls24SignatureFromBytes(signs[0].Sig[1:])
		Expect(sig).To(BeNil())
		Expect(err).To(MatchError(bls24.ErrInvalidSize))
	})
})
