//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls24"
)

func TestBLS24(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "bls24")
}

// corpusDir is pkgs/bells/corpus, which the Rust tests read too.
const corpusDir = "../../../../../bells/corpus"

// hexBytes decodes from a JSON string of hex digits.
type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	b, err := hex.DecodeString(s)
	*h = b
	return err
}

// named is the name of a corpus case, which the keys indexing it make up.
type named struct {
	key string
}

func (n named) name() string {
	return n.key
}

// fromHex decodes a corpus key that is an input in hex.
func fromHex(s string) hexBytes {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// keysOf lists the keys of a corpus section in order.
func keysOf[T any](section map[string]T) []string {
	return slices.Sorted(maps.Keys(section))
}

// load decodes corpus file name. Its comments fill whole lines, and dropping
// them leaves JSON.
func load[T any](name string) T {
	raw, err := os.ReadFile(filepath.Join(corpusDir, name+".json5"))
	if err != nil {
		panic(err)
	}
	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "//") {
			kept = append(kept, line)
		}
	}
	var out T
	if err := json.Unmarshal([]byte(strings.Join(kept, "\n")), &out); err != nil {
		panic(err)
	}
	return out
}

// entriesOf makes one table entry per case, named by its keys.
func entriesOf[T interface{ name() string }](cases []T) []TableEntry {
	entries := make([]TableEntry, len(cases))
	for i, c := range cases {
		entries[i] = Entry(c.name(), c)
	}
	return entries
}

func secretKey(b []byte) *bls24.Bls24SecretKey {
	sk, err := bls24.Bls24SecretKeyFromBytes(b)
	Expect(err).NotTo(HaveOccurred())
	return sk
}

func publicKey(b []byte) *bls24.Bls24PublicKey {
	pk, err := bls24.Bls24PublicKeyFromBytes(b)
	Expect(err).NotTo(HaveOccurred())
	return pk
}

func signature(b []byte) *bls24.Bls24Signature {
	sig, err := bls24.Bls24SignatureFromBytes(b)
	Expect(err).NotTo(HaveOccurred())
	return sig
}

// keyOf derives the key KeyGen gives seed v repeated 32 times.
func keyOf(v byte) *bls24.Bls24SecretKey {
	ikm := make([]byte, 32)
	for i := range ikm {
		ikm[i] = v
	}
	sk, err := bls24.Bls24SecretKeyFromIkm(ikm)
	Expect(err).NotTo(HaveOccurred())
	return sk
}

func pubOf(sk *bls24.Bls24SecretKey) *bls24.Bls24PublicKey {
	pk, err := sk.PublicKey()
	Expect(err).NotTo(HaveOccurred())
	return pk
}

// refuses checks that apply fails with want and returns no value.
func refuses(apply func() (any, error), want error) {
	out, err := apply()
	Expect(out).To(BeNil())
	Expect(err).To(MatchError(want))
}
