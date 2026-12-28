//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/pkgs/bls24"
)

func TestBLS24(t *testing.T) {
	if err := loadCorpora(); err != nil {
		t.Fatal(err)
	}
	RegisterFailHandler(Fail)
	RunSpecs(t, "bls24")
}

// The cases the specs read, which TestBLS24 decodes from corpora.
var (
	order       hexBytes
	keygens     keygenCases
	signs       signCases
	g1Encodings decodeCases
	g2Encodings decodeCases
	aggregates  aggregateCases
	thresholds  thresholdCases
	g2Multiples mulCases
)

// corpora maps each corpus file the specs read, by path from the repository
// root, to its sections and the cases each decodes into.
var corpora = map[string]map[string]any{
	"pkgs/bells/corpus/bls24_509_curve.json5":  {"r": &order},
	"pkgs/bells/corpus/bls24_509_keygen.json5": {"keygen": &keygens},
	"pkgs/bells/corpus/bls24_509_relic.json5": {
		"decode_g1": &g1Encodings,
		"decode_g2": &g2Encodings,
		"mul_g2":    &g2Multiples,
	},
	"pkgs/pkc/corpus/bls24_aggregate.json5": {"aggregate": &aggregates},
	"pkgs/pkc/corpus/bls24_sign.json5":      {"sign": &signs},
	"pkgs/pkc/corpus/bls24_threshold.json5": {"threshold": &thresholds},
}

// loadCorpora decodes each section of corpora, reading each file once.
func loadCorpora() error {
	for file, sections := range corpora {
		doc, err := readCorpus(file)
		if err != nil {
			return err
		}
		for name, out := range sections {
			if err := json.Unmarshal(doc[name], out); err != nil {
				return fmt.Errorf("decoding %s of %s: %w", name, file, err)
			}
		}
	}
	return nil
}

// readCorpus reads the sections of corpus file. Its comments fill whole
// lines, and dropping them leaves JSON.
func readCorpus(file string) (map[string]json.RawMessage, error) {
	path, err := locate(file)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "//") {
			kept = append(kept, line)
		}
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.Join(kept, "\n")), &doc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", file, err)
	}
	return doc, nil
}

// root is the repository root from the directory of this package, where go
// test runs it.
const root = "../../../../../.."

// locate finds file, a path from the repository root. Bazel lists the runfiles
// of the test in DATA_RLOCATIONPATHS. Without it, file is read from the
// source tree.
func locate(file string) (string, error) {
	listed, ok := os.LookupEnv("DATA_RLOCATIONPATHS")
	if !ok {
		return filepath.Join(root, file), nil
	}
	for _, path := range strings.Fields(listed) {
		if strings.HasSuffix(path, "/"+file) {
			return runfile(path)
		}
	}
	return "", fmt.Errorf("%s is not among the data of the test", file)
}

// runfile finds the runfile at path, in the runfiles tree, or in the manifest
// Bazel writes in place of a tree, as on Windows.
func runfile(path string) (string, error) {
	if os.Getenv("RUNFILES_MANIFEST_ONLY") != "1" {
		return filepath.Join(os.Getenv("TEST_SRCDIR"), path), nil
	}
	manifest, err := os.ReadFile(os.Getenv("RUNFILES_MANIFEST_FILE"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(manifest), "\n") {
		if key, value, ok := strings.Cut(strings.TrimSuffix(line, "\r"), " "); ok && key == path {
			return value, nil
		}
	}
	return "", fmt.Errorf("%s is not in the runfiles manifest", path)
}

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

// encodeAs matches a key or a signature that encodes to the bytes of want.
func encodeAs(want interface{ ToBytes() []byte }) types.GomegaMatcher {
	return WithTransform(func(got interface{ ToBytes() []byte }) []byte { return got.ToBytes() }, Equal(want.ToBytes()))
}

// refuses checks that apply fails with want and returns no value.
func refuses(apply func() (any, error), want error) {
	out, err := apply()
	Expect(out).To(BeNil())
	Expect(err).To(MatchError(want))
}

// byteForms lists how fmt prints the leading bytes of key inside a byte
// array, under %v, %#v, %s, %x and %X.
func byteForms(key []byte) []string {
	lead := key[:8]
	literals := make([]string, len(lead))
	for i, b := range lead {
		literals[i] = fmt.Sprintf("%#x", b)
	}
	hexed := hex.EncodeToString(lead)
	return []string{
		strings.Trim(fmt.Sprintf("%d", lead), "[]"), strings.Join(literals, ", "),
		string(lead), hexed, strings.ToUpper(hexed),
	}
}
