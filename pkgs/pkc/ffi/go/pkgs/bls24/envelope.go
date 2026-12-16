//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls24

// #include <dashpay/pkc/bls24.h>
import "C"

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
)

// Sizes and bounds of shared keys and envelopes.
const (
	SharedSize         = C.DASHPKC_BLS24_SHARED_SIZE
	TagSize            = C.DASHPKC_BLS24_TAG_SIZE
	MaxMultiRecipients = C.DASHPKC_BLS24_MAX_MULTI_RECIPIENTS
	MaxEnvelopeSize    = C.DASHPKC_BLS24_MAX_ENVELOPE_SIZE
)

// Bls24Shared is a Diffie-Hellman shared key.
type Bls24Shared struct {
	c C.dashpkc_bls24_shared
}

// DhExchange computes the Diffie-Hellman shared key of sk and peer.
func (sk *Bls24SecretKey) DhExchange(peer *Bls24PublicKey) (*Bls24Shared, error) {
	var out Bls24Shared
	if err := check(C.dashpkc_bls24_sk_dh_exchange(&sk.c, &peer.c, &out.c)); err != nil {
		return nil, err
	}
	return &out, nil
}

// ToBytes returns the 256-byte compressed encoding of s.
func (s *Bls24Shared) ToBytes() []byte {
	return bytes.Clone(s.bytes())
}

// Equal reports whether s and other are one key, in constant time.
func (s *Bls24Shared) Equal(other *Bls24Shared) bool {
	return subtle.ConstantTimeCompare(s.bytes(), other.bytes()) == 1
}

// Zeroize zeroes s.
func (s *Bls24Shared) Zeroize() {
	C.dashpkc_bls24_shared_zeroize(&s.c)
}

// Format prints a placeholder for every verb, so formatting never leaks s.
func (Bls24Shared) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "bls24.Bls24Shared(..)")
}

func (s *Bls24Shared) bytes() []byte {
	return view(&s.c.bytes[0], SharedSize)
}

// Bls24EsEnvelope is a ciphertext under an ephemeral key, encrypted with
// AES-256-GCM keyed by HKDF-SHA256.
type Bls24EsEnvelope struct {
	ephemeralPK Bls24PublicKey
	ciphertext  []byte
}

// NewBls24EsEnvelope pairs an ephemeral key with a ciphertext of at least
// TagSize bytes, within MaxEnvelopeSize.
func NewBls24EsEnvelope(ephemeralPK *Bls24PublicKey, ciphertext []byte) (*Bls24EsEnvelope, error) {
	if err := check(C.dashpkc_bls24_es_envelope_check(
		&ephemeralPK.c, ptr(ciphertext), C.size_t(len(ciphertext)),
	)); err != nil {
		return nil, err
	}
	return &Bls24EsEnvelope{ephemeralPK: *ephemeralPK, ciphertext: bytes.Clone(ciphertext)}, nil
}

// EphemeralPK returns the ephemeral public key the sender encrypted under.
func (e *Bls24EsEnvelope) EphemeralPK() *Bls24PublicKey {
	pk := e.ephemeralPK
	return &pk
}

// Ciphertext returns the ciphertext.
func (e *Bls24EsEnvelope) Ciphertext() []byte {
	return bytes.Clone(e.ciphertext)
}

// Bls24EsMultiEnvelope is one ciphertext per recipient under an ephemeral key.
type Bls24EsMultiEnvelope struct {
	ephemeralPK Bls24PublicKey
	ciphertexts [][]byte
}

// NewBls24EsMultiEnvelope pairs an ephemeral key with one ciphertext per
// recipient, each of at least TagSize bytes, for at most MaxMultiRecipients
// recipients within MaxEnvelopeSize.
func NewBls24EsMultiEnvelope(ephemeralPK *Bls24PublicKey, ciphertexts [][]byte) (*Bls24EsMultiEnvelope, error) {
	if err := bounded(ciphertexts, 0); err != nil {
		return nil, err
	}
	all, lens := memops.Joined[C.size_t](ciphertexts)
	if err := check(C.dashpkc_bls24_es_multi_envelope_check(
		&ephemeralPK.c, ptr(all), memops.First(lens), C.size_t(len(lens)),
	)); err != nil {
		return nil, err
	}
	return &Bls24EsMultiEnvelope{ephemeralPK: *ephemeralPK, ciphertexts: memops.CloneAll(ciphertexts)}, nil
}

// EphemeralPK returns the ephemeral public key the sender encrypted under.
func (m *Bls24EsMultiEnvelope) EphemeralPK() *Bls24PublicKey {
	pk := m.ephemeralPK
	return &pk
}

// Ciphertexts returns the ciphertexts, one per recipient.
func (m *Bls24EsMultiEnvelope) Ciphertexts() [][]byte {
	return memops.CloneAll(m.ciphertexts)
}

// ToEnvelope lifts the ciphertext of recipient index out as a standalone
// envelope, which still decrypts at index. It reports false when there is no
// such recipient.
func (m *Bls24EsMultiEnvelope) ToEnvelope(index int) (*Bls24EsEnvelope, bool) {
	if index < 0 || index >= len(m.ciphertexts) {
		return nil, false
	}
	return &Bls24EsEnvelope{ephemeralPK: m.ephemeralPK, ciphertext: bytes.Clone(m.ciphertexts[index])}, true
}

// EncryptEsAes256GcmHkdfSha256 encrypts plaintext to pk under a fresh
// ephemeral key from the operating system's random source, authenticating
// aad alongside it. The envelope decrypts at recipient index 0. The process
// aborts when the source fails.
func (pk *Bls24PublicKey) EncryptEsAes256GcmHkdfSha256(plaintext, aad []byte) (*Bls24EsEnvelope, error) {
	if len(plaintext) > MaxEnvelopeSize-TagSize {
		return nil, ErrEnvelopeTooLarge
	}
	var envelope Bls24EsEnvelope
	ciphertext := make([]byte, len(plaintext)+TagSize)
	if err := check(C.dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256(
		&pk.c, ptr(plaintext), C.size_t(len(plaintext)), ptr(aad), C.size_t(len(aad)),
		&envelope.ephemeralPK.c, ptr(ciphertext),
	)); err != nil {
		return nil, err
	}
	envelope.ciphertext = ciphertext
	return &envelope, nil
}

// Bls24PublicKeyEncryptMultiEsAes256GcmHkdfSha256 encrypts one plaintext per
// recipient under one fresh ephemeral key, as EncryptEsAes256GcmHkdfSha256
// does for one. Recipient i's ciphertext is bound to index i, so a recipient
// listed twice gets two keys. The process aborts when the source fails.
func Bls24PublicKeyEncryptMultiEsAes256GcmHkdfSha256(
	recipients []*Bls24PublicKey, plaintexts [][]byte, aad []byte,
) (*Bls24EsMultiEnvelope, error) {
	if len(recipients) != len(plaintexts) {
		return nil, ErrCountMismatch
	}
	if err := bounded(plaintexts, TagSize); err != nil {
		return nil, err
	}
	keys := pkList(recipients)
	all, lens := memops.Joined[C.size_t](plaintexts)
	defer clear(all)
	var multi Bls24EsMultiEnvelope
	cts := make([]byte, len(all)+len(plaintexts)*TagSize)
	if err := check(C.dashpkc_bls24_pk_encrypt_multi_es_aes256gcm_hkdfsha256(
		memops.First(keys), C.size_t(len(keys)), ptr(all), memops.First(lens), C.size_t(len(lens)),
		ptr(aad), C.size_t(len(aad)), &multi.ephemeralPK.c, ptr(cts),
	)); err != nil {
		return nil, err
	}
	multi.ciphertexts = make([][]byte, len(plaintexts))
	for i, plaintext := range plaintexts {
		n := len(plaintext) + TagSize
		multi.ciphertexts[i], cts = cts[:n:n], cts[n:]
	}
	return &multi, nil
}

// DecryptEsAes256GcmHkdfSha256 decrypts envelope at recipient index, 0 for a
// standalone envelope, checking aad alongside it.
func (sk *Bls24SecretKey) DecryptEsAes256GcmHkdfSha256(
	envelope *Bls24EsEnvelope, index int, aad []byte,
) ([]byte, error) {
	if index < 0 {
		return nil, ErrIndexTooLarge
	}
	plaintext := make([]byte, max(len(envelope.ciphertext)-TagSize, 0))
	if err := check(C.dashpkc_bls24_sk_decrypt_es_aes256gcm_hkdfsha256(
		&sk.c, &envelope.ephemeralPK.c, ptr(envelope.ciphertext), C.size_t(len(envelope.ciphertext)),
		C.size_t(index), ptr(aad), C.size_t(len(aad)), ptr(plaintext),
	)); err != nil {
		return nil, err
	}
	return plaintext, nil
}

// DecryptMultiEsAes256GcmHkdfSha256 decrypts the ciphertext of recipient
// index out of multi, checking aad alongside it.
func (sk *Bls24SecretKey) DecryptMultiEsAes256GcmHkdfSha256(
	multi *Bls24EsMultiEnvelope, index int, aad []byte,
) ([]byte, error) {
	if index < 0 || index >= len(multi.ciphertexts) {
		return nil, ErrIndexOutOfRange
	}
	all, lens := memops.Joined[C.size_t](multi.ciphertexts)
	plaintext := make([]byte, max(len(multi.ciphertexts[index])-TagSize, 0))
	if err := check(C.dashpkc_bls24_sk_decrypt_multi_es_aes256gcm_hkdfsha256(
		&sk.c, &multi.ephemeralPK.c, ptr(all), memops.First(lens), C.size_t(len(lens)),
		C.size_t(index), ptr(aad), C.size_t(len(aad)), ptr(plaintext),
	)); err != nil {
		return nil, err
	}
	return plaintext, nil
}

// bounded refuses more items than MaxMultiRecipients, or items whose lengths,
// each plus extra, total past MaxEnvelopeSize. Callers run it before copying.
func bounded(items [][]byte, extra int) error {
	if len(items) > MaxMultiRecipients {
		return ErrIndexTooLarge
	}
	total := 0
	for _, item := range items {
		if len(item) > MaxEnvelopeSize-extra-total {
			return ErrEnvelopeTooLarge
		}
		total += len(item) + extra
	}
	return nil
}
