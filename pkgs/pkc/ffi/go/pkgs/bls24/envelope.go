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
	"runtime"
	"unsafe"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/memops"
)

// Sizes and bounds of shared keys and envelopes.
const (
	SharedSize         = C.DASHPKC_BLS24_SHARED_SIZE
	TagSize            = C.DASHPKC_BLS24_TAG_SIZE
	MaxMultiRecipients = C.DASHPKC_BLS24_MAX_MULTI_RECIPIENTS
	MaxEnvelopeSize    = C.DASHPKC_BLS24_MAX_ENVELOPE_SIZE
)

// Bls24Shared is a Diffie-Hellman shared key. Copies of a Bls24Shared share
// one key, which Zeroize zeroes for all of them.
type Bls24Shared struct {
	// An unsafe.Pointer, which fmt prints as an address under every verb and
	// never as the key bytes.
	c unsafe.Pointer
}

// DhExchange computes the Diffie-Hellman shared key of sk and peer.
func (sk *Bls24SecretKey) DhExchange(peer *Bls24PublicKey) (*Bls24Shared, error) {
	defer runtime.KeepAlive(peer)
	out := newBls24Shared()
	if err := check(C.dashpkc_bls24_sk_dh_exchange(sk.key(), peer.point(), out.key())); err != nil {
		return nil, err
	}
	return out, nil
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
	C.dashpkc_bls24_shared_zeroize(s.key())
}

// Format prints the placeholder bls24.Bls24Shared(..) under every verb.
func (Bls24Shared) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "bls24.Bls24Shared(..)")
}

func newBls24Shared() *Bls24Shared {
	return &Bls24Shared{c: unsafe.Pointer(new(C.dashpkc_bls24_shared))}
}

// key returns the storage of s, or new zeroed storage for the zero value.
func (s *Bls24Shared) key() *C.dashpkc_bls24_shared {
	if s.c == nil {
		return new(C.dashpkc_bls24_shared)
	}
	return (*C.dashpkc_bls24_shared)(s.c)
}

func (s *Bls24Shared) bytes() []byte {
	return view(&s.key().bytes[0], SharedSize)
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
	defer runtime.KeepAlive(ephemeralPK)
	if err := bounded([][]byte{ciphertext}, 0, PublicKeySize); err != nil {
		return nil, err
	}
	if err := check(C.dashpkc_bls24_es_envelope_check(
		ephemeralPK.point(), ptr(ciphertext), C.size_t(len(ciphertext)),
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
	defer runtime.KeepAlive(ephemeralPK)
	if err := bounded(ciphertexts, 0, multiHead(len(ciphertexts))); err != nil {
		return nil, err
	}
	all, lens := memops.Joined[C.size_t](ciphertexts)
	if err := check(C.dashpkc_bls24_es_multi_envelope_check(
		ephemeralPK.point(), ptr(all), memops.First(lens), C.size_t(len(lens)),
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
// aad alongside it. The envelope decrypts at recipient index 0.
func (pk *Bls24PublicKey) EncryptEsAes256GcmHkdfSha256(plaintext, aad []byte) (*Bls24EsEnvelope, error) {
	defer runtime.KeepAlive(pk)
	if err := bounded([][]byte{plaintext}, TagSize, PublicKeySize); err != nil {
		return nil, err
	}
	var ephemeralPK *C.dashpkc_bls24_pk
	ciphertext := make([]byte, len(plaintext)+TagSize)
	if err := check(C.dashpkc_bls24_pk_encrypt_es_aes256gcm_hkdfsha256(
		pk.point(), ptr(plaintext), C.size_t(len(plaintext)), ptr(aad), C.size_t(len(aad)),
		&ephemeralPK, ptr(ciphertext),
	)); err != nil {
		return nil, err
	}
	return &Bls24EsEnvelope{ephemeralPK: *newBls24PublicKey(ephemeralPK), ciphertext: ciphertext}, nil
}

// Bls24PublicKeyEncryptMultiEsAes256GcmHkdfSha256 encrypts one plaintext per
// recipient under one fresh ephemeral key, as EncryptEsAes256GcmHkdfSha256
// does for one. Recipient i's ciphertext is bound to index i, so a recipient
// listed twice gets two keys.
func Bls24PublicKeyEncryptMultiEsAes256GcmHkdfSha256(
	recipients []*Bls24PublicKey, plaintexts [][]byte, aad []byte,
) (*Bls24EsMultiEnvelope, error) {
	if len(recipients) != len(plaintexts) {
		return nil, ErrCountMismatch
	}
	if err := bounded(plaintexts, TagSize, multiHead(len(plaintexts))); err != nil {
		return nil, err
	}
	keys := pkList(recipients)
	defer runtime.KeepAlive(recipients)
	all, lens := memops.Joined[C.size_t](plaintexts)
	defer clear(all)
	var ephemeralPK *C.dashpkc_bls24_pk
	cts := make([]byte, len(all)+len(plaintexts)*TagSize)
	if err := check(C.dashpkc_bls24_pk_encrypt_multi_es_aes256gcm_hkdfsha256(
		memops.First(keys), C.size_t(len(keys)), ptr(all), memops.First(lens), C.size_t(len(lens)),
		ptr(aad), C.size_t(len(aad)), &ephemeralPK, ptr(cts),
	)); err != nil {
		return nil, err
	}
	multi := Bls24EsMultiEnvelope{
		ephemeralPK: *newBls24PublicKey(ephemeralPK),
		ciphertexts: make([][]byte, len(plaintexts)),
	}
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
	if envelope == nil {
		return nil, ErrFFIInvalidInput
	}
	if index < 0 {
		return nil, ErrIndexTooLarge
	}
	defer runtime.KeepAlive(envelope)
	plaintext := make([]byte, max(len(envelope.ciphertext)-TagSize, 0))
	if err := check(C.dashpkc_bls24_sk_decrypt_es_aes256gcm_hkdfsha256(
		sk.key(), envelope.ephemeralPK.point(), ptr(envelope.ciphertext), C.size_t(len(envelope.ciphertext)),
		C.size_t(index), ptr(aad), C.size_t(len(aad)), ptr(plaintext),
	)); err != nil {
		return nil, err
	}
	return plaintext, nil
}

// DecryptMultiEsAes256GcmHkdfSha256 decrypts the ciphertext of recipient
// index out of multi, checking aad alongside it. The ciphertext opens as an
// envelope of its own at index.
func (sk *Bls24SecretKey) DecryptMultiEsAes256GcmHkdfSha256(
	multi *Bls24EsMultiEnvelope, index int, aad []byte,
) ([]byte, error) {
	if multi == nil {
		return nil, ErrFFIInvalidInput
	}
	if index < 0 || index >= len(multi.ciphertexts) {
		return nil, ErrIndexOutOfRange
	}
	lifted := Bls24EsEnvelope{ephemeralPK: multi.ephemeralPK, ciphertext: multi.ciphertexts[index]}
	return sk.DecryptEsAes256GcmHkdfSha256(&lifted, index, aad)
}

// bounded refuses more payloads than MaxMultiRecipients, or an envelope past
// MaxEnvelopeSize. The envelope holds head bytes, then each payload grown by
// overhead after its length prefix. Callers run it before copying.
func bounded(payloads [][]byte, overhead, head int) error {
	if len(payloads) > MaxMultiRecipients {
		return ErrIndexTooLarge
	}
	total := head
	for _, payload := range payloads {
		if len(payload) > MaxEnvelopeSize {
			return ErrEnvelopeTooLarge
		}
		n := len(payload) + overhead
		if total += prefixSize(n) + n; total > MaxEnvelopeSize {
			return ErrEnvelopeTooLarge
		}
	}
	return nil
}

// multiHead is the size of the ephemeral key and count prefix that open a
// multi-recipient envelope of count recipients.
func multiHead(count int) int {
	return PublicKeySize + prefixSize(count)
}

// prefixSize is the size of the length prefix of n, below 2^32.
func prefixSize(n int) int {
	switch {
	case n <= 0xfc:
		return 1
	case n <= 0xffff:
		return 3
	default:
		return 5
	}
}
