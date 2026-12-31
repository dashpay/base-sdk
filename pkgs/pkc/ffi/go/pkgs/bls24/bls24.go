//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls24

// #cgo CFLAGS: -DDASHPAY_STATIC
// #cgo pkg-config: dash-pkc
// #cgo darwin LDFLAGS: -liconv -lm
// #cgo linux LDFLAGS: -lm -ldl -lpthread
// #cgo windows LDFLAGS: -lkernel32 -lntdll -luserenv -lws2_32 -ldbghelp -lsynchronization
// #include <dashpay/pkc/bls24.h>
import "C"

import (
	"unsafe"

	"github.com/dashpay/base-sdk/pkgs/pkc/ffi/go/internal/bls"
)

// Error is a failure the native library reports.
type Error = bls.Error

// Failures the native library reports, comparable with errors.Is.
const (
	ErrFFIInvalidInput          = bls.ErrFFIInvalidInput
	ErrCountMismatch            = bls.ErrCountMismatch
	ErrDecryptFailed            = bls.ErrDecryptFailed
	ErrDuplicateShareID         = bls.ErrDuplicateShareID
	ErrEmptyAggregation         = bls.ErrEmptyAggregation
	ErrEntropyUnavailable       = bls.ErrEntropyUnavailable
	ErrEnvelopeTooLarge         = bls.ErrEnvelopeTooLarge
	ErrIndexOutOfRange          = bls.ErrIndexOutOfRange
	ErrIndexTooLarge            = bls.ErrIndexTooLarge
	ErrInsufficientCoefficients = bls.ErrInsufficientCoefficients
	ErrInsufficientShares       = bls.ErrInsufficientShares
	ErrInvalidCiphertextLength  = bls.ErrInvalidCiphertextLength
	ErrInvalidKeyMaterial       = bls.ErrInvalidKeyMaterial
	ErrInvalidPublicKey         = bls.ErrInvalidPublicKey
	ErrInvalidSecretKey         = bls.ErrInvalidSecretKey
	ErrInvalidSignature         = bls.ErrInvalidSignature
	ErrInvalidThreshold         = bls.ErrInvalidThreshold
	ErrInvalidTweak             = bls.ErrInvalidTweak
	ErrVerifyFailed             = bls.ErrVerifyFailed
	ErrZeroScalar               = bls.ErrZeroScalar
)

// ErrInvalidSize reports input bytes of the wrong length for their type.
var ErrInvalidSize = bls.ErrInvalidSize

// Sizes of the serialized values.
const (
	SecretKeySize = C.DASHPKC_BLS24_SK_SIZE
	PublicKeySize = C.DASHPKC_BLS24_PK_SIZE
	SignatureSize = C.DASHPKC_BLS24_SIG_SIZE
	DigestSize    = C.DASHPKC_BLS24_DIGEST_SIZE
)

func check(status C.dashpkc_status) error {
	if status == C.DASHPKC_OK {
		return nil
	}
	return Error(status)
}

// results converts the statuses of a batch to errors, nil for a valid item.
func results(statuses []C.dashpkc_status) []error {
	out := make([]error, len(statuses))
	for i, status := range statuses {
		out[i] = check(status)
	}
	return out
}

// ptr is the address of a buffer's first byte, or nil when it has none.
func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// view is the n bytes at p, borrowed, or nil for a nil p.
func view(p *C.uint8_t, n int) []byte {
	if p == nil {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), n)
}
