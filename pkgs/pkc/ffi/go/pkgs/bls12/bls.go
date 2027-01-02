//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls12

// #cgo CFLAGS: -DDASHPAY_STATIC
// #cgo pkg-config: dash-pkc
// #cgo darwin LDFLAGS: -liconv -lm
// #cgo linux LDFLAGS: -lm -ldl -lpthread
// #cgo windows LDFLAGS: -lkernel32 -lntdll -luserenv -lws2_32 -ldbghelp -lsynchronization
// #include <dashpay/pkc.h>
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
	ErrDuplicateMessage         = bls.ErrDuplicateMessage
	ErrDuplicateShareID         = bls.ErrDuplicateShareID
	ErrEmptyAggregation         = bls.ErrEmptyAggregation
	ErrIndexOutOfRange          = bls.ErrIndexOutOfRange
	ErrIndexTooLarge            = bls.ErrIndexTooLarge
	ErrInsufficientCoefficients = bls.ErrInsufficientCoefficients
	ErrInsufficientShares       = bls.ErrInsufficientShares
	ErrInvalidCiphertextLength  = bls.ErrInvalidCiphertextLength
	ErrInvalidIVSeed            = bls.ErrInvalidIVSeed
	ErrInvalidKeyMaterial       = bls.ErrInvalidKeyMaterial
	ErrInvalidPlaintextLength   = bls.ErrInvalidPlaintextLength
	ErrInvalidPublicKey         = bls.ErrInvalidPublicKey
	ErrInvalidSecretKey         = bls.ErrInvalidSecretKey
	ErrInvalidSignature         = bls.ErrInvalidSignature
	ErrInvalidThreshold         = bls.ErrInvalidThreshold
	ErrInvalidTweak             = bls.ErrInvalidTweak
	ErrVerifyFailed             = bls.ErrVerifyFailed
	ErrZeroScalar               = bls.ErrZeroScalar
	ErrDecryptFailed            = bls.ErrDecryptFailed
	ErrEnvelopeTooLarge         = bls.ErrEnvelopeTooLarge
	ErrEntropyUnavailable       = bls.ErrEntropyUnavailable
	ErrSelfTestFailed           = bls.ErrSelfTestFailed
)

// ErrInvalidSize reports input bytes of the wrong length for their type.
var ErrInvalidSize = bls.ErrInvalidSize

// Sizes of the serialized values.
const (
	PrivateKeySize = C.DASHPKC_BLS12_SK_SIZE
	G1ElementSize  = C.DASHPKC_BLS12_PK_SIZE
	G2ElementSize  = C.DASHPKC_BLS12_SIG_SIZE
)

// basic tags every value this package makes, as IETF encoded.
const basic = C.DASHPKC_BLS_SCHEME_BASIC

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

// view is the n bytes at p, borrowed.
func view(p *C.uint8_t, n int) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), n)
}
