//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

package bls

// #cgo CFLAGS: -DDASHPAY_STATIC
// #cgo pkg-config: dash-pkc
// #include <dashpay/pkc/status.h>
import "C"

import "errors"

// Error is a failure the native library reports.
type Error int32

// Failures the native library reports, comparable with errors.Is.
const (
	ErrFFIInvalidInput          Error = C.DASHPKC_ERR_FFI_INVALID_INPUT
	ErrCountMismatch            Error = C.DASHPKC_ERR_COUNT_MISMATCH
	ErrDuplicateMessage         Error = C.DASHPKC_ERR_DUPLICATE_MESSAGE
	ErrDuplicateShareID         Error = C.DASHPKC_ERR_DUPLICATE_SHARE_ID
	ErrEmptyAggregation         Error = C.DASHPKC_ERR_EMPTY_AGGREGATION
	ErrIndexOutOfRange          Error = C.DASHPKC_ERR_INDEX_OUT_OF_RANGE
	ErrIndexTooLarge            Error = C.DASHPKC_ERR_INDEX_TOO_LARGE
	ErrInsufficientCoefficients Error = C.DASHPKC_ERR_INSUFFICIENT_COEFFICIENTS
	ErrInsufficientShares       Error = C.DASHPKC_ERR_INSUFFICIENT_SHARES
	ErrInvalidCiphertextLength  Error = C.DASHPKC_ERR_INVALID_CIPHERTEXT_LENGTH
	ErrInvalidIVSeed            Error = C.DASHPKC_ERR_INVALID_IV_SEED
	ErrInvalidKeyMaterial       Error = C.DASHPKC_ERR_INVALID_KEY_MATERIAL
	ErrInvalidPlaintextLength   Error = C.DASHPKC_ERR_INVALID_PLAINTEXT_LENGTH
	ErrInvalidPublicKey         Error = C.DASHPKC_ERR_INVALID_PUBLIC_KEY
	ErrInvalidSecretKey         Error = C.DASHPKC_ERR_INVALID_SECRET_KEY
	ErrInvalidSignature         Error = C.DASHPKC_ERR_INVALID_SIGNATURE
	ErrInvalidThreshold         Error = C.DASHPKC_ERR_INVALID_THRESHOLD
	ErrInvalidTweak             Error = C.DASHPKC_ERR_INVALID_TWEAK
	ErrVerifyFailed             Error = C.DASHPKC_ERR_VERIFY_FAILED
	ErrZeroScalar               Error = C.DASHPKC_ERR_ZERO_SCALAR
	ErrDecryptFailed            Error = C.DASHPKC_ERR_DECRYPT_FAILED
	ErrEnvelopeTooLarge         Error = C.DASHPKC_ERR_ENVELOPE_TOO_LARGE
	ErrEntropyUnavailable       Error = C.DASHPKC_ERR_ENTROPY_UNAVAILABLE
	ErrSelfTestFailed           Error = C.DASHPKC_ERR_SELF_TEST_FAILED
)

var messages = map[Error]string{
	ErrFFIInvalidInput:          "FFI contract violation",
	ErrCountMismatch:            "paired input counts differ",
	ErrDuplicateMessage:         "repeated message in a distinct-message aggregate",
	ErrDuplicateShareID:         "duplicate share id in recovery set",
	ErrEmptyAggregation:         "no items provided for aggregation",
	ErrIndexOutOfRange:          "recipient index past the end of the message",
	ErrIndexTooLarge:            "recipient index above the supported maximum",
	ErrInsufficientCoefficients: "fewer than two master keys to evaluate a share",
	ErrInsufficientShares:       "not enough shares to recover",
	ErrInvalidCiphertextLength:  "ciphertext is too short or not a whole number of cipher blocks",
	ErrInvalidIVSeed:            "initialisation vector seed is all zeroes",
	ErrInvalidKeyMaterial:       "input keying material too short",
	ErrInvalidPlaintextLength:   "plaintext is empty or not a whole number of cipher blocks",
	ErrInvalidPublicKey:         "invalid public key bytes",
	ErrInvalidSecretKey:         "invalid secret key bytes",
	ErrInvalidSignature:         "invalid signature bytes",
	ErrInvalidThreshold:         "threshold is below 2, exceeds id count or no ids supplied",
	ErrInvalidTweak:             "tweak is not below the group order, or the result is the identity",
	ErrVerifyFailed:             "signature verification failed",
	ErrZeroScalar:               "input reduces to zero in the scalar field",
	ErrDecryptFailed:            "envelope does not authenticate under this key",
	ErrEnvelopeTooLarge:         "envelope encodes past its size bound",
	ErrEntropyUnavailable:       "the operating system's random source fails",
	ErrSelfTestFailed:           "the library's operations disagree with each other",
}

// Error describes the failure.
func (e Error) Error() string {
	if msg, ok := messages[e]; ok {
		return "bls: " + msg
	}
	return "bls: unknown native error"
}

// ErrInvalidSize reports input bytes of the wrong length for their type.
var ErrInvalidSize = errors.New("bls: input has the wrong size")
