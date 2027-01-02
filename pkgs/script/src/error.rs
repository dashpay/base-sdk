//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Error types for addressing.

use dash_types::type_id::Unencodable;

/// Errors produced when parsing an address.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum ParseAddressError {
  /// character is not in the alphabet of the encoding
  #[error("invalid character {0:#04x}")]
  InvalidChar(u8),
  /// checksum does not match the payload
  #[error("checksum does not match the payload")]
  InvalidChecksum,
  /// payload has the wrong length
  #[error("payload has the wrong length")]
  InvalidLength,
  /// version names no address type on the network
  #[error("version {0:#04x} names no address type on the network")]
  UnknownVersion(u8),
}

/// Errors produced when parsing a Platform address.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, thiserror::Error, Unencodable)]
pub enum ParsePlatformAddressError {
  /// string is not bech32m
  #[error("invalid bech32m encoding")]
  InvalidEncoding,
  /// checksum is a bech32 checksum
  #[error("checksum is bech32 rather than bech32m")]
  Bech32Checksum,
  /// prefix names another network
  #[error("prefix names another network")]
  UnknownPrefix,
  /// payload has over four or non-zero padding bits
  #[error("payload has invalid padding")]
  InvalidPadding,
  /// payload has the wrong length
  #[error("payload has the wrong length")]
  InvalidLength,
  /// type byte names no address type
  #[error("type {0:#04x} names no address type")]
  UnknownType(u8),
}
