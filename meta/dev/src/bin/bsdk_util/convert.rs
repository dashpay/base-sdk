//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Conversion of captures between JSON and CBOR.

use crate::logging::log_msg;
use crate::Application;

use clap::ValueEnum;
use dash_dev::{Capture, QuorumCapture, SessionCapture};

use std::fs;

/// What a capture holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, ValueEnum)]
pub enum CaptureKind {
  /// Quorums of one cycle.
  Quorums,
  /// Messages of one session, with its quorum.
  Session,
}

impl CaptureKind {
  /// Reads a capture from the JSON file `input` and writes it to `output` in
  /// CBOR.
  ///
  /// # Errors
  ///
  /// Returns why the capture is refused, or why a file cannot be used.
  pub fn pack(self, app: &Application, input: &str, output: &str) -> Result<(), String> {
    convert(
      app,
      input,
      output,
      match self {
        Self::Quorums => json_to_cbor::<QuorumCapture>,
        Self::Session => json_to_cbor::<SessionCapture>,
      },
    )
  }

  /// Reads a capture from the CBOR file `input` and writes it to `output` in
  /// JSON.
  ///
  /// # Errors
  ///
  /// Returns why the capture is refused, or why a file cannot be used.
  pub fn unpack(self, app: &Application, input: &str, output: &str) -> Result<(), String> {
    convert(
      app,
      input,
      output,
      match self {
        Self::Quorums => cbor_to_json::<QuorumCapture>,
        Self::Session => cbor_to_json::<SessionCapture>,
      },
    )
  }
}

fn json_to_cbor<T: Capture>(json: &[u8]) -> Result<Vec<u8>, String> {
  T::from_json(json)?.to_cbor()
}

fn cbor_to_json<T: Capture>(cbor: &[u8]) -> Result<Vec<u8>, String> {
  T::from_cbor(cbor)?.to_json()
}

/// Writes what `with` makes of the file `input` to `output`.
fn convert(
  app: &Application,
  input: &str,
  output: &str,
  with: fn(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
  let read = fs::read(input).map_err(|e| format!("cannot read {input}: {e}"))?;
  let written = with(&read).map_err(|e| format!("{input}: {e}"))?;
  fs::write(output, &written).map_err(|e| format!("cannot write {output}: {e}"))?;
  log_msg(app, &format!("Converted {} bytes to {}", read.len(), written.len()));
  Ok(())
}
