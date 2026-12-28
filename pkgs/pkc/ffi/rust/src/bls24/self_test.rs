//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Self test of the BLS24-509 operations the library was built with.

use crate::status::Status;

use dash_pkc::bls::BlsError;
use dash_pkc::bls24::{Bls24PublicKey, Bls24SecretKey, Bls24Signature};

/// Signs and verifies with a fixed key, refuses a signature on another digest
/// and decodes what the operations encode.
///
/// # Errors
///
/// Returns `SelfTestFailed` when an operation disagrees with the others.
pub(crate) fn self_test() -> Result<(), Status> {
  let fail = |_: BlsError| Status::SelfTestFailed;
  let sk = Bls24SecretKey::from_ikm(&[7; 32]).map_err(fail)?;
  let pk = sk.public_key();
  let sig = sk.sign_digest(&[1; 32]);
  pk.verify_digest(&[1; 32], &sig).map_err(fail)?;
  if pk.verify_digest(&[2; 32], &sig) != Err(BlsError::VerifyFailed) {
    return Err(Status::SelfTestFailed);
  }
  pk.verify_possession(&sk.prove_possession()).map_err(fail)?;
  let decoded_pk = Bls24PublicKey::from_bytes(&pk.to_bytes()).map_err(fail)?;
  let decoded_sig = Bls24Signature::from_bytes(&sig.to_bytes()).map_err(fail)?;
  if decoded_pk != pk || decoded_sig != sig {
    return Err(Status::SelfTestFailed);
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_operations_of_the_host_agree() {
    assert_eq!(self_test(), Ok(()));
  }
}
