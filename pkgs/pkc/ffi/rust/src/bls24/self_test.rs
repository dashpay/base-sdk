//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Self test of the BLS24-509 operations the library was built with.

use crate::bls24::public::PublicKey;
use crate::bls24::secret::SecretKey;
use crate::bls24::signature::Signature;
use crate::status::Status;

/// Signs and verifies with a fixed key, refuses a signature on another digest
/// and decodes what the operations encode.
///
/// # Errors
///
/// Returns `SelfTestFailed` when an operation disagrees with the others.
pub(crate) fn self_test() -> Result<(), Status> {
  let fail = |_| Status::SelfTestFailed;
  let sk = SecretKey::from_ikm(&[7; 32]).map_err(fail)?;
  let pk = sk.public_key().map_err(fail)?;
  let sig = sk.sign_digest(&[1; 32]).map_err(fail)?;
  pk.verify_digest(&[1; 32], &sig).map_err(fail)?;
  if pk.verify_digest(&[2; 32], &sig) != Err(Status::VerifyFailed) {
    return Err(Status::SelfTestFailed);
  }
  let pop = sk.prove_possession().map_err(fail)?;
  pk.verify_possession(&pop).map_err(fail)?;
  let decoded_pk = PublicKey::new(&pk.parse().map_err(fail)?);
  let decoded_sig = Signature::new(&sig.parse().map_err(fail)?);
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
