//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Sessions of public chains, replayed as an observer.

#![expect(clippy::unwrap_used, reason = "test code")]

mod common;

use dash_dev::rng::RngSeeded;
use dash_dev::{CapturedCommand, SessionCapture};
use dash_llmq::{
  DkgMessage, DkgPhase, DkgTranscript, QrBase, QrDataRequest, QrDataResponse, QrDataStatus, QrRecoveredSig, QrVvec,
};
use dash_pkc::bls::Bls12;
use dash_types::codec::BaseCodec;
use rstest::rstest;

use std::path::PathBuf;

/// Reads every payload that `command` names in full.
fn read<T: BaseCodec>(capture: &SessionCapture, command: CapturedCommand) -> Vec<T> {
  let payloads = capture.payloads(command).map(|mut payload| {
    let message = T::decode(&mut payload).unwrap();
    assert!(payload.is_empty(), "{command:?}: {} bytes left", payload.len());
    message
  });
  payloads.collect()
}

/// Checks what the quorum sent after its session against the commitment that
/// was mined, and returns the verification vectors that members hold.
fn check_kept(capture: &SessionCapture) -> Vec<QrVvec<Bls12>> {
  let mined = capture.quorum.quorums[0].commitment();
  let params = capture.quorum.llmq_type.params().unwrap();
  for sig in read::<QrRecoveredSig<Bls12>>(capture, CapturedCommand::QSigRec) {
    assert_eq!(sig.verify(mined), Ok(()));
  }
  let responses = read::<QrDataResponse<Bls12>>(capture, CapturedCommand::QData).into_iter();
  // Members may also refuse a request, or be asked for contributions alone.
  let has_vvec = |response: &QrDataResponse<Bls12>| {
    response.status() == QrDataStatus::Found && response.request().asks_for(QrDataRequest::VVEC)
  };
  responses
    .filter(has_vvec)
    .map(|response| response.open_vvec(&params, mined).unwrap())
    .collect()
}

/// Members hand out the vector of a quorum long after its session.
#[rstest]
fn kept_data_fits_the_mined_commitment(#[files("corpus/kept_*.bin")] path: PathBuf) {
  assert!(!check_kept(&common::open(&path)).is_empty(), "no member answered");
}

/// The recorded messages of a session give the commitment that was mined, and
/// the vector that members hold later.
#[rstest]
fn sessions_give_the_mined_commitment(#[files("corpus/session_*.bin")] path: PathBuf) {
  let capture: SessionCapture = common::open(&path);
  let quorum = &capture.quorum.quorums[0];
  let mined = quorum.commitment();
  let llmq_type = capture.quorum.llmq_type;
  let params = llmq_type.params().unwrap();

  let index = quorum.base.height - capture.quorum.cycles[0].base.height;
  let members = common::members(&capture.quorum).swap_remove(index as usize);
  let base = QrBase::new(llmq_type.into(), quorum.base.height, quorum.base.hash, mined.encoding());
  let mut observer = DkgTranscript::new(params, base, members).unwrap();
  let phases = [
    (DkgPhase::Contribute, CapturedCommand::QContrib),
    (DkgPhase::Complain, CapturedCommand::QComplaint),
    (DkgPhase::Justify, CapturedCommand::QJustify),
    (DkgPhase::Commit, CapturedCommand::QPCommit),
  ];
  for (phase, command) in phases {
    assert_eq!(observer.advance(), phase);
    let messages = capture
      .payloads(command)
      .map(|payload| DkgMessage::from_payload(phase, &params, payload));
    let messages: Vec<_> = messages.collect::<Result<_, _>>().unwrap();
    for receipt in observer.receive(&messages, &mut RngSeeded(1)).unwrap() {
      assert!(receipt.is_ok(), "{command:?}: {receipt:?}");
    }
  }
  observer.advance();
  assert_eq!(&observer.valid_members(), mined.valid_members());
  let formed = observer.finalize().unwrap();
  assert!(formed.contains(mined), "{formed:?}");

  let vvec = observer.quorum_vvec(mined.valid_members()).unwrap();
  for kept in check_kept(&capture) {
    assert_eq!(&kept, vvec);
  }
}
