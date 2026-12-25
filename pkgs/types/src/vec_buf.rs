//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

//! Growable codec buffers.

use crate::codec::{BaseCodec, DecodeError, SerBound};
use crate::prelude::*;

use bitcoin_consensus_encoding::{Decoder, DecoderStatus, Encoder, EncoderStatus};

use core::convert::Infallible;
use core::fmt;

/// Maximum serialized object size (32 MiB).
pub const MAX_SER_SIZE: usize = 0x0200_0000;

/// An encoder that wraps a pre-built byte vector.
#[derive(Clone)]
pub struct VecEncoder {
  data: Vec<u8>,
  done: bool,
}

impl VecEncoder {
  /// Creates a new encoder wrapping the given bytes.
  pub fn new(data: Vec<u8>) -> Self {
    Self { data, done: false }
  }
}

impl fmt::Debug for VecEncoder {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("VecEncoder")
      .field("len", &self.data.len())
      .field("done", &self.done)
      .finish()
  }
}

impl Encoder for VecEncoder {
  fn current_chunk(&self) -> &[u8] {
    if self.done {
      &[]
    } else {
      &self.data
    }
  }

  fn advance(&mut self) -> EncoderStatus {
    self.done = true;
    EncoderStatus::Finished
  }
}

/// A decoder that buffers all input and decodes in `end()`.
///
/// Wraps types with complex sequential decode logic (conditional fields,
/// version branching) that cannot be expressed as a composable push-decoder
/// without excessive boilerplate.
pub struct VecDecoder<T, E = Infallible> {
  buf: Vec<u8>,
  limit: usize,
  decode_fn: fn(&mut &[u8]) -> Result<T, DecodeError<E>>,
}

impl<T, E> VecDecoder<T, E> {
  /// Creates a new decoder with the given decode function and
  /// maximum buffer size.
  pub const fn new(decode_fn: fn(&mut &[u8]) -> Result<T, DecodeError<E>>, limit: usize) -> Self {
    Self {
      buf: Vec::new(),
      limit,
      decode_fn,
    }
  }
}

impl<T, E> fmt::Debug for VecDecoder<T, E> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("VecDecoder")
      .field("buf_len", &self.buf.len())
      .field("limit", &self.limit)
      .finish()
  }
}

impl<T, E> Clone for VecDecoder<T, E> {
  fn clone(&self) -> Self {
    Self {
      buf: self.buf.clone(),
      limit: self.limit,
      decode_fn: self.decode_fn,
    }
  }
}

impl<T, E> Decoder for VecDecoder<T, E> {
  type Output = T;
  type Error = DecodeError<E>;

  fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<DecoderStatus, Self::Error> {
    let remaining = self.limit.saturating_sub(self.buf.len());
    let take = bytes.len().min(remaining);
    self.buf.extend_from_slice(&bytes[..take]);
    *bytes = &bytes[take..];
    if self.buf.len() < self.limit {
      Ok(DecoderStatus::NeedsMore)
    } else {
      Ok(DecoderStatus::Ready)
    }
  }

  fn end(self) -> Result<Self::Output, Self::Error> {
    let mut cursor = &self.buf[..];
    let result = (self.decode_fn)(&mut cursor)?;
    if !cursor.is_empty() {
      return Err(DecodeError::TrailingBytes {
        remaining: cursor.len(),
      });
    }
    Ok(result)
  }

  fn read_limit(&self) -> usize {
    self.limit.saturating_sub(self.buf.len())
  }
}

impl<T: BaseCodec<E> + SerBound, E> Default for VecDecoder<T, E> {
  fn default() -> Self {
    Self::new(T::decode, T::MAX_SER_SIZE)
  }
}

#[cfg(test)]
mod tests {
  use super::{VecDecoder, VecEncoder};
  use crate::codec::{BaseCodec, DecodeError};
  use crate::ArrDecoder;

  use bitcoin_consensus_encoding::{Decoder, DecoderStatus, Encoder, EncoderStatus};
  use rstest::*;

  /// Most bytes the decoders under test buffer.
  const LIMIT: usize = 4;

  /// Feeds `input` to `dec` a byte at a time, then whatever is left at once.
  /// Returns what `dec` decodes and how much of `input` it did not take.
  fn feed<D: Decoder<Output = u16, Error = DecodeError>>(
    mut dec: D,
    input: &[u8],
  ) -> (Result<u16, DecodeError>, usize) {
    let mut taken = 0;
    for byte in input.iter().take(LIMIT) {
      assert_eq!(dec.read_limit(), LIMIT - taken);
      let status = dec.push_bytes(&mut &[*byte][..]);
      taken += 1;
      assert_eq!(matches!(status, Ok(DecoderStatus::Ready)), taken == LIMIT);
    }
    let mut rest = &input[taken..];
    assert!(dec.push_bytes(&mut rest).is_ok());
    (dec.end(), rest.len())
  }

  /// The growable decoder and the wiping one bound their input alike, and
  /// refuse bytes the value does not consume.
  #[rstest]
  #[case::whole(&[1, 0], Ok(1), 0)]
  #[case::short(&[1], Err(DecodeError::Eof { needed: 2, remaining: 1 }), 0)]
  #[case::trailing(&[1, 0, 9], Err(DecodeError::TrailingBytes { remaining: 1 }), 0)]
  #[case::past_the_limit(&[1, 0, 9, 9, 9, 9], Err(DecodeError::TrailingBytes { remaining: 2 }), 2)]
  fn decoders_bound_and_consume_alike(
    #[case] input: &[u8],
    #[case] expected: Result<u16, DecodeError>,
    #[case] left: usize,
  ) {
    assert_eq!(
      feed(VecDecoder::new(u16::decode, LIMIT), input),
      (expected.clone(), left)
    );
    assert_eq!(
      feed(ArrDecoder::<u16, LIMIT>::new(u16::decode), input),
      (expected, left)
    );
  }

  #[rstest]
  fn vec_encoder_emits_its_bytes_once() {
    let mut enc = VecEncoder::new([1, 2, 3].into());
    assert_eq!(enc.current_chunk(), [1, 2, 3]);
    assert!(matches!(enc.advance(), EncoderStatus::Finished));
    assert!(enc.current_chunk().is_empty());
  }
}
