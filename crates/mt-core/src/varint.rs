// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Canonical LEB128 varints (FORMAT.md §1), for other crates' framing.

use crate::Result;
use crate::codec::{Reader, put_varint};

pub fn put(out: &mut Vec<u8>, value: u64) {
    put_varint(out, value);
}

/// Decode a varint at the start of `bytes`: value and number of bytes used.
pub fn read(bytes: &[u8]) -> Result<(u64, usize)> {
    let mut reader = Reader::new(bytes);
    let value = reader.varint()?;
    Ok((value, bytes.len() - reader.remaining()))
}
