// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Content-defined chunking of large directories (FORMAT.md §9).
//!
//! These parameters are part of format v1: changing them changes every root.

use mt_core::{Domain, HashAlgo};

/// Directories with at most this many entries are a single DirLeaf.
pub const SMALL_DIR: usize = 128;
/// A key closes a chunk when the low `CHUNK_BITS` bits of its boundary hash
/// are zero: chunks of 64 entries on average.
pub const CHUNK_BITS: u32 = 6;
/// Forced split, so that no node grows without bound.
pub const MAX_CHUNK: usize = 1024;

/// Whether `key` closes a chunk at `level` (0 = leaves).
pub fn is_boundary(algo: HashAlgo, level: u32, key: &[u8]) -> bool {
    let mut input = Vec::with_capacity(4 + key.len());
    input.extend_from_slice(&level.to_le_bytes());
    input.extend_from_slice(key);
    let digest = algo.digest(Domain::ChunkBoundary, &input);
    let low = u64::from_le_bytes(digest.0[..8].try_into().expect("8 bytes"));
    low & ((1 << CHUNK_BITS) - 1) == 0
}
