// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Core types of merkletrap: hashes, hashing domains and the canonical binary
//! encoding of the objects stored in the CAS.
//!
//! The byte-level format is specified in `FORMAT.md` at the repository root.
//! Every object has exactly one valid encoding: decoders reject anything else,
//! so `encode(decode(bytes)) == bytes` whenever decoding succeeds.

mod blob;
mod codec;
mod entry;
mod error;
mod hash;
mod meta;
mod name;
mod node;
mod record;
mod shadow;
pub mod varint;

pub use blob::{
    Blob, MAX_INLINE_XATTR, MAX_XATTR_NAME, RawBytes, Stream, StreamSet, Xattr, XattrSet,
    XattrValue,
};
pub use entry::{Entry, EntryKind};
pub use error::{Error, Result};
pub use hash::{ContentHasher, Domain, Hash, HashAlgo};
pub use meta::Meta;
pub use name::Name;
pub use node::{Agg, ChildRef, DirLeaf, DirNode, FORMAT_VERSION, Object, ObjectType, peek_type};
pub use record::{AgentId, MAX_AGENT_VERSION, RootRecord, ScanMode, ScanOptions};
pub use shadow::{ShadowLeaf, Stamp};
