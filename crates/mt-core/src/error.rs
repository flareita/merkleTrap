// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use crate::ObjectType;

/// Errors from decoding an object or building an invalid one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("unexpected end of data")]
    Truncated,
    #[error("{0} trailing bytes after the object")]
    TrailingBytes(usize),
    #[error("unknown object type 0x{0:02x}")]
    UnknownType(u8),
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u8),
    #[error("expected a {expected:?} object, found {found:?}")]
    WrongType {
        expected: ObjectType,
        found: ObjectType,
    },
    /// Well-formed data in a form the encoder never produces.
    #[error("non-canonical encoding: {0}")]
    NonCanonical(&'static str),
    /// Data that violates a rule of the format.
    #[error("invalid object: {0}")]
    Invalid(&'static str),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;
