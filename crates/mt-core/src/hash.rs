// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use core::fmt;
use core::str::FromStr;

use sha3::Digest as _;

use crate::{Error, ObjectType};

/// A 256-bit hash: the identity of an object or the digest of file content.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub const LEN: usize = 32;

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push(DIGITS[usize::from(byte >> 4)] as char);
            out.push(DIGITS[usize::from(byte & 0xf)] as char);
        }
        out
    }

    /// Parse 64 hex digits (either case).
    pub fn from_hex(text: &str) -> Option<Self> {
        let text = text.as_bytes();
        if text.len() != 64 {
            return None;
        }
        let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        let mut out = [0u8; 32];
        for (i, pair) in text.as_chunks::<2>().0.iter().enumerate() {
            out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Some(Self(out))
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({})", self.to_hex())
    }
}

impl FromStr for Hash {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::from_hex(text).ok_or(Error::Invalid("hash must be 64 hex digits"))
    }
}

/// Hashing domains: every kind of structured object is hashed in its own
/// domain, so bytes of one kind can never be taken for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Domain {
    DirLeaf,
    DirNode,
    Blob,
    ChunkBoundary,
    ShadowLeaf,
    ShadowNode,
    RootRecord,
    ChangeSet,
    Policy,
}

impl Domain {
    pub const fn context(self) -> &'static str {
        match self {
            Self::DirLeaf => "merkletrap v1 dir-leaf",
            Self::DirNode => "merkletrap v1 dir-node",
            Self::Blob => "merkletrap v1 blob",
            Self::ChunkBoundary => "merkletrap v1 chunk-boundary",
            Self::ShadowLeaf => "merkletrap v1 shadow-leaf",
            Self::ShadowNode => "merkletrap v1 shadow-node",
            Self::RootRecord => "merkletrap v1 root-record",
            Self::ChangeSet => "merkletrap v1 changeset",
            Self::Policy => "merkletrap v1 policy",
        }
    }
}

/// The hash function of a store. Fixed when the store is created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HashAlgo {
    #[default]
    Blake3,
    Sha3_256,
}

impl HashAlgo {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Sha3_256 => "sha3-256",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "blake3" => Some(Self::Blake3),
            "sha3-256" => Some(Self::Sha3_256),
            _ => None,
        }
    }

    /// Domain-separated hash of structured data.
    pub fn digest(self, domain: Domain, data: &[u8]) -> Hash {
        let context = domain.context();
        match self {
            Self::Blake3 => Hash(blake3::derive_key(context, data)),
            Self::Sha3_256 => {
                let mut hasher = sha3::Sha3_256::new();
                hasher.update([context.len() as u8]);
                hasher.update(context.as_bytes());
                hasher.update(data);
                Hash(hasher.finalize().into())
            }
        }
    }

    /// Identity of an encoded object.
    pub fn object_id(self, object_type: ObjectType, encoded: &[u8]) -> Hash {
        self.digest(object_type.domain(), encoded)
    }

    /// Plain hash of file content (no domain: comparable with `b3sum`/`sha3sum`).
    pub fn content(self, data: &[u8]) -> Hash {
        let mut hasher = self.content_hasher();
        hasher.update(data);
        hasher.finalize()
    }

    pub fn content_hasher(self) -> ContentHasher {
        ContentHasher(match self {
            Self::Blake3 => Inner::Blake3(Box::new(blake3::Hasher::new())),
            Self::Sha3_256 => Inner::Sha3(Box::new(sha3::Sha3_256::new())),
        })
    }
}

/// Incremental hasher for file content.
pub struct ContentHasher(Inner);

enum Inner {
    Blake3(Box<blake3::Hasher>),
    Sha3(Box<sha3::Sha3_256>),
}

impl ContentHasher {
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            Inner::Blake3(hasher) => {
                hasher.update(data);
            }
            Inner::Sha3(hasher) => hasher.update(data),
        }
    }

    pub fn finalize(self) -> Hash {
        match self.0 {
            Inner::Blake3(hasher) => Hash(*hasher.finalize().as_bytes()),
            Inner::Sha3(hasher) => Hash((*hasher).finalize().into()),
        }
    }
}
