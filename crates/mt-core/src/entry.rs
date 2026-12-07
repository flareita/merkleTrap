// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use crate::{Error, Hash, Meta, Name, Result};

/// The type of an entry and the data that goes with it (FORMAT.md §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// `content` is `None` when the policy does not hash this file.
    File {
        content: Option<Hash>,
    },
    /// `tree` is the root of the directory's own tree.
    Dir {
        tree: Hash,
    },
    Symlink {
        target: Vec<u8>,
    },
    BlockDev {
        rdev: u64,
    },
    CharDev {
        rdev: u64,
    },
    Fifo,
    Socket,
    /// The entry exists but could not be read: OS error code.
    Error {
        code: u32,
    },
}

/// One entry of a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: Name,
    pub kind: EntryKind,
    pub meta: Meta,
    /// Size in bytes; `u64::MAX` is not allowed.
    pub size: Option<u64>,
    /// Modification time in nanoseconds since the Unix epoch; `i64::MIN` is not allowed.
    pub mtime: Option<i64>,
}

pub const MAX_SYMLINK_TARGET: usize = 65_536;

impl Entry {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.size == Some(u64::MAX) {
            return Err(Error::Invalid("size u64::MAX is reserved"));
        }
        if self.mtime == Some(i64::MIN) {
            return Err(Error::Invalid("mtime i64::MIN is reserved"));
        }
        if let EntryKind::Symlink { target } = &self.kind
            && (target.is_empty() || target.len() > MAX_SYMLINK_TARGET)
        {
            return Err(Error::Invalid("symlink target must be 1..=65536 bytes"));
        }
        Ok(())
    }
}

const HASHED: u8 = 0x80;

/// The `kind` byte of a DirLeaf column, before the extra and hash columns
/// supply the rest of the entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tag {
    File { hashed: bool },
    Dir,
    Symlink,
    BlockDev,
    CharDev,
    Fifo,
    Socket,
    Error,
}

impl Tag {
    pub(crate) fn of(kind: &EntryKind) -> Self {
        match kind {
            EntryKind::File { content } => Self::File {
                hashed: content.is_some(),
            },
            EntryKind::Dir { .. } => Self::Dir,
            EntryKind::Symlink { .. } => Self::Symlink,
            EntryKind::BlockDev { .. } => Self::BlockDev,
            EntryKind::CharDev { .. } => Self::CharDev,
            EntryKind::Fifo => Self::Fifo,
            EntryKind::Socket => Self::Socket,
            EntryKind::Error { .. } => Self::Error,
        }
    }

    pub(crate) fn to_u8(self) -> u8 {
        match self {
            Self::File { hashed: false } => 0,
            Self::File { hashed: true } => HASHED,
            Self::Dir => 1,
            Self::Symlink => 2,
            Self::BlockDev => 3,
            Self::CharDev => 4,
            Self::Fifo => 5,
            Self::Socket => 6,
            Self::Error => 7,
        }
    }

    pub(crate) fn from_u8(byte: u8) -> Result<Self> {
        Ok(match byte {
            0 => Self::File { hashed: false },
            HASHED => Self::File { hashed: true },
            1 => Self::Dir,
            2 => Self::Symlink,
            3 => Self::BlockDev,
            4 => Self::CharDev,
            5 => Self::Fifo,
            6 => Self::Socket,
            7 => Self::Error,
            _ => return Err(Error::Invalid("unknown entry kind")),
        })
    }

    pub(crate) fn has_hash(self) -> bool {
        matches!(self, Self::File { hashed: true } | Self::Dir)
    }
}
