// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! What a scan reads: directory listings from a [`Source`].

use std::collections::HashMap;
use std::io;

use mt_core::{Hash, Meta, Name, Stamp, XattrSet};

/// What the previous scan knew of an entry, given to the source so that it
/// can skip reading what did not change. Only entries whose stamp is old
/// enough to be trusted get a `Known`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    pub ino: u64,
    pub ctime: i64,
    /// For a regular file with a content hash: its size and mtime.
    pub size: Option<u64>,
    pub mtime: Option<i64>,
}

impl Known {
    /// Same inode and ctime: metadata beyond stat, such as xattrs, did not change.
    pub fn same_stamp(&self, stamp: Stamp) -> bool {
        self.ino == stamp.ino && Some(self.ctime) == stamp.ctime
    }

    /// The content of a regular file did not change either.
    pub fn same_file(&self, stamp: Stamp, size: u64, mtime: Option<i64>) -> bool {
        self.same_stamp(stamp) && self.size == Some(size) && self.mtime == mtime
    }
}

/// Known entries of one directory, by name.
pub type Hints = HashMap<Vec<u8>, Known>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListedKind {
    File,
    Dir,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Xattrs {
    None,
    /// Same as in the previous scan (the source saw the same stamp).
    Unchanged,
    Set(XattrSet),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// Not a regular file, or content not recorded.
    NotHashed,
    /// Same as in the previous scan (same stamp, size and mtime).
    Unchanged,
    Hash(Hash),
    /// The file could not be read: OS error code.
    Error(u32),
}

/// One entry of a directory listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub name: Name,
    pub kind: ListedKind,
    /// Without `xattrs`, which come in [`Listed::xattrs`].
    pub meta: Meta,
    pub size: Option<u64>,
    pub mtime: Option<i64>,
    pub stamp: Stamp,
    pub xattrs: Xattrs,
    pub content: Content,
}

/// Where a scan reads directories from: the local filesystem or an agent.
pub trait Source: Sync {
    /// When the scan started, by the clock of the scanned host, nanoseconds
    /// since the Unix epoch. Stamps are compared with it.
    fn started(&self) -> i64;

    /// The entries of a directory, by `/`-separated path relative to the
    /// root (empty for the root itself). Excluded entries and other
    /// filesystems are left out. Inner error: the directory cannot be
    /// listed, it is recorded as unreadable. Outer error: the scan cannot go
    /// on (connection lost).
    fn list(&self, dir: &[u8], hints: &Hints) -> crate::Result<io::Result<Vec<Listed>>>;
}
