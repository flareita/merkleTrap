// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use crate::codec::{Reader, put_varint};
use crate::{Error, Hash, Result};

/// Metadata of an entry that is often shared by many entries of a directory,
/// stored once per node in a palette (FORMAT.md §5).
///
/// Which fields are present depends on the OS and on the policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Meta {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// `chflags` (macOS) or `FS_IOC_GETFLAGS` (Linux).
    pub flags: Option<u32>,
    /// `FILE_ATTRIBUTE_*` (Windows).
    pub win_attrs: Option<u32>,
    /// Blob: macOS ACL or Windows security descriptor.
    pub acl: Option<Hash>,
    /// Blob: XattrSet (on Linux this includes POSIX ACLs, SELinux, capabilities).
    pub xattrs: Option<Hash>,
    /// Blob: StreamSet (Windows alternate data streams).
    pub streams: Option<Hash>,
}

const NUMBERS: usize = 5;
const KNOWN_FIELDS: u64 = 0xff;

impl Meta {
    fn numbers(&self) -> [Option<u32>; NUMBERS] {
        [self.mode, self.uid, self.gid, self.flags, self.win_attrs]
    }

    fn hashes(&self) -> [Option<Hash>; 3] {
        [self.acl, self.xattrs, self.streams]
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let numbers = self.numbers();
        let hashes = self.hashes();
        let present = numbers
            .iter()
            .map(Option::is_some)
            .chain(hashes.iter().map(Option::is_some));
        let fields = present
            .enumerate()
            .fold(0u64, |bits, (bit, set)| bits | (u64::from(set) << bit));
        put_varint(out, fields);
        for value in numbers.into_iter().flatten() {
            put_varint(out, u64::from(value));
        }
        for hash in hashes.into_iter().flatten() {
            out.extend_from_slice(hash.as_bytes());
        }
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let fields = reader.varint()?;
        if fields & !KNOWN_FIELDS != 0 {
            return Err(Error::Invalid("unknown metadata fields"));
        }
        let mut numbers = [None; NUMBERS];
        for (bit, slot) in numbers.iter_mut().enumerate() {
            if fields & (1 << bit) != 0 {
                *slot = Some(reader.varint32()?);
            }
        }
        let mut hashes = [None; 3];
        for (bit, slot) in hashes.iter_mut().enumerate() {
            if fields & (1 << (NUMBERS + bit)) != 0 {
                *slot = Some(reader.hash()?);
            }
        }
        let [mode, uid, gid, flags, win_attrs] = numbers;
        let [acl, xattrs, streams] = hashes;
        Ok(Self {
            mode,
            uid,
            gid,
            flags,
            win_attrs,
            acl,
            xattrs,
            streams,
        })
    }
}
