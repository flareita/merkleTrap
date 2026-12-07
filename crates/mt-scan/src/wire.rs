// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Binary encoding of the agent protocol.

use std::io;

use mt_core::{Blob, Hash, HashAlgo, Meta, Name, Object, Stamp};

use crate::source::{Content, Known, Listed, ListedKind, Xattrs};

pub fn invalid(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("agent protocol: {what}"),
    )
}

#[derive(Default)]
pub struct Out(pub Vec<u8>);

impl Out {
    pub fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    pub fn varint(&mut self, value: u64) {
        mt_core::varint::put(&mut self.0, value);
    }

    pub fn zvarint(&mut self, value: i64) {
        self.varint(((value << 1) ^ (value >> 63)) as u64);
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        self.varint(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }

    pub fn hash(&mut self, hash: &Hash) {
        self.0.extend_from_slice(hash.as_bytes());
    }

    fn opt_u64(&mut self, value: Option<u64>) {
        match value {
            None => self.u8(0),
            Some(value) => {
                self.u8(1);
                self.varint(value);
            }
        }
    }

    fn opt_i64(&mut self, value: Option<i64>) {
        match value {
            None => self.u8(0),
            Some(value) => {
                self.u8(1);
                self.zvarint(value);
            }
        }
    }

    pub fn algo(&mut self, algo: HashAlgo) {
        self.u8(match algo {
            HashAlgo::Blake3 => 1,
            HashAlgo::Sha3_256 => 2,
        });
    }

    pub fn known(&mut self, name: &[u8], known: &Known) {
        self.bytes(name);
        self.varint(known.ino);
        self.zvarint(known.ctime);
        self.opt_u64(known.size);
        self.opt_i64(known.mtime);
    }

    pub fn listed(&mut self, listed: &Listed) {
        self.bytes(listed.name.as_bytes());
        match &listed.kind {
            ListedKind::File => self.u8(0),
            ListedKind::Dir => self.u8(1),
            ListedKind::Symlink { target } => {
                self.u8(2);
                self.bytes(target);
            }
            ListedKind::BlockDev { rdev } => {
                self.u8(3);
                self.varint(*rdev);
            }
            ListedKind::CharDev { rdev } => {
                self.u8(4);
                self.varint(*rdev);
            }
            ListedKind::Fifo => self.u8(5),
            ListedKind::Socket => self.u8(6),
            ListedKind::Error { code } => {
                self.u8(7);
                self.varint(u64::from(*code));
            }
        }
        let meta = &listed.meta;
        for field in [meta.mode, meta.uid, meta.gid, meta.flags, meta.win_attrs] {
            self.opt_u64(field.map(u64::from));
        }
        self.opt_u64(listed.size);
        self.opt_i64(listed.mtime);
        self.varint(listed.stamp.ino);
        self.opt_i64(listed.stamp.ctime);
        match &listed.xattrs {
            Xattrs::None => self.u8(0),
            Xattrs::Unchanged => self.u8(1),
            Xattrs::Set(set) => {
                self.u8(2);
                self.bytes(&Blob::Xattrs(set.clone()).encode());
            }
        }
        match &listed.content {
            Content::NotHashed => self.u8(0),
            Content::Unchanged => self.u8(1),
            Content::Hash(hash) => {
                self.u8(2);
                self.hash(hash);
            }
            Content::Error(code) => {
                self.u8(3);
                self.varint(u64::from(*code));
            }
        }
    }
}

pub struct In<'a>(pub &'a [u8]);

impl<'a> In<'a> {
    pub fn finish(&self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(invalid("trailing bytes"))
        }
    }

    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        if len > self.0.len() {
            return Err(invalid("truncated"));
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    pub fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn varint(&mut self) -> io::Result<u64> {
        let (value, used) = mt_core::varint::read(self.0).map_err(|_| invalid("varint"))?;
        self.0 = &self.0[used..];
        Ok(value)
    }

    fn u32(&mut self) -> io::Result<u32> {
        u32::try_from(self.varint()?).map_err(|_| invalid("number out of range"))
    }

    pub fn zvarint(&mut self) -> io::Result<i64> {
        let raw = self.varint()?;
        Ok((raw >> 1) as i64 ^ -((raw & 1) as i64))
    }

    pub fn bytes(&mut self) -> io::Result<&'a [u8]> {
        let len = usize::try_from(self.varint()?).map_err(|_| invalid("length"))?;
        self.take(len)
    }

    pub fn hash(&mut self) -> io::Result<Hash> {
        Ok(Hash(self.take(32)?.try_into().expect("32 bytes")))
    }

    fn opt_u64(&mut self) -> io::Result<Option<u64>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.varint()?)),
            _ => Err(invalid("option flag")),
        }
    }

    fn opt_i64(&mut self) -> io::Result<Option<i64>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.zvarint()?)),
            _ => Err(invalid("option flag")),
        }
    }

    pub fn algo(&mut self) -> io::Result<HashAlgo> {
        match self.u8()? {
            1 => Ok(HashAlgo::Blake3),
            2 => Ok(HashAlgo::Sha3_256),
            _ => Err(invalid("hash algorithm")),
        }
    }

    pub fn known(&mut self) -> io::Result<(Vec<u8>, Known)> {
        let name = self.bytes()?.to_vec();
        Ok((
            name,
            Known {
                ino: self.varint()?,
                ctime: self.zvarint()?,
                size: self.opt_u64()?,
                mtime: self.opt_i64()?,
            },
        ))
    }

    pub fn listed(&mut self) -> io::Result<Listed> {
        let name = Name::new(self.bytes()?).map_err(|_| invalid("entry name"))?;
        let kind = match self.u8()? {
            0 => ListedKind::File,
            1 => ListedKind::Dir,
            2 => ListedKind::Symlink {
                target: self.bytes()?.to_vec(),
            },
            3 => ListedKind::BlockDev {
                rdev: self.varint()?,
            },
            4 => ListedKind::CharDev {
                rdev: self.varint()?,
            },
            5 => ListedKind::Fifo,
            6 => ListedKind::Socket,
            7 => ListedKind::Error { code: self.u32()? },
            _ => return Err(invalid("entry kind")),
        };
        let mut numbers = [None; 5];
        for number in &mut numbers {
            *number = self
                .opt_u64()?
                .map(|n| u32::try_from(n).map_err(|_| invalid("metadata out of range")))
                .transpose()?;
        }
        let [mode, uid, gid, flags, win_attrs] = numbers;
        let meta = Meta {
            mode,
            uid,
            gid,
            flags,
            win_attrs,
            ..Meta::default()
        };
        let size = self.opt_u64()?;
        let mtime = self.opt_i64()?;
        let stamp = Stamp {
            ino: self.varint()?,
            ctime: self.opt_i64()?,
        };
        let xattrs = match self.u8()? {
            0 => Xattrs::None,
            1 => Xattrs::Unchanged,
            2 => match Blob::decode(self.bytes()?) {
                Ok(Blob::Xattrs(set)) => Xattrs::Set(set),
                _ => return Err(invalid("xattr set")),
            },
            _ => return Err(invalid("xattrs tag")),
        };
        let content = match self.u8()? {
            0 => Content::NotHashed,
            1 => Content::Unchanged,
            2 => Content::Hash(self.hash()?),
            3 => Content::Error(self.u32()?),
            _ => return Err(invalid("content tag")),
        };
        if mtime == Some(i64::MIN) || stamp.ctime == Some(i64::MIN) {
            return Err(invalid("reserved time"));
        }
        Ok(Listed {
            name,
            kind,
            meta,
            size,
            mtime,
            stamp,
            xattrs,
            content,
        })
    }
}
