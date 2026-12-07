// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Shadow tree: stat cache of a scanned directory (FORMAT.md §11).
//!
//! Not part of the tree hash. It tells the next scan which files are
//! unchanged since the last one, so their content is not read again.

use crate::codec::{Reader, put_ovarint, put_varint, put_zvarint};
use crate::node::{put_header, read_header};
use crate::{Error, Hash, Object, ObjectType, Result};

/// What a scan saw of one entry besides its tree data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamp {
    /// Inode number, 0 when unknown.
    pub ino: u64,
    /// Status change time in nanoseconds since the Unix epoch, `i64::MIN` is not allowed.
    pub ctime: Option<i64>,
}

/// Stamps of every entry of one directory, in name order, and the shadows
/// of its subdirectories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowLeaf {
    dir: Hash,
    stamps: Vec<Stamp>,
    children: Vec<Hash>,
}

impl ShadowLeaf {
    /// `dir`: tree hash of the directory described. `stamps`: one per entry.
    /// `children`: one per directory entry, in entry order.
    pub fn new(dir: Hash, stamps: Vec<Stamp>, children: Vec<Hash>) -> Result<Self> {
        if children.len() > stamps.len() {
            return Err(Error::Invalid("more subdirectories than entries"));
        }
        if stamps.iter().any(|stamp| stamp.ctime == Some(i64::MIN)) {
            return Err(Error::Invalid("ctime i64::MIN is reserved"));
        }
        Ok(Self {
            dir,
            stamps,
            children,
        })
    }

    pub fn dir(&self) -> &Hash {
        &self.dir
    }

    pub fn stamps(&self) -> &[Stamp] {
        &self.stamps
    }

    pub fn children(&self) -> &[Hash] {
        &self.children
    }
}

impl Object for ShadowLeaf {
    const TYPE: ObjectType = ObjectType::ShadowLeaf;

    fn encode_into(&self, out: &mut Vec<u8>) {
        put_header(out, Self::TYPE);
        out.extend_from_slice(self.dir.as_bytes());
        put_varint(out, self.stamps.len() as u64);
        if !self.stamps.is_empty() {
            let base = self.stamps.iter().filter_map(|stamp| stamp.ctime).min();
            match base {
                None => out.push(0),
                Some(base) => {
                    out.push(1);
                    put_zvarint(out, base);
                }
            }
            let mut previous = 0u64;
            for stamp in &self.stamps {
                put_zvarint(out, stamp.ino.wrapping_sub(previous) as i64);
                previous = stamp.ino;
            }
            for stamp in &self.stamps {
                let delta = stamp
                    .ctime
                    .map(|ctime| ctime.wrapping_sub(base.expect("base exists")) as u64);
                put_ovarint(out, delta);
            }
        }
        put_varint(out, self.children.len() as u64);
        for child in &self.children {
            out.extend_from_slice(child.as_bytes());
        }
    }

    fn decode(encoded: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(encoded);
        read_header(&mut reader, Self::TYPE)?;
        let dir = reader.hash()?;
        // Each entry takes at least one byte in each of the two columns.
        let count = reader.count(usize::MAX, 2)?;
        let mut stamps = vec![Stamp::default(); count];
        if count > 0 {
            let base = match reader.u8()? {
                0 => None,
                1 => match reader.zvarint()? {
                    i64::MIN => return Err(Error::Invalid("ctime i64::MIN is reserved")),
                    base => Some(base),
                },
                _ => return Err(Error::Invalid("bad ctime base flag")),
            };
            let mut previous = 0u64;
            for stamp in &mut stamps {
                stamp.ino = previous.wrapping_add(reader.zvarint()? as u64);
                previous = stamp.ino;
            }
            let mut min_delta: Option<u64> = None;
            for stamp in &mut stamps {
                stamp.ctime = match (base, reader.ovarint()?) {
                    (_, None) => None,
                    (None, Some(_)) => return Err(Error::Invalid("ctime without a base")),
                    (Some(base), Some(delta)) => {
                        min_delta = Some(min_delta.map_or(delta, |min| min.min(delta)));
                        let ctime = i128::from(base) + i128::from(delta);
                        Some(
                            i64::try_from(ctime)
                                .map_err(|_| Error::Invalid("ctime out of range"))?,
                        )
                    }
                };
            }
            if base.is_some() && min_delta != Some(0) {
                return Err(Error::NonCanonical("ctime base is not the minimum"));
            }
        }
        let children = reader.count(count, 32)?;
        let children = (0..children)
            .map(|_| reader.hash())
            .collect::<Result<Vec<_>>>()?;
        reader.finish()?;
        Self::new(dir, stamps, children)
    }
}
