// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Tree nodes (FORMAT.md §3, §4, §6, §7).

use std::collections::{HashMap, HashSet};

use crate::codec::{Reader, put_names, put_ovarint, put_varint, put_zvarint};
use crate::entry::{MAX_SYMLINK_TARGET, Tag};
use crate::{Domain, Entry, EntryKind, Error, Hash, HashAlgo, Meta, Name, Result};

pub const FORMAT_VERSION: u8 = 1;

/// Type byte at the start of every object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectType {
    DirLeaf = 0x01,
    DirNode = 0x02,
    Blob = 0x03,
    ShadowLeaf = 0x10,
    RootRecord = 0x20,
}

impl ObjectType {
    pub fn from_u8(byte: u8) -> Result<Self> {
        match byte {
            0x01 => Ok(Self::DirLeaf),
            0x02 => Ok(Self::DirNode),
            0x03 => Ok(Self::Blob),
            0x10 => Ok(Self::ShadowLeaf),
            0x20 => Ok(Self::RootRecord),
            other => Err(Error::UnknownType(other)),
        }
    }

    pub const fn domain(self) -> Domain {
        match self {
            Self::DirLeaf => Domain::DirLeaf,
            Self::DirNode => Domain::DirNode,
            Self::Blob => Domain::Blob,
            Self::ShadowLeaf => Domain::ShadowLeaf,
            Self::RootRecord => Domain::RootRecord,
        }
    }
}

/// The type of an encoded object, from its header.
pub fn peek_type(encoded: &[u8]) -> Result<ObjectType> {
    let mut reader = Reader::new(encoded);
    let object_type = ObjectType::from_u8(reader.u8()?)?;
    match reader.u8()? {
        FORMAT_VERSION => Ok(object_type),
        other => Err(Error::UnsupportedVersion(other)),
    }
}

/// An object with a canonical encoding.
pub trait Object: Sized {
    const TYPE: ObjectType;

    fn encode_into(&self, out: &mut Vec<u8>);

    fn decode(encoded: &[u8]) -> Result<Self>;

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn id(&self, algo: HashAlgo) -> Hash {
        algo.object_id(Self::TYPE, &self.encode())
    }
}

pub(crate) fn put_header(out: &mut Vec<u8>, object_type: ObjectType) {
    out.push(object_type as u8);
    out.push(FORMAT_VERSION);
}

pub(crate) fn read_header(reader: &mut Reader<'_>, expected: ObjectType) -> Result<()> {
    let found = ObjectType::from_u8(reader.u8()?)?;
    if found != expected {
        return Err(Error::WrongType { expected, found });
    }
    match reader.u8()? {
        FORMAT_VERSION => Ok(()),
        other => Err(Error::UnsupportedVersion(other)),
    }
}

/// Totals of the subtree a node represents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Agg {
    /// Entries that are not directories.
    pub files: u64,
    pub dirs: u64,
    /// Sum of the sizes of regular files.
    pub bytes: u64,
}

impl core::ops::Add for Agg {
    type Output = Self;

    /// Saturating: totals never wrap.
    fn add(self, other: Self) -> Self {
        Self {
            files: self.files.saturating_add(other.files),
            dirs: self.dirs.saturating_add(other.dirs),
            bytes: self.bytes.saturating_add(other.bytes),
        }
    }
}

impl Agg {
    fn encode(&self, out: &mut Vec<u8>) {
        put_varint(out, self.files);
        put_varint(out, self.dirs);
        put_varint(out, self.bytes);
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            files: reader.varint()?,
            dirs: reader.varint()?,
            bytes: reader.varint()?,
        })
    }
}

/// Upper bound on entries/children per node accepted by the decoder.
pub const MAX_NODE_ENTRIES: usize = 65_536;

/// The entries of a directory, or of one chunk of a large directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirLeaf {
    agg: Agg,
    entries: Vec<Entry>,
}

impl DirLeaf {
    /// Entries must be strictly sorted by name. An empty leaf has a zero `agg`.
    pub fn new(agg: Agg, entries: Vec<Entry>) -> Result<Self> {
        if entries.len() > MAX_NODE_ENTRIES {
            return Err(Error::Invalid("too many entries"));
        }
        if entries.is_empty() && agg != Agg::default() {
            return Err(Error::Invalid("empty leaf with non-zero totals"));
        }
        if entries.windows(2).any(|pair| pair[0].name >= pair[1].name) {
            return Err(Error::Invalid("entries are not strictly sorted by name"));
        }
        entries.iter().try_for_each(Entry::validate)?;
        Ok(Self { agg, entries })
    }

    pub fn agg(&self) -> Agg {
        self.agg
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn into_entries(self) -> Vec<Entry> {
        self.entries
    }
}

/// Smallest possible encoding of one entry across the columns:
/// kind, palette index, shared prefix, suffix length + 1 byte, size, mtime.
const MIN_ENTRY_BYTES: usize = 7;

impl Object for DirLeaf {
    const TYPE: ObjectType = ObjectType::DirLeaf;

    fn encode_into(&self, out: &mut Vec<u8>) {
        put_header(out, Self::TYPE);
        self.agg.encode(out);
        put_varint(out, self.entries.len() as u64);
        if self.entries.is_empty() {
            return;
        }

        // Palette in order of first use.
        let mut palette: Vec<&Meta> = Vec::new();
        let mut positions: HashMap<&Meta, u64> = HashMap::new();
        let indexes: Vec<u64> = self
            .entries
            .iter()
            .map(|entry| {
                *positions.entry(&entry.meta).or_insert_with(|| {
                    palette.push(&entry.meta);
                    palette.len() as u64 - 1
                })
            })
            .collect();
        put_varint(out, palette.len() as u64);
        for meta in &palette {
            meta.encode(out);
        }

        let base = self.entries.iter().filter_map(|entry| entry.mtime).min();
        match base {
            None => out.push(0),
            Some(base) => {
                out.push(1);
                put_zvarint(out, base);
            }
        }

        out.extend(
            self.entries
                .iter()
                .map(|entry| Tag::of(&entry.kind).to_u8()),
        );
        for index in indexes {
            put_varint(out, index);
        }
        put_names(out, self.entries.iter().map(|entry| entry.name.as_bytes()));
        for entry in &self.entries {
            put_ovarint(out, entry.size);
        }
        for entry in &self.entries {
            // The difference is in 0..u64::MAX because mtime > i64::MIN.
            let delta = entry
                .mtime
                .map(|mtime| mtime.wrapping_sub(base.expect("base exists")) as u64);
            put_ovarint(out, delta);
        }
        for entry in &self.entries {
            match &entry.kind {
                EntryKind::Symlink { target } => {
                    put_varint(out, target.len() as u64);
                    out.extend_from_slice(target);
                }
                EntryKind::BlockDev { rdev } | EntryKind::CharDev { rdev } => {
                    put_varint(out, *rdev)
                }
                EntryKind::Error { code } => put_varint(out, u64::from(*code)),
                _ => {}
            }
        }
        for entry in &self.entries {
            match &entry.kind {
                EntryKind::File {
                    content: Some(hash),
                }
                | EntryKind::Dir { tree: hash } => {
                    out.extend_from_slice(hash.as_bytes());
                }
                _ => {}
            }
        }
    }

    fn decode(encoded: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(encoded);
        read_header(&mut reader, Self::TYPE)?;
        let agg = Agg::decode(&mut reader)?;
        let count = reader.count(MAX_NODE_ENTRIES, MIN_ENTRY_BYTES)?;
        if count == 0 {
            reader.finish()?;
            return Self::new(agg, Vec::new());
        }

        let palette_len = reader.count(count, 1)?;
        if palette_len == 0 {
            return Err(Error::Invalid("empty metadata palette"));
        }
        let palette = (0..palette_len)
            .map(|_| Meta::decode(&mut reader))
            .collect::<Result<Vec<_>>>()?;
        let mut seen = HashSet::with_capacity(palette_len);
        if !palette.iter().all(|meta| seen.insert(meta)) {
            return Err(Error::NonCanonical("duplicate metadata in palette"));
        }

        let base = match reader.u8()? {
            0 => None,
            1 => match reader.zvarint()? {
                i64::MIN => return Err(Error::Invalid("mtime i64::MIN is reserved")),
                base => Some(base),
            },
            _ => return Err(Error::Invalid("bad mtime base flag")),
        };

        let tags = reader
            .take(count)?
            .iter()
            .map(|&byte| Tag::from_u8(byte))
            .collect::<Result<Vec<_>>>()?;

        let mut next_new = 0usize;
        let mut metas = Vec::with_capacity(count);
        for _ in 0..count {
            let index = reader.varint()?;
            if index >= palette_len as u64 {
                return Err(Error::Invalid("palette index out of range"));
            }
            let index = index as usize;
            if index == next_new {
                next_new += 1;
            } else if index > next_new {
                return Err(Error::NonCanonical("palette is not in order of first use"));
            }
            metas.push(index);
        }
        if next_new != palette_len {
            return Err(Error::NonCanonical("unused metadata in palette"));
        }

        let names = reader.names(count, Name::MAX_LEN)?;
        let sizes = (0..count)
            .map(|_| reader.ovarint())
            .collect::<Result<Vec<_>>>()?;

        let mut mtimes = Vec::with_capacity(count);
        let mut min_delta: Option<u64> = None;
        for _ in 0..count {
            let mtime = match (base, reader.ovarint()?) {
                (_, None) => None,
                (None, Some(_)) => return Err(Error::Invalid("mtime without a base")),
                (Some(base), Some(delta)) => {
                    min_delta = Some(min_delta.map_or(delta, |min| min.min(delta)));
                    let mtime = i128::from(base) + i128::from(delta);
                    Some(i64::try_from(mtime).map_err(|_| Error::Invalid("mtime out of range"))?)
                }
            };
            mtimes.push(mtime);
        }
        if base.is_some() && min_delta != Some(0) {
            return Err(Error::NonCanonical("mtime base is not the minimum"));
        }

        enum Extra<'a> {
            None,
            Target(&'a [u8]),
            Number(u64),
        }
        let mut extras = Vec::with_capacity(count);
        for tag in &tags {
            extras.push(match tag {
                Tag::Symlink => {
                    let target = reader.len_bytes(MAX_SYMLINK_TARGET)?;
                    if target.is_empty() {
                        return Err(Error::Invalid("empty symlink target"));
                    }
                    Extra::Target(target)
                }
                Tag::BlockDev | Tag::CharDev => Extra::Number(reader.varint()?),
                Tag::Error => Extra::Number(u64::from(reader.varint32()?)),
                _ => Extra::None,
            });
        }
        let mut hashes = Vec::with_capacity(count);
        for tag in &tags {
            hashes.push(if tag.has_hash() {
                Some(reader.hash()?)
            } else {
                None
            });
        }
        reader.finish()?;

        let mut entries = Vec::with_capacity(count);
        let columns = names.into_iter().zip(tags).zip(extras).zip(hashes);
        for (i, (((name, tag), extra), hash)) in columns.enumerate() {
            let kind = match (tag, extra) {
                (Tag::File { .. }, _) => EntryKind::File { content: hash },
                (Tag::Dir, _) => EntryKind::Dir {
                    tree: hash.expect("directories have a hash"),
                },
                (Tag::Symlink, Extra::Target(target)) => EntryKind::Symlink {
                    target: target.to_vec(),
                },
                (Tag::BlockDev, Extra::Number(rdev)) => EntryKind::BlockDev { rdev },
                (Tag::CharDev, Extra::Number(rdev)) => EntryKind::CharDev { rdev },
                (Tag::Fifo, _) => EntryKind::Fifo,
                (Tag::Socket, _) => EntryKind::Socket,
                (Tag::Error, Extra::Number(code)) => EntryKind::Error { code: code as u32 },
                _ => unreachable!("extras follow the tags"),
            };
            entries.push(Entry {
                name: Name::new(name)?,
                kind,
                meta: palette[metas[i]].clone(),
                size: sizes[i],
                mtime: mtimes[i],
            });
        }
        Self::new(agg, entries)
    }
}

/// A child of an inner node: largest name below it, hash, number of
/// directory entries below it and recursive totals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildRef {
    pub last: Name,
    pub hash: Hash,
    /// Entries of this directory held by the child (not recursive), ≥ 1.
    pub entries: u64,
    pub agg: Agg,
}

/// Inner node of the prolly tree of a large directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirNode {
    level: u32,
    children: Vec<ChildRef>,
}

impl DirNode {
    /// `level` ≥ 1, at least one child, keys strictly increasing.
    pub fn new(level: u32, children: Vec<ChildRef>) -> Result<Self> {
        if level == 0 {
            return Err(Error::Invalid("inner node at level 0"));
        }
        if children.is_empty() {
            return Err(Error::Invalid("inner node without children"));
        }
        if children.len() > MAX_NODE_ENTRIES {
            return Err(Error::Invalid("too many children"));
        }
        if children.windows(2).any(|pair| pair[0].last >= pair[1].last) {
            return Err(Error::Invalid("child keys are not strictly increasing"));
        }
        if children.iter().any(|child| child.entries == 0) {
            return Err(Error::Invalid("child without entries"));
        }
        Ok(Self { level, children })
    }

    /// Totals of the whole subtree: the sum of the children's.
    pub fn agg(&self) -> Agg {
        self.children
            .iter()
            .fold(Agg::default(), |sum, child| sum + child.agg)
    }

    /// Entries of the directory below this node: the sum of the children's.
    pub fn entries(&self) -> u64 {
        self.children
            .iter()
            .fold(0u64, |sum, child| sum.saturating_add(child.entries))
    }

    pub fn level(&self) -> u32 {
        self.level
    }

    pub fn children(&self) -> &[ChildRef] {
        &self.children
    }

    pub fn into_children(self) -> Vec<ChildRef> {
        self.children
    }
}

impl Object for DirNode {
    const TYPE: ObjectType = ObjectType::DirNode;

    fn encode_into(&self, out: &mut Vec<u8>) {
        put_header(out, Self::TYPE);
        put_varint(out, u64::from(self.level));
        put_varint(out, self.children.len() as u64);
        put_names(out, self.children.iter().map(|child| child.last.as_bytes()));
        for child in &self.children {
            put_varint(out, child.entries);
        }
        for child in &self.children {
            child.agg.encode(out);
        }
        for child in &self.children {
            out.extend_from_slice(child.hash.as_bytes());
        }
    }

    fn decode(encoded: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(encoded);
        read_header(&mut reader, Self::TYPE)?;
        let level = reader.varint32()?;
        let count = reader.count(MAX_NODE_ENTRIES, 6 + Hash::LEN)?;
        let names = reader.names(count, Name::MAX_LEN)?;
        let entries = (0..count)
            .map(|_| reader.varint())
            .collect::<Result<Vec<_>>>()?;
        let aggs = (0..count)
            .map(|_| Agg::decode(&mut reader))
            .collect::<Result<Vec<_>>>()?;
        let mut children = Vec::with_capacity(count);
        for ((name, entries), agg) in names.into_iter().zip(entries).zip(aggs) {
            children.push(ChildRef {
                last: Name::new(name)?,
                hash: reader.hash()?,
                entries,
                agg,
            });
        }
        reader.finish()?;
        Self::new(level, children)
    }
}
