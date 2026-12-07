// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Pack and index files (FORMAT.md §10).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use memmap2::Mmap;
use mt_core::{ContentHasher, Hash, HashAlgo, Object, varint};

use crate::error::IoContext;
use crate::fsutil::{sync_dir, write_durable};
use crate::{Error, Result, Store};

pub(crate) const PACK_MAGIC: &[u8; 8] = b"MTPACK\x00\x01";
pub(crate) const IDX_MAGIC: &[u8; 8] = b"MTIDX\x00\x00\x01";
/// Trailer: record count (u64 LE) and checksum.
const PACK_TRAILER: usize = 8 + Hash::LEN;
const IDX_HEADER: usize = 8 + Hash::LEN + 8;
const FANOUT: usize = 256 * 4;
/// Index entry: id + offset.
const IDX_ENTRY: usize = Hash::LEN + 8;

pub(crate) fn pack_name(id: &Hash) -> String {
    format!("pack-{}.pack", id.to_hex())
}

pub(crate) fn idx_name(id: &Hash) -> String {
    format!("pack-{}.idx", id.to_hex())
}

/// The id in a `pack-<hex>.pack` / `pack-<hex>.idx` file name.
pub(crate) fn parse_name(name: &str, extension: &str) -> Option<Hash> {
    name.strip_prefix("pack-")?
        .strip_suffix(extension)?
        .parse()
        .ok()
}

/// A pack and its index, both memory-mapped.
pub(crate) struct Pack {
    pub(crate) id: Hash,
    data: Mmap,
    idx: Mmap,
    count: usize,
}

fn map(path: &Path) -> Result<Mmap> {
    let file = File::open(path).at(path)?;
    // Safety: packs and indexes are never modified after they are renamed
    // into place; only a whole file is ever removed.
    unsafe { Mmap::map(&file) }.at(path)
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

impl Pack {
    pub(crate) fn open(dir: &Path, id: Hash, algo: HashAlgo) -> Result<Self> {
        let pack_path = dir.join(pack_name(&id));
        let idx_path = dir.join(idx_name(&id));
        let data = map(&pack_path)?;
        let idx = map(&idx_path)?;
        let corrupt = |what: &str| Error::Corrupt(format!("{}: {what}", idx_path.display()));

        if idx.len() < IDX_HEADER + FANOUT + Hash::LEN || &idx[..8] != IDX_MAGIC {
            return Err(corrupt("bad index header"));
        }
        if idx[8..8 + Hash::LEN] != id.0 {
            return Err(corrupt("index belongs to another pack"));
        }
        let count = u64_at(&idx, 8 + Hash::LEN);
        let expected =
            (IDX_HEADER + FANOUT + Hash::LEN) as u64 + count.saturating_mul(IDX_ENTRY as u64);
        if idx.len() as u64 != expected {
            return Err(corrupt("index size does not match its count"));
        }
        let body = idx.len() - Hash::LEN;
        if algo.content(&idx[..body]).0 != idx[body..] {
            return Err(corrupt("index checksum mismatch"));
        }
        let count = count as usize;
        if u32_at(&idx, IDX_HEADER + 255 * 4) as usize != count {
            return Err(corrupt("fanout does not match count"));
        }

        if data.len() < PACK_MAGIC.len() + PACK_TRAILER
            || &data[..8] != PACK_MAGIC
            || data[data.len() - Hash::LEN..] != id.0
        {
            return Err(Error::Corrupt(format!(
                "{}: bad pack header or trailer",
                pack_path.display()
            )));
        }
        Ok(Self {
            id,
            data,
            idx,
            count,
        })
    }

    fn id_at(&self, i: usize) -> &[u8] {
        let at = IDX_HEADER + FANOUT + i * Hash::LEN;
        &self.idx[at..at + Hash::LEN]
    }

    fn offset_at(&self, i: usize) -> u64 {
        u64_at(
            &self.idx,
            IDX_HEADER + FANOUT + self.count * Hash::LEN + i * 8,
        )
    }

    pub(crate) fn count(&self) -> usize {
        self.count
    }

    pub(crate) fn size(&self) -> u64 {
        (self.data.len() + self.idx.len()) as u64
    }

    pub(crate) fn find(&self, id: &Hash) -> Option<u64> {
        let first = usize::from(id.0[0]);
        let lo = if first == 0 {
            0
        } else {
            u32_at(&self.idx, IDX_HEADER + (first - 1) * 4) as usize
        };
        let hi = u32_at(&self.idx, IDX_HEADER + first * 4) as usize;
        if lo > hi || hi > self.count {
            return None;
        }
        let (mut lo, mut hi) = (lo, hi);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.id_at(mid).cmp(&id.0[..]) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(self.offset_at(mid)),
            }
        }
        None
    }

    /// The object bytes of the record at `offset`.
    pub(crate) fn record(&self, offset: u64) -> Result<(usize, usize)> {
        let end = self.data.len() - PACK_TRAILER;
        let corrupt = || Error::Corrupt(format!("pack {}: bad record at {offset}", self.id));
        let start = usize::try_from(offset).map_err(|_| corrupt())?;
        if start < PACK_MAGIC.len() || start >= end {
            return Err(corrupt());
        }
        let (len, used) = varint::read(&self.data[start..end]).map_err(|_| corrupt())?;
        let body = start + used;
        let len = usize::try_from(len).map_err(|_| corrupt())?;
        if len > end - body {
            return Err(corrupt());
        }
        Ok((body, body + len))
    }

    pub(crate) fn bytes(&self, range: (usize, usize)) -> &[u8] {
        &self.data[range.0..range.1]
    }
}

/// Scan the records of a pack without an index, check its checksum and
/// return `(id, offset)` of every object.
pub(crate) fn scan_pack(path: &Path, algo: HashAlgo) -> Result<(Hash, Vec<(Hash, u64)>)> {
    let data = fs::read(path).at(path)?;
    let corrupt = |what: &str| Error::Corrupt(format!("{}: {what}", path.display()));
    if data.len() < PACK_MAGIC.len() + PACK_TRAILER || &data[..8] != PACK_MAGIC {
        return Err(corrupt("bad header"));
    }
    let body = data.len() - Hash::LEN;
    let id = algo.content(&data[..body]);
    if data[body..] != id.0 {
        return Err(corrupt("checksum mismatch (incomplete pack)"));
    }
    let end = data.len() - PACK_TRAILER;
    let count = u64_at(&data, end);
    let mut entries = Vec::new();
    let mut at = PACK_MAGIC.len();
    while at < end {
        let (len, used) = varint::read(&data[at..end]).map_err(|_| corrupt("bad record length"))?;
        let start = at + used;
        let stop = usize::try_from(len)
            .ok()
            .and_then(|len| start.checked_add(len))
            .filter(|&stop| stop <= end)
            .ok_or_else(|| corrupt("record past the end"))?;
        let object = &data[start..stop];
        let object_type = mt_core::peek_type(object)?;
        entries.push((algo.object_id(object_type, object), at as u64));
        at = stop;
    }
    if entries.len() as u64 != count {
        return Err(corrupt("record count mismatch"));
    }
    Ok((id, entries))
}

/// Encode an index for `entries` of the pack `id` (FORMAT.md §10).
pub(crate) fn encode_index(id: &Hash, mut entries: Vec<(Hash, u64)>, algo: HashAlgo) -> Vec<u8> {
    entries.sort_unstable_by_key(|entry| entry.0);
    let mut out = Vec::with_capacity(IDX_HEADER + FANOUT + entries.len() * IDX_ENTRY + Hash::LEN);
    out.extend_from_slice(IDX_MAGIC);
    out.extend_from_slice(&id.0);
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    let mut fanout = [0u32; 256];
    for (hash, _) in &entries {
        fanout[usize::from(hash.0[0])] += 1;
    }
    let mut total = 0u32;
    for slot in fanout {
        total += slot;
        out.extend_from_slice(&total.to_le_bytes());
    }
    for (hash, _) in &entries {
        out.extend_from_slice(&hash.0);
    }
    for (_, offset) in &entries {
        out.extend_from_slice(&offset.to_le_bytes());
    }
    let checksum = algo.content(&out);
    out.extend_from_slice(&checksum.0);
    out
}

/// Writes new objects into one new pack. Objects already in the store, or
/// already written, are skipped. Nothing is visible until [`commit`](Self::commit).
pub struct PackWriter<'s> {
    store: &'s Store,
    dir: PathBuf,
    tmp: PathBuf,
    file: Option<BufWriter<File>>,
    checksum: ContentHasher,
    offset: u64,
    index: HashMap<Hash, u64>,
    bytes: u64,
}

/// Result of [`PackWriter::commit`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Committed {
    pub pack: Option<Hash>,
    pub objects: usize,
    pub bytes: u64,
}

impl<'s> PackWriter<'s> {
    pub(crate) fn new(store: &'s Store, dir: PathBuf) -> Self {
        let tmp = dir.join(format!(
            "pack-{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        Self {
            store,
            dir,
            tmp,
            file: None,
            checksum: store.algo().content_hasher(),
            offset: 0,
            index: HashMap::new(),
            bytes: 0,
        }
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let file = self.file.as_mut().expect("pack file is open");
        file.write_all(bytes).at(&self.tmp)?;
        self.checksum.update(bytes);
        self.offset += bytes.len() as u64;
        Ok(())
    }

    /// Store encoded bytes whose id the caller computed. Returns whether the
    /// object was new.
    pub fn put_encoded(&mut self, id: Hash, encoded: &[u8]) -> Result<bool> {
        if self.index.contains_key(&id) || self.store.contains(&id) {
            return Ok(false);
        }
        if self.file.is_none() {
            let file = File::create_new(&self.tmp).at(&self.tmp)?;
            self.file = Some(BufWriter::with_capacity(1 << 20, file));
            self.write(PACK_MAGIC)?;
        }
        let at = self.offset;
        let mut header = Vec::with_capacity(10);
        varint::put(&mut header, encoded.len() as u64);
        self.write(&header)?;
        self.write(encoded)?;
        self.index.insert(id, at);
        self.bytes += encoded.len() as u64;
        Ok(true)
    }

    pub fn put<T: Object>(&mut self, object: &T) -> Result<Hash> {
        let encoded = object.encode();
        let id = self.store.algo().object_id(T::TYPE, &encoded);
        self.put_encoded(id, &encoded)?;
        Ok(id)
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Make the new objects durable and visible:
    /// pack fsync → rename → index fsync → rename → directory fsync.
    pub fn commit(mut self) -> Result<Committed> {
        let Some(_) = self.file else {
            return Ok(Committed::default());
        };
        let count = self.index.len() as u64;
        self.write(&count.to_le_bytes())?;
        let checksum = std::mem::replace(&mut self.checksum, self.store.algo().content_hasher());
        let id = checksum.finalize();
        let mut file = self.file.take().expect("pack file is open");
        file.write_all(&id.0).at(&self.tmp)?;
        let file = file
            .into_inner()
            .map_err(|e| e.into_error())
            .at(&self.tmp)?;
        file.sync_all().at(&self.tmp)?;
        drop(file);

        let pack_path = self.dir.join(pack_name(&id));
        fs::rename(&self.tmp, &pack_path).at(&pack_path)?;
        sync_dir(&self.dir)?;

        let index = std::mem::take(&mut self.index);
        let encoded = encode_index(&id, index.into_iter().collect(), self.store.algo());
        write_durable(&self.dir.join(idx_name(&id)), &encoded)?;

        let pack = Pack::open(&self.dir, id, self.store.algo())?;
        self.store.add_pack(Arc::new(pack));
        Ok(Committed {
            pack: Some(id),
            objects: count as usize,
            bytes: self.bytes,
        })
    }
}

impl Drop for PackWriter<'_> {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}
