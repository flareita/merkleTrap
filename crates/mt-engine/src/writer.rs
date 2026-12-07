// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use std::sync::Mutex;

use mt_cas::{Committed, PackWriter, Store};
use mt_core::{Agg, ChildRef, DirLeaf, DirNode, Entry, EntryKind, Hash, HashAlgo, Object};

use crate::chunk::{MAX_CHUNK, SMALL_DIR, is_boundary};
use crate::{Error, Result};

/// A directory written to the store: its tree hash and totals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirRef {
    pub hash: Hash,
    pub agg: Agg,
}

/// An entry with the totals it contributes to its directory.
#[derive(Clone, Debug)]
pub struct Child {
    pub entry: Entry,
    pub agg: Agg,
}

impl Child {
    /// A non-directory entry.
    pub fn file(entry: Entry) -> Self {
        let bytes = match entry.kind {
            EntryKind::File { .. } => entry.size.unwrap_or(0),
            _ => 0,
        };
        Self {
            entry,
            agg: Agg {
                files: 1,
                dirs: 0,
                bytes,
            },
        }
    }

    /// A directory entry whose tree is `subtree`.
    pub fn dir(entry: Entry, subtree: Agg) -> Self {
        Self {
            entry,
            agg: subtree
                + Agg {
                    files: 0,
                    dirs: 1,
                    bytes: 0,
                },
        }
    }

    pub fn new(entry: Entry, subtree: Option<Agg>) -> Self {
        match entry.kind {
            EntryKind::Dir { .. } => Self::dir(entry, subtree.unwrap_or_default()),
            _ => Self::file(entry),
        }
    }
}

/// Writes trees into one new pack. Safe to share between threads: encoding
/// and hashing run in the caller's thread, only the append is serialized.
pub struct TreeWriter<'s> {
    store: &'s Store,
    algo: HashAlgo,
    pack: Mutex<PackWriter<'s>>,
}

/// Builds the prolly tree of a large directory from its entries in name
/// order, closing leaves and inner nodes as it goes (FORMAT.md §9).
///
/// An unchanged subtree of an old tree can be pushed whole with
/// [`push_item`](Self::push_item) when [`aligned_below`](Self::aligned_below)
/// holds: the result is then the same as pushing all of its entries.
pub(crate) struct Builder<'w, 's> {
    writer: &'w TreeWriter<'s>,
    entries: Vec<Entry>,
    entries_agg: Agg,
    /// `pending[j - 1]`: items waiting to be grouped into a level-`j` node.
    pending: Vec<Vec<ChildRef>>,
    /// `pushed[j - 1]`: items ever pushed at level `j`.
    pushed: Vec<u64>,
}

impl<'w, 's> Builder<'w, 's> {
    pub(crate) fn new(writer: &'w TreeWriter<'s>) -> Self {
        Self {
            writer,
            entries: Vec::new(),
            entries_agg: Agg::default(),
            pending: Vec::new(),
            pushed: Vec::new(),
        }
    }

    pub(crate) fn push_entry(&mut self, child: Child) -> Result<()> {
        let closes = self.entries.len() + 1 == MAX_CHUNK
            || is_boundary(self.writer.algo, 0, child.entry.name.as_bytes());
        self.entries_agg = self.entries_agg + child.agg;
        self.entries.push(child.entry);
        if closes {
            self.close_leaf()?;
        }
        Ok(())
    }

    /// Push a finished node of level `level - 1` as an item of level `level`.
    pub(crate) fn push_item(&mut self, level: u32, item: ChildRef) -> Result<()> {
        let j = level as usize;
        if self.pending.len() < j {
            self.pending.resize_with(j, Vec::new);
            self.pushed.resize(j, 0);
        }
        let closes = {
            let group = &mut self.pending[j - 1];
            group.push(item);
            self.pushed[j - 1] += 1;
            group.len() == MAX_CHUNK
                || (group.len() >= 2
                    && is_boundary(
                        self.writer.algo,
                        level,
                        group.last().expect("pushed").last.as_bytes(),
                    ))
        };
        if closes {
            self.close_group(level)?;
        }
        Ok(())
    }

    /// Whether nothing is pending at levels `0..=level`: a finished old node
    /// of `level` can be pushed whole.
    pub(crate) fn aligned_below(&self, level: u32) -> bool {
        self.entries.is_empty() && self.pending.iter().take(level as usize).all(Vec::is_empty)
    }

    fn close_leaf(&mut self) -> Result<()> {
        let last = self.entries.last().expect("leaf is not empty").name.clone();
        let agg = std::mem::take(&mut self.entries_agg);
        let entries = self.entries.len() as u64;
        let leaf = DirLeaf::new(agg, std::mem::take(&mut self.entries))?;
        let hash = self.writer.put(&leaf)?;
        self.push_item(
            1,
            ChildRef {
                last,
                hash,
                entries,
                agg,
            },
        )
    }

    fn close_group(&mut self, level: u32) -> Result<()> {
        let group = std::mem::take(&mut self.pending[level as usize - 1]);
        let last = group.last().expect("group is not empty").last.clone();
        let node = DirNode::new(level, group)?;
        let item = ChildRef {
            last,
            hash: self.writer.put(&node)?,
            entries: node.entries(),
            agg: node.agg(),
        };
        self.push_item(level + 1, item)
    }

    /// Close what is pending and return the root.
    pub(crate) fn finish(mut self) -> Result<DirRef> {
        if !self.entries.is_empty() {
            self.close_leaf()?;
        }
        if self.pushed.is_empty() {
            return self.writer.write_dir(Vec::new());
        }
        let mut level = 1;
        loop {
            let j = level as usize - 1;
            if self.pushed[j] == 1 && self.pending[j].len() == 1 {
                let root = self.pending[j].pop().expect("one item");
                return Ok(DirRef {
                    hash: root.hash,
                    agg: root.agg,
                });
            }
            if !self.pending[j].is_empty() {
                self.close_group(level)?;
            }
            level += 1;
        }
    }
}

impl<'s> TreeWriter<'s> {
    pub fn new(store: &'s Store) -> Result<Self> {
        Ok(Self {
            store,
            algo: store.algo(),
            pack: Mutex::new(store.writer()?),
        })
    }

    pub fn store(&self) -> &'s Store {
        self.store
    }

    pub fn algo(&self) -> HashAlgo {
        self.algo
    }

    pub fn put<T: Object>(&self, object: &T) -> Result<Hash> {
        let encoded = object.encode();
        let id = self.algo.object_id(T::TYPE, &encoded);
        self.pack
            .lock()
            .expect("pack writer lock")
            .put_encoded(id, &encoded)?;
        Ok(id)
    }

    /// Write one directory, given all of its entries in any order.
    pub fn write_dir(&self, mut children: Vec<Child>) -> Result<DirRef> {
        children.sort_unstable_by(|a, b| a.entry.name.cmp(&b.entry.name));
        if let Some(pair) = children
            .windows(2)
            .find(|pair| pair[0].entry.name == pair[1].entry.name)
        {
            return Err(Error::Duplicate(pair[0].entry.name.clone()));
        }
        if children.len() <= SMALL_DIR {
            let total = children
                .iter()
                .fold(Agg::default(), |sum, child| sum + child.agg);
            let entries = children.into_iter().map(|child| child.entry).collect();
            let hash = self.put(&DirLeaf::new(total, entries)?)?;
            return Ok(DirRef { hash, agg: total });
        }
        let mut builder = Builder::new(self);
        for child in children {
            builder.push_entry(child)?;
        }
        builder.finish()
    }

    /// Objects written so far.
    pub fn new_objects(&self) -> usize {
        self.pack.lock().expect("pack writer lock").len()
    }

    pub fn commit(self) -> Result<Committed> {
        Ok(self.pack.into_inner().expect("pack writer lock").commit()?)
    }
}
