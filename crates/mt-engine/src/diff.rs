// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use std::collections::HashSet;
use std::mem::discriminant;

use mt_cas::Store;
use mt_core::{DirLeaf, Entry, EntryKind, Hash};

use crate::{Result, TreeReader};

/// One difference between two trees. Paths are `/`-separated, relative to
/// the compared directories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Added {
        path: Vec<u8>,
        entry: Entry,
    },
    Removed {
        path: Vec<u8>,
        entry: Entry,
    },
    /// Same name and type; content, metadata or both differ.
    Modified {
        path: Vec<u8>,
        old: Box<Entry>,
        new: Box<Entry>,
    },
}

impl Change {
    pub fn path(&self) -> &[u8] {
        match self {
            Self::Added { path, .. } | Self::Removed { path, .. } | Self::Modified { path, .. } => {
                path
            }
        }
    }
}

/// Report every change from the tree `old` to the tree `new`, in path order.
///
/// Subtrees, and chunks of large directories, with equal hashes are skipped
/// without being read, so the cost follows the number of changes.
/// A directory whose only difference is its content is not reported itself;
/// its changed descendants are. Added and removed directories are expanded.
pub fn diff(store: &Store, old: &Hash, new: &Hash, report: &mut dyn FnMut(Change)) -> Result<()> {
    Differ {
        reader: TreeReader::new(store),
        report,
    }
    .dir(&[], old, new)
}

struct Differ<'a, 's> {
    reader: TreeReader<'s>,
    report: &'a mut dyn FnMut(Change),
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = Vec::with_capacity(prefix.len() + 1 + name.len());
    path.extend_from_slice(prefix);
    if !prefix.is_empty() {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    path
}

impl Differ<'_, '_> {
    /// Entries of the leaves of `dir` that are not leaves of the other side.
    fn changed_entries(&self, leaves: &[Hash], other: &HashSet<Hash>) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for leaf in leaves.iter().filter(|leaf| !other.contains(leaf)) {
            entries.extend(
                self.reader
                    .store()
                    .get_object::<DirLeaf>(leaf)?
                    .into_entries(),
            );
        }
        Ok(entries)
    }

    fn dir(&mut self, prefix: &[u8], old: &Hash, new: &Hash) -> Result<()> {
        if old == new {
            return Ok(());
        }
        let old_leaves = self.reader.leaves(old)?;
        let new_leaves = self.reader.leaves(new)?;
        let old_set: HashSet<Hash> = old_leaves.iter().copied().collect();
        let new_set: HashSet<Hash> = new_leaves.iter().copied().collect();
        let old_entries = self.changed_entries(&old_leaves, &new_set)?;
        let new_entries = self.changed_entries(&new_leaves, &old_set)?;

        let mut old_iter = old_entries.into_iter().peekable();
        let mut new_iter = new_entries.into_iter().peekable();
        loop {
            let order = match (old_iter.peek(), new_iter.peek()) {
                (None, None) => break,
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(a), Some(b)) => a.name.cmp(&b.name),
            };
            match order {
                std::cmp::Ordering::Less => {
                    let entry = old_iter.next().expect("peeked");
                    self.removed(prefix, entry)?;
                }
                std::cmp::Ordering::Greater => {
                    let entry = new_iter.next().expect("peeked");
                    self.added(prefix, entry)?;
                }
                std::cmp::Ordering::Equal => {
                    let old = old_iter.next().expect("peeked");
                    let new = new_iter.next().expect("peeked");
                    self.entry(prefix, old, new)?;
                }
            }
        }
        Ok(())
    }

    fn entry(&mut self, prefix: &[u8], old: Entry, new: Entry) -> Result<()> {
        if old == new {
            return Ok(());
        }
        if discriminant(&old.kind) != discriminant(&new.kind) {
            self.removed(prefix, old)?;
            return self.added(prefix, new);
        }
        let path = join(prefix, old.name.as_bytes());
        if let (EntryKind::Dir { tree: old_tree }, EntryKind::Dir { tree: new_tree }) =
            (&old.kind, &new.kind)
        {
            let (old_tree, new_tree) = (*old_tree, *new_tree);
            let same_except_tree =
                old.meta == new.meta && old.mtime == new.mtime && old.size == new.size;
            if !same_except_tree {
                (self.report)(Change::Modified {
                    path: path.clone(),
                    old: Box::new(old),
                    new: Box::new(new),
                });
            }
            return self.dir(&path, &old_tree, &new_tree);
        }
        (self.report)(Change::Modified {
            path,
            old: Box::new(old),
            new: Box::new(new),
        });
        Ok(())
    }

    fn added(&mut self, prefix: &[u8], entry: Entry) -> Result<()> {
        let path = join(prefix, entry.name.as_bytes());
        let subtree = match entry.kind {
            EntryKind::Dir { tree } => Some(tree),
            _ => None,
        };
        (self.report)(Change::Added {
            path: path.clone(),
            entry,
        });
        if let Some(tree) = subtree {
            for child in self.reader.entries(&tree)? {
                self.added(&path, child)?;
            }
        }
        Ok(())
    }

    fn removed(&mut self, prefix: &[u8], entry: Entry) -> Result<()> {
        let path = join(prefix, entry.name.as_bytes());
        let subtree = match entry.kind {
            EntryKind::Dir { tree } => Some(tree),
            _ => None,
        };
        (self.report)(Change::Removed {
            path: path.clone(),
            entry,
        });
        if let Some(tree) = subtree {
            for child in self.reader.entries(&tree)? {
                self.removed(&path, child)?;
            }
        }
        Ok(())
    }
}
