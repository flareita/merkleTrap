// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Incremental copy-on-write update of a tree.
//!
//! A [`ChangeSet`] lists entries to put or delete, by path. [`apply`] starts
//! from the previous root and rewrites only what the changes touch:
//! - only the directories on the paths of the changes are visited;
//! - in a large directory, only the nodes on the paths to the changed names
//!   (and the right edge of the tree) are read; the rest of the prolly tree
//!   is reused by hash, a whole subtree at a time, wherever the new cut lines
//!   up with the old one at every level below.
//!
//! The result is identical to a complete rebuild of the new state.

use std::collections::BTreeMap;

use mt_core::{DirLeaf, DirNode, Entry, EntryKind, Hash, Name};
use rayon::prelude::*;

use crate::chunk::SMALL_DIR;
use crate::writer::Builder;
use crate::{Child, DirRef, Error, Node, Result, TreeReader, TreeWriter};

/// A change at one path.
#[derive(Clone, Debug)]
pub enum Op {
    /// Insert or replace an entry. For a directory this sets its own
    /// metadata: its content is kept if the path already was a directory
    /// (empty otherwise), then the changes below it apply. The `tree` in
    /// `EntryKind::Dir` is ignored.
    Put(Entry),
    /// Insert or replace a directory with a complete tree already written
    /// (from [`TreeWriter::write_dir`]). No changes may be listed below it.
    Tree(Entry, DirRef),
    /// Remove the entry and everything below it. Removing a missing entry
    /// does nothing. No changes may be listed below it.
    Delete,
}

#[derive(Clone, Debug, Default)]
struct OpNode {
    op: Option<Op>,
    children: BTreeMap<Name, OpNode>,
}

/// Changes to apply to a tree, by `/`-separated path relative to its root.
/// A later change to the same path replaces the earlier one.
#[derive(Clone, Debug, Default)]
pub struct ChangeSet {
    root: BTreeMap<Name, OpNode>,
    len: usize,
}

fn split(path: &[u8]) -> Result<Vec<Name>> {
    let names = path
        .split(|&b| b == b'/')
        .filter(|part| !part.is_empty())
        .map(Name::new)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::InvalidPath(String::from_utf8_lossy(path).into_owned()))?;
    if names.is_empty() {
        return Err(Error::InvalidPath(
            String::from_utf8_lossy(path).into_owned(),
        ));
    }
    Ok(names)
}

impl ChangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of changes.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn set(&mut self, path: &[u8], op: Op) -> Result<()> {
        let names = split(path)?;
        let (last, parents) = names.split_last().expect("at least one name");
        if let Op::Put(entry) | Op::Tree(entry, _) = &op
            && entry.name != *last
        {
            return Err(Error::InvalidPath(format!(
                "{}: entry is named {}",
                String::from_utf8_lossy(path),
                entry.name
            )));
        }
        let mut level = &mut self.root;
        for name in parents {
            level = &mut level.entry(name.clone()).or_default().children;
        }
        let node = level.entry(last.clone()).or_default();
        if node.op.is_none() {
            self.len += 1;
        }
        node.op = Some(op);
        Ok(())
    }

    pub fn put(&mut self, path: &[u8], entry: Entry) -> Result<()> {
        self.set(path, Op::Put(entry))
    }

    pub fn put_tree(&mut self, path: &[u8], entry: Entry, tree: DirRef) -> Result<()> {
        if !matches!(entry.kind, EntryKind::Dir { .. }) {
            return Err(Error::InvalidPath(format!(
                "{}: a tree needs a directory entry",
                String::from_utf8_lossy(path)
            )));
        }
        self.set(path, Op::Tree(entry, tree))
    }

    pub fn delete(&mut self, path: &[u8]) -> Result<()> {
        self.set(path, Op::Delete)
    }
}

/// Apply `changes` to the tree `base`; new nodes go to `writer`.
pub fn apply(writer: &TreeWriter<'_>, base: &Hash, changes: &ChangeSet) -> Result<DirRef> {
    let updater = Updater {
        writer,
        reader: TreeReader::new(writer.store()),
    };
    if changes.is_empty() {
        return Ok(DirRef {
            hash: *base,
            agg: updater.reader.agg(base)?,
        });
    }
    updater.dir("", Some(*base), &changes.root)
}

/// Apply edits to the entries of one directory, `base`, without looking at
/// its subdirectories: each edit names an entry and gives its new state
/// (`None` deletes it). Edits must be sorted by name, without duplicates.
/// Unchanged parts of the prolly tree are reused as in [`apply`].
pub fn apply_dir(
    writer: &TreeWriter<'_>,
    base: &Hash,
    edits: Vec<(Name, Option<Child>)>,
) -> Result<DirRef> {
    if edits.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return Err(Error::InvalidPath("edits are not sorted by name".into()));
    }
    if let Some((name, _)) = edits.iter().find(|(name, child)| {
        child
            .as_ref()
            .is_some_and(|child| child.entry.name != *name)
    }) {
        return Err(Error::InvalidPath(format!(
            "{name}: entry has another name"
        )));
    }
    let updater = Updater {
        writer,
        reader: TreeReader::new(writer.store()),
    };
    if edits.is_empty() {
        return Ok(DirRef {
            hash: *base,
            agg: updater.reader.agg(base)?,
        });
    }
    updater.apply_edits(base, edits)
}

struct Updater<'w, 's> {
    writer: &'w TreeWriter<'s>,
    reader: TreeReader<'s>,
}

fn join(prefix: &str, name: &Name) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

impl Updater<'_, '_> {
    /// The new tree of a directory: `base` (None for a new, empty directory)
    /// with the changes of `ops` applied.
    fn dir(&self, path: &str, base: Option<Hash>, ops: &BTreeMap<Name, OpNode>) -> Result<DirRef> {
        let edits = ops
            .par_iter()
            .map(|(name, node)| Ok((name.clone(), self.edit(path, base, name, node)?)))
            .collect::<Result<Vec<(Name, Option<Child>)>>>()?;
        match base {
            None => self
                .writer
                .write_dir(edits.into_iter().filter_map(|(_, child)| child).collect()),
            Some(base) => self.apply_edits(&base, edits),
        }
    }

    /// The new state of one entry of a directory.
    fn edit(
        &self,
        prefix: &str,
        base: Option<Hash>,
        name: &Name,
        node: &OpNode,
    ) -> Result<Option<Child>> {
        let path = join(prefix, name);
        let old = || -> Result<Option<Entry>> {
            match base {
                Some(dir) => self.reader.find(&dir, name.as_bytes()),
                None => Ok(None),
            }
        };
        let old_tree = |entry: Option<Entry>| match entry.map(|e| e.kind) {
            Some(EntryKind::Dir { tree }) => Some(tree),
            _ => None,
        };
        // Only a directory can have changes below it.
        let is_dir_put = matches!(
            &node.op,
            Some(Op::Put(Entry {
                kind: EntryKind::Dir { .. },
                ..
            }))
        );
        if node.op.is_some() && !is_dir_put && !node.children.is_empty() {
            return Err(Error::Conflict(path));
        }
        match &node.op {
            Some(Op::Delete) => Ok(None),
            Some(Op::Tree(entry, tree)) => {
                let mut entry = entry.clone();
                entry.kind = EntryKind::Dir { tree: tree.hash };
                Ok(Some(Child::dir(entry, tree.agg)))
            }
            Some(Op::Put(entry)) => {
                let mut entry = entry.clone();
                if !matches!(entry.kind, EntryKind::Dir { .. }) {
                    return Ok(Some(Child::file(entry)));
                }
                let base_tree = old_tree(old()?);
                let tree = if node.children.is_empty() {
                    match base_tree {
                        Some(tree) => DirRef {
                            hash: tree,
                            agg: self.reader.agg(&tree)?,
                        },
                        None => self.writer.write_dir(Vec::new())?,
                    }
                } else {
                    self.dir(&path, base_tree, &node.children)?
                };
                entry.kind = EntryKind::Dir { tree: tree.hash };
                Ok(Some(Child::dir(entry, tree.agg)))
            }
            None => {
                let Some(mut entry) = old()? else {
                    return Err(Error::MissingParent(path));
                };
                let EntryKind::Dir { tree } = entry.kind else {
                    return Err(Error::MissingParent(path));
                };
                let tree = self.dir(&path, Some(tree), &node.children)?;
                entry.kind = EntryKind::Dir { tree: tree.hash };
                Ok(Some(Child::dir(entry, tree.agg)))
            }
        }
    }

    /// An unchanged entry, with the totals it contributes.
    fn keep(&self, entry: Entry) -> Result<Child> {
        Ok(match entry.kind {
            EntryKind::Dir { tree } => {
                let agg = self.reader.agg(&tree)?;
                Child::dir(entry, agg)
            }
            _ => Child::file(entry),
        })
    }

    /// Merge sorted entries with sorted edits.
    fn merge(&self, entries: Vec<Entry>, edits: Vec<(Name, Option<Child>)>) -> Result<Vec<Child>> {
        let mut out = Vec::with_capacity(entries.len() + edits.len());
        let mut entries = entries.into_iter().peekable();
        for (name, edit) in edits {
            while let Some(entry) = entries.next_if(|entry| entry.name < name) {
                out.push(self.keep(entry)?);
            }
            entries.next_if(|entry| entry.name == name);
            out.extend(edit);
        }
        for entry in entries {
            out.push(self.keep(entry)?);
        }
        Ok(out)
    }

    fn apply_edits(&self, base: &Hash, edits: Vec<(Name, Option<Child>)>) -> Result<DirRef> {
        let root = match self.reader.node(base)? {
            // A single leaf: at most MAX_CHUNK entries, rebuilt whole.
            Node::Leaf(leaf) => {
                let children = self.merge(leaf.into_entries(), edits)?;
                return self.writer.write_dir(children);
            }
            Node::Inner(root) => root,
        };
        // If the directory may shrink to SMALL_DIR entries or less, its shape
        // changes completely: rebuild it (it has few entries left then).
        let deletes = edits.iter().filter(|(_, edit)| edit.is_none()).count() as u64;
        if root.entries().saturating_sub(deletes) <= SMALL_DIR as u64 {
            let entries = self.reader.entries(base)?;
            return self.writer.write_dir(self.merge(entries, edits)?);
        }
        let mut builder = Builder::new(self.writer);
        self.visit(&mut builder, root, &edits)?;
        builder.finish()
    }

    /// Feed the builder with the children of an old node, applying `edits`
    /// (the edits in this node's key range).
    ///
    /// An old child with no edits is pushed whole when the builder is aligned
    /// below its level: from the same start, the same items give the same
    /// node. Every old node except the last of each level was closed by a
    /// boundary or by `MAX_CHUNK`, so it closes the same way again. The last
    /// node of a level was closed by the end of the data; it is reused only
    /// if nothing follows it, and nothing can: edits after the last key fall
    /// in its range, so it is not reused when there are any.
    fn visit(
        &self,
        builder: &mut Builder<'_, '_>,
        node: DirNode,
        edits: &[(Name, Option<Child>)],
    ) -> Result<()> {
        let level = node.level();
        let children = node.into_children();
        let count = children.len();
        let mut rest = edits;
        for (i, child) in children.into_iter().enumerate() {
            let last_child = i + 1 == count;
            let split = if last_child {
                rest.len()
            } else {
                rest.partition_point(|(name, _)| *name <= child.last)
            };
            let (mine, others) = rest.split_at(split);
            rest = others;

            if mine.is_empty() && builder.aligned_below(level - 1) {
                builder.push_item(level, child)?;
                continue;
            }
            if level == 1 {
                let entries = self
                    .writer
                    .store()
                    .get_object::<DirLeaf>(&child.hash)?
                    .into_entries();
                for merged in self.merge(entries, mine.to_vec())? {
                    builder.push_entry(merged)?;
                }
            } else {
                let inner: DirNode = self.writer.store().get_object(&child.hash)?;
                if inner.level() + 1 != level {
                    return Err(Error::Corrupt(format!(
                        "{} has an unexpected level",
                        child.hash
                    )));
                }
                self.visit(builder, inner, mine)?;
            }
        }
        Ok(())
    }
}
