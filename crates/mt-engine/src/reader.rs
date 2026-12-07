// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use mt_cas::Store;
use mt_core::{Agg, DirLeaf, DirNode, Entry, EntryKind, Hash, Object, ObjectType, peek_type};

use crate::{Error, Result};

/// A node of a directory tree.
pub enum Node {
    Leaf(DirLeaf),
    Inner(DirNode),
}

impl Node {
    pub fn agg(&self) -> Agg {
        match self {
            Self::Leaf(leaf) => leaf.agg(),
            Self::Inner(node) => node.agg(),
        }
    }
}

/// Reads directory trees from a store.
pub struct TreeReader<'s> {
    store: &'s Store,
}

impl<'s> TreeReader<'s> {
    pub fn new(store: &'s Store) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &'s Store {
        self.store
    }

    pub fn node(&self, hash: &Hash) -> Result<Node> {
        let bytes = self
            .store
            .get(hash)?
            .ok_or(mt_cas::Error::NotFound(*hash))?;
        match peek_type(&bytes)? {
            ObjectType::DirLeaf => Ok(Node::Leaf(DirLeaf::decode(&bytes)?)),
            ObjectType::DirNode => Ok(Node::Inner(DirNode::decode(&bytes)?)),
            other => Err(Error::Corrupt(format!(
                "{hash} is a {other:?}, not a directory node"
            ))),
        }
    }

    pub fn agg(&self, dir: &Hash) -> Result<Agg> {
        Ok(self.node(dir)?.agg())
    }

    /// Hashes of the leaves of a directory, in name order.
    pub fn leaves(&self, dir: &Hash) -> Result<Vec<Hash>> {
        let mut out = Vec::new();
        self.collect_leaves(dir, &mut out)?;
        Ok(out)
    }

    fn collect_leaves(&self, hash: &Hash, out: &mut Vec<Hash>) -> Result<()> {
        // A leaf is recognized from its header without decoding it.
        let bytes = self
            .store
            .get(hash)?
            .ok_or(mt_cas::Error::NotFound(*hash))?;
        match peek_type(&bytes)? {
            ObjectType::DirLeaf => out.push(*hash),
            ObjectType::DirNode => {
                for child in DirNode::decode(&bytes)?.children() {
                    self.collect_leaves(&child.hash, out)?;
                }
            }
            other => {
                return Err(Error::Corrupt(format!(
                    "{hash} is a {other:?}, not a directory node"
                )));
            }
        }
        Ok(())
    }

    /// All entries of a directory, in name order.
    pub fn entries(&self, dir: &Hash) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for leaf in self.leaves(dir)? {
            entries.extend(self.store.get_object::<DirLeaf>(&leaf)?.into_entries());
        }
        Ok(entries)
    }

    /// The entry named `name` in a directory: descends only the path of the
    /// prolly tree that can contain it.
    pub fn find(&self, dir: &Hash, name: &[u8]) -> Result<Option<Entry>> {
        let mut hash = *dir;
        loop {
            match self.node(&hash)? {
                Node::Leaf(leaf) => {
                    let entries = leaf.into_entries();
                    return Ok(entries
                        .binary_search_by(|entry| entry.name.as_bytes().cmp(name))
                        .ok()
                        .map(|i| entries[i].clone()));
                }
                Node::Inner(node) => {
                    let children = node.children();
                    let i = children.partition_point(|child| child.last.as_bytes() < name);
                    let Some(child) = children.get(i) else {
                        return Ok(None);
                    };
                    hash = child.hash;
                }
            }
        }
    }

    /// The entry at a `/`-separated path below the directory `root`.
    pub fn lookup(&self, root: &Hash, path: &[u8]) -> Result<Option<Entry>> {
        let mut dir = *root;
        let mut components = path
            .split(|&b| b == b'/')
            .filter(|c| !c.is_empty())
            .peekable();
        while let Some(name) = components.next() {
            let Some(entry) = self.find(&dir, name)? else {
                return Ok(None);
            };
            if components.peek().is_none() {
                return Ok(Some(entry));
            }
            match entry.kind {
                EntryKind::Dir { tree } => dir = tree,
                _ => return Ok(None),
            }
        }
        Ok(None)
    }
}
