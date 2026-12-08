// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Filesystem scanner.
//!
//! A [`Source`] lists directories: [`LocalSource`] reads this host,
//! [`RemoteSource`] talks to `merkletrap agent` on another host over ssh.
//! The scan builds trees from the listings. With a [`Base`] (the tree and
//! shadow of the previous scan) it is incremental:
//! * the source is told what the previous scan saw of every entry whose
//!   ctime is old enough to be trusted, and reports the files whose inode,
//!   ctime, size and mtime did not change as unchanged, without reading them;
//! * extended attributes are read again only if the inode or ctime changed;
//! * a directory whose entries are all unchanged keeps its tree hash, and a
//!   changed one is updated from its edits, reusing the unchanged parts of
//!   its tree.
//!
//! Every entry is still listed and stat-ed: without a change journal there
//! is no other way to see what changed.

mod local;
mod remote;
mod source;
mod wire;

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use mt_core::{Blob, Entry, EntryKind, Hash, Name, ShadowLeaf, Stamp};
use mt_engine::{Child, DirRef, TreeReader, TreeWriter, apply_dir};
use rayon::prelude::*;

pub use local::{LocalSource, Options};
pub use remote::{AGENT_PROTOCOL, AgentSelf, RemoteSource, Request, refuse_agent, serve_agent};
pub use source::{Content, Hints, Known, Listed, ListedKind, Source, Xattrs};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: io::Error },
    #[error("{} is not a directory", .0.display())]
    NotADirectory(PathBuf),
    #[error(transparent)]
    Engine(#[from] mt_engine::Error),
    #[error(transparent)]
    Store(#[from] mt_cas::Error),
    #[error(transparent)]
    Format(#[from] mt_core::Error),
    /// The source broke the rules: a remote agent that misbehaves, or a bug.
    #[error("source: {0}")]
    Source(String),
    #[error("agent: {0}")]
    Agent(String),
    /// The agent ended before the scan began: its command (ssh) exited
    /// with `exit`, if it did. ssh and the agent tell why on stderr.
    #[error("agent: {reason}")]
    AgentStart { reason: String, exit: Option<i32> },
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// The previous scan of the same directory.
#[derive(Clone, Copy, Debug)]
pub struct Base {
    pub tree: Hash,
    pub shadow: Hash,
    /// When the previous scan started, nanoseconds since the Unix epoch.
    pub started: i64,
}

#[derive(Debug, Default)]
pub struct Stats {
    pub entries: AtomicU64,
    pub hashed_files: AtomicU64,
    pub hashed_bytes: AtomicU64,
    /// Files whose content hash was taken from the previous scan.
    pub reused_files: AtomicU64,
    /// Directories whose tree did not change.
    pub unchanged_dirs: AtomicU64,
    /// Entries recorded as errors (unreadable, vanished).
    pub errors: AtomicU64,
}

pub struct Output {
    pub tree: DirRef,
    /// Root of the shadow tree, the base of the next scan.
    pub shadow: Hash,
    /// When this scan started, by the clock of the scanned host.
    pub started: i64,
    pub stats: Arc<Stats>,
}

/// A ctime within this margin before the previous scan started may hide a
/// change made in the same clock tick (or on a filesystem with coarse times).
const SETTLE_NANOS: i64 = 2_000_000_000;

pub(crate) fn now_nanos() -> i64 {
    match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_nanos()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

/// Scan the tree of `source`, starting from `base` if given. Objects go to
/// `writer`; nothing is visible in the store until the writer is committed.
pub fn scan(source: &dyn Source, writer: &TreeWriter<'_>, base: Option<&Base>) -> Result<Output> {
    scan_counting(source, writer, base, Arc::default())
}

/// [`scan`], counting in `stats`, which another thread can read meanwhile
/// to show progress.
pub fn scan_counting(
    source: &dyn Source,
    writer: &TreeWriter<'_>,
    base: Option<&Base>,
    stats: Arc<Stats>,
) -> Result<Output> {
    let scan = Scan {
        source,
        writer,
        reader: TreeReader::new(writer.store()),
        settled_before: base.map(|base| base.started.saturating_sub(SETTLE_NANOS)),
        stats,
    };
    let old = base.map(|base| OldDir {
        tree: base.tree,
        shadow: Some(base.shadow),
    });
    let (tree, shadow) = scan.dir(b"", old)?.map_err(|source| Error::Io {
        path: PathBuf::from("/"),
        source,
    })?;
    Ok(Output {
        tree,
        shadow,
        started: source.started(),
        stats: scan.stats,
    })
}

/// Scan a directory of this host.
pub fn scan_path(
    root: &std::path::Path,
    options: Options,
    writer: &TreeWriter<'_>,
    base: Option<&Base>,
) -> Result<Output> {
    let source = LocalSource::new(root, options, writer.algo())?;
    scan(&source, writer, base)
}

/// What the previous scan knew of every entry below `base`, by directory
/// path relative to the root, for a source that needs it all up front.
pub fn hints(writer: &TreeWriter<'_>, base: &Base) -> Result<Vec<(Vec<u8>, Hints)>> {
    let scan = Scan {
        source: &NoSource,
        writer,
        reader: TreeReader::new(writer.store()),
        settled_before: Some(base.started.saturating_sub(SETTLE_NANOS)),
        stats: Arc::default(),
    };
    let root = OldDir {
        tree: base.tree,
        shadow: Some(base.shadow),
    };
    scan.collect_hints(Vec::new(), root)
}

struct NoSource;

impl Source for NoSource {
    fn started(&self) -> i64 {
        0
    }

    fn list(&self, _: &[u8], _: &Hints) -> Result<io::Result<Vec<Listed>>> {
        Err(Error::Source("no source".into()))
    }
}

fn join(dir: &[u8], name: &Name) -> Vec<u8> {
    let mut path = dir.to_vec();
    if !path.is_empty() {
        path.push(b'/');
    }
    path.extend_from_slice(name.as_bytes());
    path
}

struct Scan<'a, 'w, 's> {
    source: &'a dyn Source,
    writer: &'w TreeWriter<'s>,
    reader: TreeReader<'s>,
    /// Stamps with a ctime before this are trusted.
    settled_before: Option<i64>,
    stats: Arc<Stats>,
}

/// A directory as the previous scan saw it.
#[derive(Clone, Copy)]
struct OldDir {
    tree: Hash,
    shadow: Option<Hash>,
}

/// An entry as the previous scan saw it.
struct OldEntry {
    entry: Entry,
    stamp: Option<Stamp>,
    /// Shadow of the subdirectory, for a directory entry.
    shadow: Option<Hash>,
}

/// A scanned entry.
struct Scanned {
    child: Child,
    stamp: Stamp,
    shadow: Option<Hash>,
}

type OldShadow = Option<(Hash, ShadowLeaf)>;

impl Scan<'_, '_, '_> {
    /// Outer error: the store failed. Inner: the directory cannot be listed.
    fn dir(&self, path: &[u8], old: Option<OldDir>) -> Result<io::Result<(DirRef, Hash)>> {
        let (olds, old_shadow) = match old {
            Some(old) => self.old_entries(old)?,
            None => (Vec::new(), None),
        };
        let hints = self.hints(&olds);
        let listing = match self.source.list(path, &hints)? {
            Ok(listing) => listing,
            Err(error) => return Ok(Err(error)),
        };
        let mut scanned = listing
            .into_par_iter()
            .map(|listed| {
                let old = olds
                    .binary_search_by(|old| old.entry.name.cmp(&listed.name))
                    .ok()
                    .map(|i| &olds[i]);
                self.child(path, listed, old)
            })
            .collect::<Result<Vec<Scanned>>>()?;
        scanned.sort_unstable_by(|a, b| a.child.entry.name.cmp(&b.child.entry.name));
        if scanned
            .windows(2)
            .any(|pair| pair[0].child.entry.name == pair[1].child.entry.name)
        {
            return Err(Error::Source("duplicate name in a listing".into()));
        }

        let mut stamps = Vec::with_capacity(scanned.len());
        let mut sub_shadows = Vec::new();
        let mut children = Vec::with_capacity(scanned.len());
        for item in scanned {
            stamps.push(item.stamp);
            sub_shadows.extend(item.shadow);
            children.push(item.child);
        }

        let tree = match old {
            None => self.writer.write_dir(children)?,
            Some(old) => {
                let edits = edits(&olds, &children);
                if edits.is_empty() {
                    self.stats.unchanged_dirs.fetch_add(1, Ordering::Relaxed);
                    DirRef {
                        hash: old.tree,
                        agg: children
                            .iter()
                            .fold(Default::default(), |agg, child| agg + child.agg),
                    }
                } else {
                    apply_dir(self.writer, &old.tree, edits)?
                }
            }
        };

        let shadow = ShadowLeaf::new(tree.hash, stamps, sub_shadows)?;
        let shadow = match old_shadow {
            Some((hash, old)) if old == shadow => hash,
            _ => self.writer.put(&shadow)?,
        };
        Ok(Ok((tree, shadow)))
    }

    /// The entries of the old tree with what the old shadow recorded of
    /// them. A shadow that does not match the tree is ignored.
    fn old_entries(&self, old: OldDir) -> Result<(Vec<OldEntry>, OldShadow)> {
        let entries = self.reader.entries(&old.tree)?;
        let dirs = entries
            .iter()
            .filter(|entry| matches!(entry.kind, EntryKind::Dir { .. }))
            .count();
        let shadow = old.shadow.and_then(|hash| {
            let shadow = self.writer.store().get_object::<ShadowLeaf>(&hash).ok()?;
            let matches = *shadow.dir() == old.tree
                && shadow.stamps().len() == entries.len()
                && shadow.children().len() == dirs;
            matches.then_some((hash, shadow))
        });
        let Some((_, leaf)) = &shadow else {
            let olds = entries
                .into_iter()
                .map(|entry| OldEntry {
                    entry,
                    stamp: None,
                    shadow: None,
                })
                .collect();
            return Ok((olds, None));
        };
        let mut sub_shadows = leaf.children().iter();
        let olds = entries
            .into_iter()
            .zip(leaf.stamps())
            .map(|(entry, stamp)| {
                let shadow = match entry.kind {
                    EntryKind::Dir { .. } => sub_shadows.next().copied(),
                    _ => None,
                };
                OldEntry {
                    entry,
                    stamp: Some(*stamp),
                    shadow,
                }
            })
            .collect();
        Ok((olds, shadow))
    }

    /// Hints of `old` and every directory below it, in parallel.
    fn collect_hints(&self, path: Vec<u8>, old: OldDir) -> Result<Vec<(Vec<u8>, Hints)>> {
        let (olds, _) = self.old_entries(old)?;
        let hints = self.hints(&olds);
        let below = olds
            .par_iter()
            .filter_map(|old| match (&old.entry.kind, old.shadow) {
                (EntryKind::Dir { tree }, Some(shadow)) => Some((
                    join(&path, &old.entry.name),
                    OldDir {
                        tree: *tree,
                        shadow: Some(shadow),
                    },
                )),
                _ => None,
            })
            .map(|(path, old)| self.collect_hints(path, old))
            .collect::<Result<Vec<_>>>()?;
        let mut out: Vec<(Vec<u8>, Hints)> = below.into_iter().flatten().collect();
        if !hints.is_empty() {
            out.push((path, hints));
        }
        Ok(out)
    }

    /// The old stamp of an entry, if it is old enough to be trusted.
    fn settled(&self, old: &OldEntry) -> Option<(u64, i64)> {
        let stamp = old.stamp?;
        let ctime = stamp.ctime?;
        (ctime < self.settled_before?).then_some((stamp.ino, ctime))
    }

    fn hints(&self, olds: &[OldEntry]) -> Hints {
        let mut hints = HashMap::new();
        for old in olds {
            let Some((ino, ctime)) = self.settled(old) else {
                continue;
            };
            let file = matches!(old.entry.kind, EntryKind::File { content: Some(_) });
            hints.insert(
                old.entry.name.as_bytes().to_vec(),
                Known {
                    ino,
                    ctime,
                    size: old.entry.size.filter(|_| file),
                    mtime: old.entry.mtime.filter(|_| file),
                },
            );
        }
        hints
    }

    /// The hint given for `old`, which a source answer of "unchanged" must match.
    fn known(&self, old: Option<&OldEntry>) -> Option<Known> {
        let old = old?;
        let hints = self.hints(std::slice::from_ref(old));
        hints.into_values().next()
    }

    fn child(&self, dir: &[u8], listed: Listed, old: Option<&OldEntry>) -> Result<Scanned> {
        self.stats.entries.fetch_add(1, Ordering::Relaxed);
        let stamp = listed.stamp;
        let known = self.known(old);
        let mut entry = Entry {
            name: listed.name,
            kind: EntryKind::Fifo,
            meta: listed.meta,
            size: None,
            mtime: listed.mtime,
        };
        entry.meta.xattrs = match listed.xattrs {
            Xattrs::None => None,
            Xattrs::Set(set) => Some(self.writer.put(&Blob::Xattrs(set))?),
            Xattrs::Unchanged => match (known, old) {
                (Some(known), Some(old)) if known.same_stamp(stamp) => old.entry.meta.xattrs,
                _ => {
                    return Err(Error::Source(format!(
                        "{}: xattrs reported unchanged without a matching stamp",
                        entry.name
                    )));
                }
            },
        };
        let scanned = |child| {
            Ok(Scanned {
                child,
                stamp,
                shadow: None,
            })
        };
        entry.kind = match listed.kind {
            ListedKind::Error { code } => {
                return scanned(self.error(entry, code));
            }
            ListedKind::Dir => {
                let old_dir = old.and_then(|old| match old.entry.kind {
                    EntryKind::Dir { tree } => Some(OldDir {
                        tree,
                        shadow: old.shadow,
                    }),
                    _ => None,
                });
                return match self.dir(&join(dir, &entry.name), old_dir)? {
                    Ok((tree, shadow)) => {
                        entry.kind = EntryKind::Dir { tree: tree.hash };
                        Ok(Scanned {
                            child: Child::dir(entry, tree.agg),
                            stamp,
                            shadow: Some(shadow),
                        })
                    }
                    Err(error) => scanned(self.error(entry, local::os_code(&error))),
                };
            }
            ListedKind::File => {
                let size = listed
                    .size
                    .filter(|size| *size != u64::MAX)
                    .ok_or_else(|| Error::Source(format!("{}: file without size", entry.name)))?;
                entry.size = Some(size);
                let content = match listed.content {
                    Content::NotHashed => None,
                    Content::Hash(hash) => {
                        self.stats.hashed_files.fetch_add(1, Ordering::Relaxed);
                        self.stats.hashed_bytes.fetch_add(size, Ordering::Relaxed);
                        Some(hash)
                    }
                    Content::Error(code) => {
                        entry.size = None;
                        return scanned(self.error(entry, code));
                    }
                    Content::Unchanged => match (known, old.map(|old| &old.entry.kind)) {
                        (
                            Some(known),
                            Some(EntryKind::File {
                                content: Some(hash),
                            }),
                        ) if known.same_file(stamp, size, entry.mtime) => {
                            self.stats.reused_files.fetch_add(1, Ordering::Relaxed);
                            Some(*hash)
                        }
                        _ => {
                            return Err(Error::Source(format!(
                                "{}: content reported unchanged without a matching stamp",
                                entry.name
                            )));
                        }
                    },
                };
                EntryKind::File { content }
            }
            ListedKind::Symlink { target } => EntryKind::Symlink { target },
            ListedKind::BlockDev { rdev } => EntryKind::BlockDev { rdev },
            ListedKind::CharDev { rdev } => EntryKind::CharDev { rdev },
            ListedKind::Fifo => EntryKind::Fifo,
            ListedKind::Socket => EntryKind::Socket,
        };
        if !matches!(entry.kind, EntryKind::File { .. })
            && !matches!(listed.content, Content::NotHashed)
        {
            return Err(Error::Source(format!(
                "{}: content for a non-file",
                entry.name
            )));
        }
        scanned(Child::file(entry))
    }

    fn error(&self, entry: Entry, code: u32) -> Child {
        self.stats.errors.fetch_add(1, Ordering::Relaxed);
        Child::file(Entry {
            kind: EntryKind::Error { code },
            size: None,
            mtime: None,
            ..entry
        })
    }
}

/// The edits that turn the old entries into the new children (both sorted).
fn edits(olds: &[OldEntry], children: &[Child]) -> Vec<(Name, Option<Child>)> {
    let mut edits = Vec::new();
    let mut olds = olds.iter().peekable();
    for child in children {
        while let Some(old) = olds.next_if(|old| old.entry.name < child.entry.name) {
            edits.push((old.entry.name.clone(), None));
        }
        match olds.next_if(|old| old.entry.name == child.entry.name) {
            Some(old) if old.entry == child.entry => {}
            _ => edits.push((child.entry.name.clone(), Some(child.clone()))),
        }
    }
    edits.extend(olds.map(|old| (old.entry.name.clone(), None)));
    edits
}
