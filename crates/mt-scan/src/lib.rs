//! Filesystem scanner.
//!
//! Portable `std::fs` backend. With a [`Base`] (the tree and shadow of the
//! previous scan) the scan is incremental:
//! * a regular file is hashed again only if its inode, ctime, size or mtime
//!   changed, or if its ctime was too close to the previous scan to be
//!   trusted;
//! * extended attributes are read again only if the inode or ctime changed;
//! * a directory whose entries are all unchanged keeps its tree hash, and a
//!   changed one is updated from its edits, reusing the unchanged parts of
//!   its tree.
//!
//! Every entry is still listed and stat-ed: without a change journal there
//! is no other way to see what changed.

use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use mt_core::{Blob, Entry, EntryKind, Hash, HashAlgo, Meta, Name, ShadowLeaf, Stamp, XattrSet};
use mt_engine::{Child, DirRef, TreeReader, TreeWriter, apply_dir};
use rayon::prelude::*;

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
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

#[derive(Clone, Debug)]
pub struct Options {
    /// Hash the content of regular files.
    pub hash_content: bool,
    /// Record extended attributes (on Linux also POSIX ACLs and capabilities).
    pub xattrs: bool,
    /// Do not descend into other filesystems (mount points are left out).
    pub one_file_system: bool,
    /// Paths left out, with everything below them.
    pub exclude: Vec<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            hash_content: true,
            xattrs: true,
            one_file_system: true,
            exclude: Vec::new(),
        }
    }
}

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
    /// When this scan started, nanoseconds since the Unix epoch.
    pub started: i64,
    pub stats: Stats,
}

/// A ctime within this margin before the previous scan started may hide a
/// change made in the same clock tick (or on a filesystem with coarse times).
const SETTLE_NANOS: i64 = 2_000_000_000;

struct Scan<'w, 's> {
    writer: &'w TreeWriter<'s>,
    reader: TreeReader<'s>,
    algo: HashAlgo,
    options: Options,
    device: Option<u64>,
    /// Stamps with a ctime before this are trusted.
    settled_before: Option<i64>,
    stats: Stats,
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

fn now_nanos() -> i64 {
    match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_nanos()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

/// Build the tree of the directory `root`, starting from `base` if given.
/// Objects go to `writer`; nothing is visible in the store until the writer
/// is committed.
pub fn scan(
    root: &Path,
    options: Options,
    writer: &TreeWriter<'_>,
    base: Option<&Base>,
) -> Result<Output> {
    let started = now_nanos();
    let io_error = |source| Error::Io {
        path: root.to_path_buf(),
        source,
    };
    // Canonical, so that excluded paths compare equal.
    let root = &fs::canonicalize(root).map_err(io_error)?;
    let metadata = fs::metadata(root).map_err(io_error)?;
    if !metadata.is_dir() {
        return Err(Error::NotADirectory(root.to_path_buf()));
    }
    let mut options = options;
    options.exclude = options
        .exclude
        .iter()
        .map(|path| fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
        .collect();
    let scan = Scan {
        writer,
        reader: TreeReader::new(writer.store()),
        algo: writer.algo(),
        device: device(&metadata),
        options,
        settled_before: base.map(|base| base.started.saturating_sub(SETTLE_NANOS)),
        stats: Stats::default(),
    };
    let old = base.map(|base| OldDir {
        tree: base.tree,
        shadow: Some(base.shadow),
    });
    let (tree, shadow) = scan.dir(root, old).map_err(|source| Error::Io {
        path: root.to_path_buf(),
        source,
    })??;
    Ok(Output {
        tree,
        shadow,
        started,
        stats: scan.stats,
    })
}

impl Scan<'_, '_> {
    /// Outer error: the directory cannot be listed. Inner: the store failed.
    fn dir(&self, path: &Path, old: Option<OldDir>) -> io::Result<Result<(DirRef, Hash)>> {
        let names: Vec<OsString> = fs::read_dir(path)?
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .collect();
        Ok(self.dir_entries(path, names, old))
    }

    fn dir_entries(
        &self,
        path: &Path,
        names: Vec<OsString>,
        old: Option<OldDir>,
    ) -> Result<(DirRef, Hash)> {
        let (olds, old_shadow) = match old {
            Some(old) => self.old_entries(old)?,
            None => (Vec::new(), None),
        };
        let mut scanned = names
            .into_par_iter()
            .map(|name| {
                let old = olds
                    .binary_search_by(|old| old.entry.name.as_bytes().cmp(name.as_encoded_bytes()))
                    .ok()
                    .map(|i| &olds[i]);
                self.child(path, name, old)
            })
            .collect::<Result<Vec<Option<Scanned>>>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        scanned.sort_unstable_by(|a, b| a.child.entry.name.cmp(&b.child.entry.name));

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

        let shadow =
            ShadowLeaf::new(tree.hash, stamps, sub_shadows).map_err(mt_engine::Error::from)?;
        let shadow = match old_shadow {
            Some((hash, old)) if old == shadow => hash,
            _ => self.writer.put(&shadow)?,
        };
        Ok((tree, shadow))
    }

    /// The entries of the old tree with what the old shadow recorded of
    /// them. A shadow that does not match the tree is ignored.
    #[allow(clippy::type_complexity)]
    fn old_entries(&self, old: OldDir) -> Result<(Vec<OldEntry>, Option<(Hash, ShadowLeaf)>)> {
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

    /// The stamp is unchanged and old enough to be trusted.
    fn stable(&self, old: Option<&OldEntry>, stamp: Stamp) -> bool {
        let settled = stamp
            .ctime
            .zip(self.settled_before)
            .is_some_and(|(ctime, before)| ctime < before);
        settled && old.is_some_and(|old| old.stamp == Some(stamp))
    }

    fn child(
        &self,
        parent: &Path,
        name: OsString,
        old: Option<&OldEntry>,
    ) -> Result<Option<Scanned>> {
        let path = parent.join(&name);
        if self.options.exclude.contains(&path) {
            return Ok(None);
        }
        let Ok(name) = Name::new(name.as_encoded_bytes()) else {
            return Ok(None);
        };
        self.stats.entries.fetch_add(1, Ordering::Relaxed);
        let error = |child: Child| {
            Ok(Some(Scanned {
                child,
                stamp: Stamp::default(),
                shadow: None,
            }))
        };
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(e) => return error(self.error_entry(name, None, &e)),
        };
        let stamp = stamp(&metadata);
        let stable = self.stable(old, stamp);
        let mut entry = Entry {
            name,
            kind: EntryKind::Fifo,
            meta: meta(&metadata),
            size: None,
            mtime: mtime(&metadata),
        };
        if self.options.xattrs {
            entry.meta.xattrs = match old {
                Some(old) if stable => old.entry.meta.xattrs,
                _ => self.xattrs(&path)?,
            };
        }
        let scanned = |child| {
            Ok(Some(Scanned {
                child,
                stamp,
                shadow: None,
            }))
        };
        let file_type = metadata.file_type();
        if file_type.is_dir() {
            if self.options.one_file_system && device(&metadata) != self.device {
                return Ok(None);
            }
            let old_dir = old.and_then(|old| match old.entry.kind {
                EntryKind::Dir { tree } => Some(OldDir {
                    tree,
                    shadow: old.shadow,
                }),
                _ => None,
            });
            return match self.dir(&path, old_dir) {
                Ok(result) => {
                    let (tree, shadow) = result?;
                    entry.kind = EntryKind::Dir { tree: tree.hash };
                    Ok(Some(Scanned {
                        child: Child::dir(entry, tree.agg),
                        stamp,
                        shadow: Some(shadow),
                    }))
                }
                Err(e) => scanned(self.error_entry(entry.name, Some(entry.meta), &e)),
            };
        }
        if file_type.is_file() {
            entry.size = Some(metadata.len().min(u64::MAX - 1));
            let reusable = old.and_then(|old| match old.entry.kind {
                EntryKind::File {
                    content: Some(hash),
                } if stable && old.entry.size == entry.size && old.entry.mtime == entry.mtime => {
                    Some(hash)
                }
                _ => None,
            });
            let content = if !self.options.hash_content {
                None
            } else if let Some(hash) = reusable {
                self.stats.reused_files.fetch_add(1, Ordering::Relaxed);
                Some(hash)
            } else {
                match self.hash_file(&path) {
                    Ok(hash) => Some(hash),
                    Err(e) => return scanned(self.error_entry(entry.name, Some(entry.meta), &e)),
                }
            };
            entry.kind = EntryKind::File { content };
        } else if file_type.is_symlink() {
            match fs::read_link(&path) {
                Ok(target) if !target.as_os_str().is_empty() => {
                    entry.kind = EntryKind::Symlink {
                        target: target.into_os_string().into_encoded_bytes(),
                    };
                }
                Ok(_) => entry.kind = EntryKind::Error { code: 0 },
                Err(e) => return scanned(self.error_entry(entry.name, Some(entry.meta), &e)),
            }
        } else {
            entry.kind = special_kind(&metadata);
        }
        scanned(Child::file(entry))
    }

    /// The extended attributes of `path`, stored as a blob.
    fn xattrs(&self, path: &Path) -> Result<Option<Hash>> {
        match read_xattrs(path, self.algo) {
            Some(set) => Ok(Some(self.writer.put(&Blob::Xattrs(set))?)),
            None => Ok(None),
        }
    }

    fn error_entry(&self, name: Name, meta: Option<Meta>, error: &io::Error) -> Child {
        self.stats.errors.fetch_add(1, Ordering::Relaxed);
        Child::file(Entry {
            name,
            kind: EntryKind::Error {
                code: error.raw_os_error().map_or(0, |code| code as u32),
            },
            meta: meta.unwrap_or_default(),
            size: None,
            mtime: None,
        })
    }

    fn hash_file(&self, path: &Path) -> io::Result<Hash> {
        const BUFFER: usize = 1 << 20;
        let mut file = File::open(path)?;
        let mut buffer = vec![0u8; BUFFER];
        let mut total = 0u64;
        let hash = match self.algo {
            HashAlgo::Blake3 => {
                let mut hasher = blake3::Hasher::new();
                loop {
                    let read = read_full(&mut file, &mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    total += read as u64;
                    if read >= 128 << 10 {
                        hasher.update_rayon(&buffer[..read]);
                    } else {
                        hasher.update(&buffer[..read]);
                    }
                }
                Hash(*hasher.finalize().as_bytes())
            }
            algo => {
                let mut hasher = algo.content_hasher();
                loop {
                    let read = read_full(&mut file, &mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    total += read as u64;
                    hasher.update(&buffer[..read]);
                }
                hasher.finalize()
            }
        };
        self.stats.hashed_files.fetch_add(1, Ordering::Relaxed);
        self.stats.hashed_bytes.fetch_add(total, Ordering::Relaxed);
        Ok(hash)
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

#[cfg(unix)]
fn read_xattrs(path: &Path, algo: HashAlgo) -> Option<XattrSet> {
    use mt_core::{MAX_INLINE_XATTR, MAX_XATTR_NAME, Xattr, XattrValue};
    use std::os::unix::ffi::OsStringExt;
    let names = xattr::list(path).ok()?;
    let mut items = Vec::new();
    for name in names {
        let Ok(Some(value)) = xattr::get(path, &name) else {
            continue;
        };
        let name = name.into_vec();
        if name.is_empty() || name.len() > MAX_XATTR_NAME || name.contains(&0) {
            continue;
        }
        let value = if value.len() <= MAX_INLINE_XATTR {
            XattrValue::Inline(value)
        } else {
            XattrValue::Hashed {
                len: value.len() as u64,
                hash: algo.content(&value),
            }
        };
        items.push(Xattr { name, value });
    }
    XattrSet::new(items).ok()
}

#[cfg(not(unix))]
fn read_xattrs(_: &Path, _: HashAlgo) -> Option<XattrSet> {
    None
}

#[cfg(unix)]
fn stamp(metadata: &Metadata) -> Stamp {
    use std::os::unix::fs::MetadataExt;
    let nanos = i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec());
    Stamp {
        ino: metadata.ino(),
        ctime: Some(nanos.clamp(i128::from(i64::MIN) + 1, i128::from(i64::MAX)) as i64),
    }
}

/// No inode number or change time in stable `std`: files are always hashed.
#[cfg(not(unix))]
fn stamp(_: &Metadata) -> Stamp {
    Stamp::default()
}

fn read_full(file: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

#[cfg(unix)]
fn device(metadata: &Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(metadata.dev())
}

#[cfg(not(unix))]
fn device(_: &Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
fn meta(metadata: &Metadata) -> Meta {
    use std::os::unix::fs::MetadataExt;
    Meta {
        mode: Some(metadata.mode()),
        uid: Some(metadata.uid()),
        gid: Some(metadata.gid()),
        ..Meta::default()
    }
}

#[cfg(windows)]
fn meta(metadata: &Metadata) -> Meta {
    use std::os::windows::fs::MetadataExt;
    Meta {
        win_attrs: Some(metadata.file_attributes()),
        ..Meta::default()
    }
}

#[cfg(not(any(unix, windows)))]
fn meta(_: &Metadata) -> Meta {
    Meta::default()
}

/// Nanoseconds since the Unix epoch; `i64::MIN` is reserved by the format.
#[cfg(unix)]
fn mtime(metadata: &Metadata) -> Option<i64> {
    use std::os::unix::fs::MetadataExt;
    let nanos = i128::from(metadata.mtime()) * 1_000_000_000 + i128::from(metadata.mtime_nsec());
    Some(nanos.clamp(i128::from(i64::MIN) + 1, i128::from(i64::MAX)) as i64)
}

#[cfg(windows)]
fn mtime(metadata: &Metadata) -> Option<i64> {
    use std::os::windows::fs::MetadataExt;
    // FILETIME: 100 ns intervals since 1601-01-01.
    let ticks = i128::from(metadata.last_write_time()) - 116_444_736_000_000_000;
    Some((ticks * 100).clamp(i128::from(i64::MIN) + 1, i128::from(i64::MAX)) as i64)
}

#[cfg(not(any(unix, windows)))]
fn mtime(_: &Metadata) -> Option<i64> {
    None
}

#[cfg(unix)]
fn special_kind(metadata: &Metadata) -> EntryKind {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let file_type = metadata.file_type();
    if file_type.is_block_device() {
        EntryKind::BlockDev {
            rdev: metadata.rdev(),
        }
    } else if file_type.is_char_device() {
        EntryKind::CharDev {
            rdev: metadata.rdev(),
        }
    } else if file_type.is_socket() {
        EntryKind::Socket
    } else {
        EntryKind::Fifo
    }
}

#[cfg(not(unix))]
fn special_kind(_: &Metadata) -> EntryKind {
    EntryKind::Error { code: 0 }
}
