//! Filesystem scanner.
//!
//! This is the portable `std::fs` backend: it reads and hashes everything.
//! The per-OS backends, the shadow tree and the change journals of
//! ARCHITECTURE.md §5 build on it in milestone M3.

use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mt_core::{Entry, EntryKind, Hash, HashAlgo, Meta, Name};
use mt_engine::{Child, DirRef, TreeWriter};
use rayon::prelude::*;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: io::Error },
    #[error("{} is not a directory", .0.display())]
    NotADirectory(PathBuf),
    #[error(transparent)]
    Engine(#[from] mt_engine::Error),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

#[derive(Clone, Debug)]
pub struct Options {
    /// Hash the content of regular files.
    pub hash_content: bool,
    /// Do not descend into other filesystems (mount points are left out).
    pub one_file_system: bool,
    /// Paths left out, with everything below them.
    pub exclude: Vec<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            hash_content: true,
            one_file_system: true,
            exclude: Vec::new(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Stats {
    pub entries: AtomicU64,
    pub hashed_files: AtomicU64,
    pub hashed_bytes: AtomicU64,
    /// Entries recorded as errors (unreadable, vanished).
    pub errors: AtomicU64,
}

struct Scan<'w, 's> {
    writer: &'w TreeWriter<'s>,
    algo: HashAlgo,
    options: Options,
    device: Option<u64>,
    stats: Stats,
}

/// Build the tree of the directory `root`. Objects go to `writer`; nothing
/// is visible in the store until the writer is committed.
pub fn scan(root: &Path, options: Options, writer: &TreeWriter<'_>) -> Result<(DirRef, Stats)> {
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
        algo: writer.algo(),
        device: device(&metadata),
        options,
        stats: Stats::default(),
    };
    let tree = scan.dir(root).map_err(|source| Error::Io {
        path: root.to_path_buf(),
        source,
    })??;
    Ok((tree, scan.stats))
}

impl Scan<'_, '_> {
    /// Outer error: the directory cannot be listed. Inner: the store failed.
    fn dir(&self, path: &Path) -> io::Result<Result<DirRef>> {
        let names: Vec<OsString> = fs::read_dir(path)?
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .collect();
        let children: Result<Vec<Option<Child>>> = names
            .into_par_iter()
            .map(|name| self.child(path, name))
            .collect();
        Ok(match children {
            Ok(children) => self
                .writer
                .write_dir(children.into_iter().flatten().collect())
                .map_err(Error::from),
            Err(error) => Err(error),
        })
    }

    fn child(&self, parent: &Path, name: OsString) -> Result<Option<Child>> {
        let path = parent.join(&name);
        if self.options.exclude.contains(&path) {
            return Ok(None);
        }
        let Ok(name) = Name::new(name.as_encoded_bytes()) else {
            return Ok(None);
        };
        self.stats.entries.fetch_add(1, Ordering::Relaxed);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => return Ok(Some(self.error_entry(name, None, &error))),
        };
        let mut entry = Entry {
            name,
            kind: EntryKind::Fifo,
            meta: meta(&metadata),
            size: None,
            mtime: mtime(&metadata),
        };
        let file_type = metadata.file_type();
        if file_type.is_dir() {
            if self.options.one_file_system && device(&metadata) != self.device {
                return Ok(None);
            }
            return match self.dir(&path) {
                Ok(tree) => {
                    let tree = tree?;
                    entry.kind = EntryKind::Dir { tree: tree.hash };
                    Ok(Some(Child::dir(entry, tree.agg)))
                }
                Err(error) => Ok(Some(self.error_entry(entry.name, Some(entry.meta), &error))),
            };
        }
        if file_type.is_file() {
            entry.size = Some(metadata.len().min(u64::MAX - 1));
            let content = if self.options.hash_content {
                match self.hash_file(&path) {
                    Ok(hash) => Some(hash),
                    Err(error) => {
                        return Ok(Some(self.error_entry(entry.name, Some(entry.meta), &error)));
                    }
                }
            } else {
                None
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
                Err(error) => {
                    return Ok(Some(self.error_entry(entry.name, Some(entry.meta), &error)));
                }
            }
        } else {
            entry.kind = special_kind(&metadata);
        }
        Ok(Some(Child::file(entry)))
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
