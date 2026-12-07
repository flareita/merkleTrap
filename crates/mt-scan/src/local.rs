//! The local filesystem as a [`Source`], through `std::fs`.

use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use mt_core::{EntryKind, Hash, HashAlgo, Meta, Name, Stamp, XattrSet};
use rayon::prelude::*;

use crate::source::{Content, Hints, Known, Listed, ListedKind, Source, Xattrs};
use crate::{Error, Result, now_nanos};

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

/// Reads a directory tree of this host.
pub struct LocalSource {
    root: PathBuf,
    options: Options,
    algo: HashAlgo,
    device: Option<u64>,
    started: i64,
}

impl LocalSource {
    /// `root` must be a directory. `algo` hashes file content.
    pub fn new(root: &Path, options: Options, algo: HashAlgo) -> Result<Self> {
        let started = now_nanos();
        let io_error = |source| Error::Io {
            path: root.to_path_buf(),
            source,
        };
        // Canonical, so that excluded paths compare equal.
        let root = fs::canonicalize(root).map_err(io_error)?;
        let metadata = fs::metadata(&root).map_err(io_error)?;
        if !metadata.is_dir() {
            return Err(Error::NotADirectory(root));
        }
        let mut options = options;
        options.exclude = options
            .exclude
            .iter()
            .map(|path| fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
            .collect();
        Ok(Self {
            device: device(&metadata),
            root,
            options,
            algo,
            started,
        })
    }

    /// The canonical root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, dir: &[u8]) -> PathBuf {
        if dir.is_empty() {
            self.root.clone()
        } else {
            self.root.join(path_from_bytes(dir))
        }
    }

    fn entry(&self, dir: &Path, name: OsString, hint: Option<&Known>) -> Option<Listed> {
        let path = dir.join(&name);
        if self.options.exclude.contains(&path) {
            return None;
        }
        let name = Name::new(name.as_encoded_bytes()).ok()?;
        let mut listed = Listed {
            name,
            kind: ListedKind::Fifo,
            meta: Meta::default(),
            size: None,
            mtime: None,
            stamp: Stamp::default(),
            xattrs: Xattrs::None,
            content: Content::NotHashed,
        };
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                listed.kind = ListedKind::Error {
                    code: os_code(&error),
                };
                return Some(listed);
            }
        };
        listed.meta = meta(&metadata);
        listed.mtime = mtime(&metadata);
        listed.stamp = stamp(&metadata);
        let same_stamp = hint.is_some_and(|known| known.same_stamp(listed.stamp));
        if self.options.xattrs {
            listed.xattrs = if same_stamp {
                Xattrs::Unchanged
            } else {
                read_xattrs(&path, self.algo).map_or(Xattrs::None, Xattrs::Set)
            };
        }
        let file_type = metadata.file_type();
        if file_type.is_dir() {
            if self.options.one_file_system && device(&metadata) != self.device {
                return None;
            }
            listed.kind = ListedKind::Dir;
        } else if file_type.is_file() {
            let size = metadata.len().min(u64::MAX - 1);
            listed.size = Some(size);
            listed.kind = ListedKind::File;
            listed.content = if !self.options.hash_content {
                Content::NotHashed
            } else if hint.is_some_and(|known| known.same_file(listed.stamp, size, listed.mtime)) {
                Content::Unchanged
            } else {
                match hash_file(&path, self.algo) {
                    Ok(hash) => Content::Hash(hash),
                    Err(error) => Content::Error(os_code(&error)),
                }
            };
        } else if file_type.is_symlink() {
            listed.kind = match fs::read_link(&path) {
                Ok(target) if !target.as_os_str().is_empty() => ListedKind::Symlink {
                    target: target.into_os_string().into_encoded_bytes(),
                },
                Ok(_) => ListedKind::Error { code: 0 },
                Err(error) => ListedKind::Error {
                    code: os_code(&error),
                },
            };
        } else {
            listed.kind = match special_kind(&metadata) {
                EntryKind::BlockDev { rdev } => ListedKind::BlockDev { rdev },
                EntryKind::CharDev { rdev } => ListedKind::CharDev { rdev },
                EntryKind::Socket => ListedKind::Socket,
                EntryKind::Fifo => ListedKind::Fifo,
                _ => ListedKind::Error { code: 0 },
            };
        }
        Some(listed)
    }
}

impl Source for LocalSource {
    fn started(&self) -> i64 {
        self.started
    }

    fn list(&self, dir: &[u8], hints: &Hints) -> Result<io::Result<Vec<Listed>>> {
        let path = self.path(dir);
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(error) => return Ok(Err(error)),
        };
        let names: Vec<OsString> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .collect();
        Ok(Ok(names
            .into_par_iter()
            .filter_map(|name| {
                let hint = hints.get(name.as_encoded_bytes());
                self.entry(&path, name, hint)
            })
            .collect()))
    }
}

pub(crate) fn os_code(error: &io::Error) -> u32 {
    error.raw_os_error().map_or(0, |code| code as u32)
}

#[cfg(unix)]
pub(crate) fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::OsStr::from_bytes(bytes).into()
}

#[cfg(not(unix))]
pub(crate) fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    String::from_utf8_lossy(bytes).into_owned().into()
}

fn hash_file(path: &Path, algo: HashAlgo) -> io::Result<Hash> {
    const BUFFER: usize = 1 << 20;
    let mut file = File::open(path)?;
    let mut buffer = vec![0u8; BUFFER];
    Ok(match algo {
        HashAlgo::Blake3 => {
            let mut hasher = blake3::Hasher::new();
            loop {
                let read = read_full(&mut file, &mut buffer)?;
                if read == 0 {
                    break;
                }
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
                hasher.update(&buffer[..read]);
            }
            hasher.finalize()
        }
    })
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

/// Nanoseconds since the Unix epoch, `i64::MIN` is reserved by the format.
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
