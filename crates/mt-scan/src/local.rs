// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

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
    /// Kernel and automount filesystems (/proc, /sys and the like) are left
    /// out even when this is false.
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
    /// The root, opened: directories below it are opened from it without
    /// following links (Linux, through /proc/self/fd).
    #[cfg(target_os = "linux")]
    root_dir: Option<File>,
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
        #[cfg(target_os = "linux")]
        let root_dir = if Path::new("/proc/self/fd").is_dir() {
            Some(open_dir(&root).map_err(io_error)?)
        } else {
            None
        };
        Ok(Self {
            #[cfg(target_os = "linux")]
            root_dir,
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

    /// The directory `dir` below the root, and the path through which its
    /// entries are reached. On Linux it is opened one component at a time,
    /// none of them a link: a directory replaced by a link during the scan
    /// fails instead of listing what the link points to.
    fn open(&self, dir: &[u8]) -> io::Result<(PathBuf, Option<File>)> {
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.root_dir {
            if dir.is_empty() {
                return Ok((fd_path(root), None));
            }
            match open_beneath(root, dir) {
                Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => {}
                opened => {
                    let opened = opened?;
                    return Ok((fd_path(&opened), Some(opened)));
                }
            }
            // Kernels before 5.6: one component at a time.
            let mut current: Option<File> = None;
            for component in dir.split(|&b| b == b'/') {
                let parent = current.as_ref().unwrap_or(root);
                current = Some(open_dir(&fd_path(parent).join(path_from_bytes(component)))?);
            }
            let base = fd_path(current.as_ref().unwrap_or(root));
            return Ok((base, current));
        }
        Ok((self.path(dir), None))
    }

    /// `dir` is the path of the directory, for exclusions, `base` the path
    /// through which it is read.
    fn entry(
        &self,
        dir: &Path,
        base: &Path,
        name: OsString,
        hint: Option<&Known>,
    ) -> Option<Listed> {
        if self.options.exclude.contains(&dir.join(&name)) {
            return None;
        }
        let path = base.join(&name);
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
            if device(&metadata) != self.device
                && (self.options.one_file_system || virtual_fs(&path))
            {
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
                match hash_file(&path, &metadata, self.algo) {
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
        // `_open` keeps the directory open while its entries are read.
        let (base, _open) = match self.open(dir) {
            Ok(opened) => opened,
            Err(error) => return Ok(Err(error)),
        };
        let entries = match fs::read_dir(&base) {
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
                self.entry(&path, &base, name, hint)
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

#[cfg(target_os = "linux")]
fn open_dir(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

/// Open the directory `dir` below `root` in one call, refusing links in
/// any of its components (openat2, Linux 5.6).
#[cfg(target_os = "linux")]
fn open_beneath(root: &File, dir: &[u8]) -> io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let path =
        std::ffi::CString::new(dir).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: open_how is plain integers.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: a valid directory descriptor, a NUL-terminated path and an
    // open_how of the size given.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor just opened and owned by nobody else.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

/// A path that reaches the open directory itself, whatever its name now.
#[cfg(target_os = "linux")]
fn fd_path(dir: &File) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

/// Open the regular file that `expected` describes, for reading.
///
/// The file may have been replaced since it was looked at: links are not
/// followed, opening does not block (a FIFO put in its place), and the
/// opened file must be the same regular file, or the error is ESTALE.
/// Reading does not change its access time where the system allows it.
#[cfg(unix)]
fn open_regular(path: &Path, expected: &Metadata) -> io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    let open = |flags| {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
    };
    // O_NOATIME is refused (EPERM) on files of other users without
    // CAP_FOWNER: after the first refusal it is no longer tried.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let opened = {
        use std::sync::atomic::{AtomicBool, Ordering};
        static REFUSED: AtomicBool = AtomicBool::new(false);
        if REFUSED.load(Ordering::Relaxed) {
            open(flags)
        } else {
            match open(flags | libc::O_NOATIME) {
                Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
                    REFUSED.store(true, Ordering::Relaxed);
                    open(flags)
                }
                opened => opened,
            }
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let opened = open(flags);
    let file = opened?;
    let found = file.metadata()?;
    if !found.is_file() || found.dev() != expected.dev() || found.ino() != expected.ino() {
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_regular(path: &Path, _: &Metadata) -> io::Result<File> {
    File::open(path)
}

/// Kernel and automount filesystems: listing them shows kernel state, not
/// files, and reading some of their files blocks forever.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn virtual_fs(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    const VIRTUAL: [u64; 19] = [
        0x9fa0,      // proc
        0x6265_6572, // sysfs
        0x6462_6720, // debugfs
        0x7472_6163, // tracefs
        0x0027_e0eb, // cgroup
        0x6367_7270, // cgroup2
        0x7363_6673, // securityfs
        0x6165_676c, // pstore
        0xcafe_4a11, // bpf
        0x6265_6570, // configfs
        0xde5e_81e4, // efivarfs
        0xf97c_ff8c, // selinuxfs
        0x4341_5d53, // smackfs
        0x4249_4e4d, // binfmt_misc
        0x6573_5543, // fusectl
        0x6e73_6673, // nsfs
        0x1980_0202, // mqueue
        0x0000_1cd1, // devpts
        0x0000_0187, // autofs
    ];
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: a NUL-terminated path and a buffer of the right type.
    if unsafe { libc::statfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: statfs succeeded, so it filled the buffer.
    // f_type is i64, u64 or u32 depending on the libc and architecture.
    #[allow(clippy::unnecessary_cast)]
    let kind = unsafe { stats.assume_init() }.f_type as u64 & 0xffff_ffff;
    VIRTUAL.contains(&kind)
}

#[cfg(target_os = "macos")]
fn virtual_fs(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: a NUL-terminated path and a buffer of the right type.
    if unsafe { libc::statfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: statfs succeeded, so it filled the buffer.
    let stats = unsafe { stats.assume_init() };
    let name: Vec<u8> = stats
        .f_fstypename
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    matches!(&name[..], b"autofs" | b"fdesc")
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn virtual_fs(_: &Path) -> bool {
    false
}

fn hash_file(path: &Path, expected: &Metadata, algo: HashAlgo) -> io::Result<Hash> {
    const BUFFER: usize = 1 << 20;
    let mut file = open_regular(path, expected)?;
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A file looked at, then replaced before it is opened. A link keeps
    /// the first inode in use: ext4 gives a freed inode number to the next
    /// file at once, and a regular file with the same number is the same
    /// file to this check (harmless: it is what that path holds).
    fn replaced(replace: impl FnOnce(&Path)) -> io::Error {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, b"data").unwrap();
        let seen = fs::symlink_metadata(&path).unwrap();
        fs::hard_link(&path, dir.path().join("keep")).unwrap();
        fs::remove_file(&path).unwrap();
        replace(&path);
        open_regular(&path, &seen).expect_err("must not open the replacement")
    }

    #[test]
    fn same_file_opens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, b"data").unwrap();
        let seen = fs::symlink_metadata(&path).unwrap();
        assert!(open_regular(&path, &seen).is_ok());
    }

    #[test]
    fn fifo_in_place_does_not_block() {
        let error = replaced(|path| {
            let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: a NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        });
        assert_eq!(error.raw_os_error(), Some(libc::ESTALE));
    }

    #[test]
    fn link_in_place_is_not_followed() {
        let error = replaced(|path| {
            fs::write(path.with_extension("other"), b"secret").unwrap();
            std::os::unix::fs::symlink(path.with_extension("other"), path).unwrap();
        });
        assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
    }

    #[test]
    fn other_file_in_place_is_refused() {
        let error = replaced(|path| fs::write(path, b"other").unwrap());
        assert_eq!(error.raw_os_error(), Some(libc::ESTALE));
    }

    /// A directory replaced by a link after its parent was listed.
    #[cfg(target_os = "linux")]
    #[test]
    fn directory_replaced_by_link_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        fs::create_dir_all(data.join("a/b")).unwrap();
        fs::create_dir_all(dir.path().join("secret/b")).unwrap();
        fs::write(dir.path().join("secret/b/key"), b"k").unwrap();
        let source = LocalSource::new(&data, Options::default(), HashAlgo::Blake3).unwrap();
        assert!(source.list(b"a/b", &Hints::default()).unwrap().is_ok());

        fs::remove_dir_all(data.join("a")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("secret"), data.join("a")).unwrap();
        // ELOOP from openat2, ENOTDIR from openat with O_DIRECTORY.
        for dir in [&b"a/b"[..], b"a"] {
            let error = source.list(dir, &Hints::default()).unwrap().unwrap_err();
            let code = error.raw_os_error();
            assert!(
                code == Some(libc::ELOOP) || code == Some(libc::ENOTDIR),
                "{dir:?} {error}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn kernel_filesystems_are_left_out_across_filesystems() {
        assert!(virtual_fs(Path::new("/proc")));
        assert!(!virtual_fs(Path::new("/")));
        let options = Options {
            hash_content: false,
            one_file_system: false,
            ..Options::default()
        };
        let source = LocalSource::new(Path::new("/"), options, HashAlgo::Blake3).unwrap();
        let names: Vec<Vec<u8>> = source
            .list(b"", &Hints::default())
            .unwrap()
            .unwrap()
            .into_iter()
            .map(|listed| listed.name.as_bytes().to_vec())
            .collect();
        assert!(!names.contains(&b"proc".to_vec()), "proc listed");
        assert!(!names.contains(&b"sys".to_vec()), "sys listed");
        assert!(names.contains(&b"usr".to_vec()) || names.contains(&b"etc".to_vec()));
    }
}
