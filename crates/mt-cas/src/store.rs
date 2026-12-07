// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use std::fs::{self, File, TryLockError};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use mt_core::{Hash, HashAlgo, Object, peek_type};

use crate::error::IoContext;
use crate::fsutil::{sync_dir, write_durable};
use crate::pack::{Pack, encode_index, idx_name, pack_name, parse_name, scan_pack};
use crate::{Error, PackWriter, Result};

const CONFIG: &str = "config";
const LOCK: &str = "LOCK";
const PACKS: &str = "objects/packs";
/// Top directories of the store files.
const FILE_DIRS: [&str; 3] = ["cache", "targets", "keys"];

fn valid_component(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}
const STORE_FORMAT: &str = "merkletrap-store 1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Shared lock: any number of readers.
    Read,
    /// Exclusive lock: one writer, no readers.
    Write,
}

/// A store on the filesystem.
pub struct Store {
    root: PathBuf,
    algo: HashAlgo,
    mode: Mode,
    packs: RwLock<Vec<Arc<Pack>>>,
    _lock: File,
}

/// Bytes of an object, borrowed from a memory-mapped pack.
pub struct ObjectBytes {
    pack: Arc<Pack>,
    range: (usize, usize),
}

impl Deref for ObjectBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.pack.bytes(self.range)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StoreStats {
    pub packs: usize,
    pub objects: usize,
    pub bytes: u64,
}

impl Store {
    /// Create a store in `path`, which must not exist or be empty.
    pub fn init(path: &Path, algo: HashAlgo) -> Result<()> {
        if path.exists() && fs::read_dir(path).at(path)?.next().is_some() {
            return Err(Error::NotEmpty(path.to_path_buf()));
        }
        fs::create_dir_all(path.join(PACKS)).at(path)?;
        File::create(path.join(LOCK)).at(path)?;
        let config = format!("{STORE_FORMAT}\nhash {}\n", algo.name());
        write_durable(&path.join(CONFIG), config.as_bytes())?;
        sync_dir(path)
    }

    pub fn open(path: &Path, mode: Mode) -> Result<Self> {
        let config_path = path.join(CONFIG);
        let config =
            fs::read_to_string(&config_path).map_err(|_| Error::NotAStore(path.to_path_buf()))?;
        let algo = parse_config(&config).ok_or_else(|| Error::NotAStore(path.to_path_buf()))?;

        let lock_path = path.join(LOCK);
        let lock = File::options()
            .read(true)
            .write(true)
            .open(&lock_path)
            .at(&lock_path)?;
        let locked = match mode {
            Mode::Read => lock.try_lock_shared(),
            Mode::Write => lock.try_lock(),
        };
        match locked {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Locked(path.to_path_buf())),
            Err(TryLockError::Error(error)) => return Err(error).at(&lock_path),
        }

        let store = Self {
            root: path.to_path_buf(),
            algo,
            mode,
            packs: RwLock::new(Vec::new()),
            _lock: lock,
        };
        if mode == Mode::Write {
            store.recover()?;
        }
        store.load_packs()?;
        Ok(store)
    }

    fn packs_dir(&self) -> PathBuf {
        self.root.join(PACKS)
    }

    /// After a crash: drop temporary files, index packs that lost their index,
    /// set aside packs that were never completed.
    fn recover(&self) -> Result<()> {
        let dir = self.packs_dir();
        for entry in fs::read_dir(&dir).at(&dir)? {
            let path = entry.at(&dir)?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            if name.ends_with(".tmp") {
                fs::remove_file(&path).at(&path)?;
                continue;
            }
            let Some(id) = parse_name(&name, ".pack") else {
                continue;
            };
            if dir.join(idx_name(&id)).exists() {
                continue;
            }
            match scan_pack(&path, self.algo) {
                Ok((found, entries)) if found == id => {
                    write_durable(
                        &dir.join(idx_name(&id)),
                        &encode_index(&id, entries, self.algo),
                    )?;
                }
                _ => {
                    let aside = path.with_extension("pack.corrupt");
                    fs::rename(&path, &aside).at(&path)?;
                }
            }
        }
        sync_dir(&dir)
    }

    fn load_packs(&self) -> Result<()> {
        let dir = self.packs_dir();
        let mut packs = Vec::new();
        for entry in fs::read_dir(&dir).at(&dir)? {
            let name = entry.at(&dir)?.file_name();
            let Some(id) = name.to_str().and_then(|n| parse_name(n, ".idx")) else {
                continue;
            };
            if !dir.join(pack_name(&id)).exists() {
                continue;
            }
            packs.push(Arc::new(Pack::open(&dir, id, self.algo)?));
        }
        // Larger packs first: most lookups hit them.
        packs.sort_by_key(|pack| std::cmp::Reverse(pack.count()));
        *self.packs.write().expect("pack list lock") = packs;
        Ok(())
    }

    pub(crate) fn add_pack(&self, pack: Arc<Pack>) {
        self.packs.write().expect("pack list lock").push(pack);
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn algo(&self) -> HashAlgo {
        self.algo
    }

    pub fn contains(&self, id: &Hash) -> bool {
        self.packs
            .read()
            .expect("pack list lock")
            .iter()
            .any(|pack| pack.find(id).is_some())
    }

    /// The bytes of an object, checked against its id.
    pub fn get(&self, id: &Hash) -> Result<Option<ObjectBytes>> {
        let found = self
            .packs
            .read()
            .expect("pack list lock")
            .iter()
            .find_map(|pack| pack.find(id).map(|offset| (pack.clone(), offset)));
        let Some((pack, offset)) = found else {
            return Ok(None);
        };
        let range = pack.record(offset)?;
        let bytes = ObjectBytes { pack, range };
        let object_type = peek_type(&bytes)?;
        if self.algo.object_id(object_type, &bytes) != *id {
            return Err(Error::Corrupt(format!(
                "object {id} in pack {} does not match its id",
                bytes.pack.id
            )));
        }
        Ok(Some(bytes))
    }

    pub fn get_object<T: Object>(&self, id: &Hash) -> Result<T> {
        let bytes = self.get(id)?.ok_or(Error::NotFound(*id))?;
        Ok(T::decode(&bytes)?)
    }

    /// A writer for one new pack. Requires [`Mode::Write`].
    pub fn writer(&self) -> Result<PackWriter<'_>> {
        if self.mode != Mode::Write {
            return Err(Error::ReadOnly);
        }
        Ok(PackWriter::new(self, self.packs_dir()))
    }

    /// Small files of the store besides the objects, by `/`-separated path
    /// under one of `cache/` (data that only speeds things up and can be
    /// deleted at any time), `targets/` (registry heads and signatures) and
    /// `keys/`. Components are lowercase ASCII letters, digits, `-` and `.`.
    pub fn read_file(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let path = self.file_path(path)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).at(&path),
        }
    }

    /// Replace a file durably. Requires [`Mode::Write`].
    pub fn write_file(&self, path: &str, bytes: &[u8]) -> Result<()> {
        if self.mode != Mode::Write {
            return Err(Error::ReadOnly);
        }
        let path = self.file_path(path)?;
        let dir = path.parent().expect("file in a directory");
        if !dir.exists() {
            fs::create_dir_all(dir).at(dir)?;
            sync_dir(dir.parent().expect("below the store"))?;
        }
        write_durable(&path, bytes)
    }

    /// Names in a directory of [`Store::read_file`] paths, sorted.
    pub fn list_files(&self, dir: &str) -> Result<Vec<String>> {
        let path = self.file_path(dir)?;
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error).at(&path),
        };
        let mut names = Vec::new();
        for entry in entries {
            let name = entry.at(&path)?.file_name();
            if let Some(name) = name.to_str()
                && valid_component(name)
                && !name.ends_with(".tmp")
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn file_path(&self, path: &str) -> Result<PathBuf> {
        let mut components = path.split('/');
        let top = components.next().unwrap_or_default();
        let valid = FILE_DIRS.contains(&top) && components.all(valid_component);
        if !valid {
            return Err(Error::Corrupt(format!("invalid store file path {path:?}")));
        }
        Ok(self.root.join(path))
    }

    pub fn stats(&self) -> StoreStats {
        let packs = self.packs.read().expect("pack list lock");
        StoreStats {
            packs: packs.len(),
            objects: packs.iter().map(|pack| pack.count()).sum(),
            bytes: packs.iter().map(|pack| pack.size()).sum(),
        }
    }
}

fn parse_config(text: &str) -> Option<HashAlgo> {
    let mut lines = text.lines();
    if lines.next()? != STORE_FORMAT {
        return None;
    }
    let mut algo = None;
    for line in lines {
        match line.split_once(' ') {
            Some(("hash", name)) => algo = Some(HashAlgo::parse(name)?),
            _ if line.is_empty() => {}
            _ => return None,
        }
    }
    algo
}
