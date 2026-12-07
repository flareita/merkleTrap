// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use std::io;
use std::path::{Path, PathBuf};

use mt_core::Hash;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: io::Error },
    #[error("{} is not a merkletrap store", .0.display())]
    NotAStore(PathBuf),
    #[error("{} already exists and is not empty", .0.display())]
    NotEmpty(PathBuf),
    #[error("store {} is in use by another merkletrap process", .0.display())]
    Locked(PathBuf),
    #[error("corrupt store: {0}")]
    Corrupt(String),
    #[error("object {0} not found")]
    NotFound(Hash),
    #[error("the store is open read-only")]
    ReadOnly,
    #[error(transparent)]
    Format(#[from] mt_core::Error),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

pub(crate) trait IoContext<T> {
    fn at(self, path: &Path) -> Result<T>;
}

impl<T> IoContext<T> for io::Result<T> {
    fn at(self, path: &Path) -> Result<T> {
        self.map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })
    }
}
