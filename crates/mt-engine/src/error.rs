// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Store(#[from] mt_cas::Error),
    #[error(transparent)]
    Format(#[from] mt_core::Error),
    #[error("duplicate entry name {0}")]
    Duplicate(mt_core::Name),
    #[error("invalid path {0:?}")]
    InvalidPath(String),
    #[error("conflicting changes below {0}")]
    Conflict(String),
    #[error("{0}: parent directory does not exist")]
    MissingParent(String),
    #[error("corrupt tree: {0}")]
    Corrupt(String),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;
