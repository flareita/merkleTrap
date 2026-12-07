// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use std::fs::File;
use std::path::Path;

use crate::Result;
use crate::error::IoContext;

/// Make a rename or a new file in `dir` durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir).and_then(|d| d.sync_all()).at(dir)?;
    #[cfg(not(unix))]
    let _ = dir; // NTFS: metadata is journaled; directories cannot be opened for sync.
    Ok(())
}

/// Write a whole file durably through a temporary name.
pub(crate) fn write_durable(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut file = File::create(&tmp).at(&tmp)?;
    file.write_all(bytes).at(&tmp)?;
    file.sync_all().at(&tmp)?;
    drop(file);
    std::fs::rename(&tmp, path).at(path)?;
    sync_dir(path.parent().expect("file in a directory"))
}
