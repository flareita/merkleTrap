// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use core::fmt;

use crate::{Error, Result};

/// A directory entry name: the raw bytes the OS returns (WTF-8 on Windows).
///
/// 1..=1024 bytes, no NUL or `/`, not `.` or `..`. Ordered by bytes.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name(Box<[u8]>);

impl Name {
    pub const MAX_LEN: usize = 1024;

    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self> {
        let bytes = bytes.into();
        Self::check(&bytes)?;
        Ok(Self(bytes.into_boxed_slice()))
    }

    pub(crate) fn check(bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Err(Error::Invalid("empty name"));
        }
        if bytes.len() > Self::MAX_LEN {
            return Err(Error::Invalid("name too long"));
        }
        if bytes.iter().any(|&b| b == 0 || b == b'/') {
            return Err(Error::Invalid("name contains NUL or '/'"));
        }
        if bytes == b"." || bytes == b".." {
            return Err(Error::Invalid("name is '.' or '..'"));
        }
        Ok(())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({:?})", String::from_utf8_lossy(&self.0))
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.0))
    }
}

impl TryFrom<&str> for Name {
    type Error = Error;

    fn try_from(text: &str) -> Result<Self> {
        Self::new(text.as_bytes())
    }
}
