//! Root records: one per scan of a target, chained by hash (FORMAT.md §12).

use crate::codec::{Reader, put_bytes, put_varint, put_zvarint};
use crate::node::{put_header, read_header};
use crate::{Error, Hash, HashAlgo, Object, ObjectType, Result};

pub const MAX_TARGET_NAME: usize = 4096;
pub const MAX_HOST_NAME: usize = 255;
pub const MAX_EXCLUDE: usize = 4096;
pub const MAX_EXCLUDES: usize = 4096;

/// How the scan behind a record was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    /// Every file read.
    Full = 0,
    /// Files with unchanged stamps taken from the previous scan.
    Incremental = 1,
}

/// What a scan records. Fixed for a target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanOptions {
    pub content: bool,
    pub xattrs: bool,
    pub cross_fs: bool,
    /// Excluded paths, raw bytes, strictly increasing.
    pub exclude: Vec<Vec<u8>>,
}

const CONTENT: u8 = 1;
const XATTRS: u8 = 2;
const CROSS_FS: u8 = 4;

impl ScanOptions {
    /// Sort and deduplicate the excluded paths.
    pub fn normalized(mut self) -> Self {
        self.exclude.sort();
        self.exclude.dedup();
        self
    }
}

/// The state of a target after one scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRecord {
    /// Target name, UTF-8, such as `host:/etc`.
    pub target: String,
    /// 0 for the first record of a target.
    pub seq: u64,
    /// Hash of the previous record, present exactly when `seq > 0`.
    pub prev: Option<Hash>,
    /// Start of the scan, nanoseconds since the Unix epoch.
    pub time: i64,
    pub algo: HashAlgo,
    /// Tree of the target.
    pub tree: Hash,
    /// Host that ran the scan, UTF-8, may be empty.
    pub host: String,
    pub mode: ScanMode,
    pub options: ScanOptions,
}

fn algo_code(algo: HashAlgo) -> u8 {
    match algo {
        HashAlgo::Blake3 => 1,
        HashAlgo::Sha3_256 => 2,
    }
}

impl RootRecord {
    pub fn validate(&self) -> Result<()> {
        if self.target.is_empty() || self.target.len() > MAX_TARGET_NAME {
            return Err(Error::Invalid("target name must be 1..=4096 bytes"));
        }
        if self.host.len() > MAX_HOST_NAME {
            return Err(Error::Invalid("host name over 255 bytes"));
        }
        if (self.seq == 0) != self.prev.is_none() {
            return Err(Error::Invalid("prev is present exactly when seq > 0"));
        }
        let exclude = &self.options.exclude;
        if exclude.len() > MAX_EXCLUDES {
            return Err(Error::Invalid("too many excluded paths"));
        }
        if exclude
            .iter()
            .any(|path| path.is_empty() || path.len() > MAX_EXCLUDE)
        {
            return Err(Error::Invalid("excluded path must be 1..=4096 bytes"));
        }
        if exclude.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::Invalid("excluded paths are not strictly sorted"));
        }
        Ok(())
    }
}

impl Object for RootRecord {
    const TYPE: ObjectType = ObjectType::RootRecord;

    fn encode_into(&self, out: &mut Vec<u8>) {
        put_header(out, Self::TYPE);
        put_bytes(out, self.target.as_bytes());
        put_varint(out, self.seq);
        if let Some(prev) = &self.prev {
            out.extend_from_slice(prev.as_bytes());
        }
        put_zvarint(out, self.time);
        out.push(algo_code(self.algo));
        out.extend_from_slice(self.tree.as_bytes());
        put_bytes(out, self.host.as_bytes());
        out.push(self.mode as u8);
        let options = &self.options;
        out.push(
            (u8::from(options.content) * CONTENT)
                | (u8::from(options.xattrs) * XATTRS)
                | (u8::from(options.cross_fs) * CROSS_FS),
        );
        put_varint(out, options.exclude.len() as u64);
        for path in &options.exclude {
            put_bytes(out, path);
        }
    }

    fn decode(encoded: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(encoded);
        read_header(&mut reader, Self::TYPE)?;
        let utf8 = |bytes: &[u8]| {
            String::from_utf8(bytes.to_vec()).map_err(|_| Error::Invalid("name is not UTF-8"))
        };
        let target = utf8(reader.len_bytes(MAX_TARGET_NAME)?)?;
        let seq = reader.varint()?;
        let prev = if seq > 0 { Some(reader.hash()?) } else { None };
        let time = reader.zvarint()?;
        let algo = match reader.u8()? {
            1 => HashAlgo::Blake3,
            2 => HashAlgo::Sha3_256,
            _ => return Err(Error::Invalid("unknown hash algorithm")),
        };
        let tree = reader.hash()?;
        let host = utf8(reader.len_bytes(MAX_HOST_NAME)?)?;
        let mode = match reader.u8()? {
            0 => ScanMode::Full,
            1 => ScanMode::Incremental,
            _ => return Err(Error::Invalid("unknown scan mode")),
        };
        let flags = reader.u8()?;
        if flags & !(CONTENT | XATTRS | CROSS_FS) != 0 {
            return Err(Error::Invalid("unknown option bits"));
        }
        let count = reader.count(MAX_EXCLUDES, 2)?;
        let exclude = (0..count)
            .map(|_| reader.len_bytes(MAX_EXCLUDE).map(<[u8]>::to_vec))
            .collect::<Result<Vec<_>>>()?;
        reader.finish()?;
        let record = Self {
            target,
            seq,
            prev,
            time,
            algo,
            tree,
            host,
            mode,
            options: ScanOptions {
                content: flags & CONTENT != 0,
                xattrs: flags & XATTRS != 0,
                cross_fs: flags & CROSS_FS != 0,
                exclude,
            },
        };
        record.validate()?;
        Ok(record)
    }
}
