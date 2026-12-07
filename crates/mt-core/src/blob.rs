// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Blobs: metadata values too large or too varied for the palette
//! (FORMAT.md §8).

use crate::codec::{Reader, put_bytes, put_varint};
use crate::node::{put_header, read_header};
use crate::{Error, Hash, Object, ObjectType, Result};

/// Upper bound on a blob payload accepted by the decoder.
pub const MAX_BLOB_PAYLOAD: usize = 16 << 20;
pub const MAX_XATTR_NAME: usize = 255;
pub const MAX_INLINE_XATTR: usize = 4096;
pub const MAX_STREAM_NAME: usize = 1024;

/// Opaque bytes returned by the OS (macOS ACL, Windows security descriptor).
/// Not empty, at most 16 MiB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawBytes(Vec<u8>);

impl RawBytes {
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_BLOB_PAYLOAD {
            return Err(Error::Invalid("raw blob must be 1 byte to 16 MiB"));
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XattrValue {
    /// Values up to 4096 bytes are kept, so changes can be shown.
    Inline(Vec<u8>),
    /// Larger values: length and plain content hash.
    Hashed { len: u64, hash: Hash },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xattr {
    pub name: Vec<u8>,
    pub value: XattrValue,
}

/// Extended attributes of one entry, sorted by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XattrSet(Vec<Xattr>);

impl XattrSet {
    pub fn new(mut items: Vec<Xattr>) -> Result<Self> {
        items.sort_by(|a, b| a.name.cmp(&b.name));
        Self::check(&items)?;
        Ok(Self(items))
    }

    fn check(items: &[Xattr]) -> Result<()> {
        if items.is_empty() {
            return Err(Error::Invalid("empty xattr set"));
        }
        if items.windows(2).any(|pair| pair[0].name >= pair[1].name) {
            return Err(Error::Invalid("duplicate xattr name"));
        }
        for item in items {
            if item.name.is_empty() || item.name.len() > MAX_XATTR_NAME || item.name.contains(&0) {
                return Err(Error::Invalid(
                    "xattr name must be 1..=255 bytes without NUL",
                ));
            }
            match &item.value {
                XattrValue::Inline(value) if value.len() > MAX_INLINE_XATTR => {
                    return Err(Error::Invalid("inline xattr value over 4096 bytes"));
                }
                XattrValue::Hashed { len, .. } if *len <= MAX_INLINE_XATTR as u64 => {
                    return Err(Error::NonCanonical(
                        "xattr value of 4096 bytes or less is hashed",
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn items(&self) -> &[Xattr] {
        &self.0
    }

    fn encode(&self, out: &mut Vec<u8>) {
        put_varint(out, self.0.len() as u64);
        for item in &self.0 {
            put_bytes(out, &item.name);
            match &item.value {
                XattrValue::Inline(value) => {
                    out.push(0);
                    put_bytes(out, value);
                }
                XattrValue::Hashed { len, hash } => {
                    out.push(1);
                    put_varint(out, *len);
                    out.extend_from_slice(hash.as_bytes());
                }
            }
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let count = reader.count(usize::MAX, 3)?;
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let name = reader.len_bytes(MAX_XATTR_NAME)?.to_vec();
            let value = match reader.u8()? {
                0 => XattrValue::Inline(reader.len_bytes(MAX_INLINE_XATTR)?.to_vec()),
                1 => XattrValue::Hashed {
                    len: reader.varint()?,
                    hash: reader.hash()?,
                },
                _ => return Err(Error::Invalid("bad xattr value tag")),
            };
            items.push(Xattr { name, value });
        }
        // Sorted input stays as is, so this only checks.
        Self::check(&items)?;
        Ok(Self(items))
    }
}

/// One alternate data stream: name, size and plain content hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    pub name: Vec<u8>,
    pub size: u64,
    pub hash: Hash,
}

/// Alternate data streams of one entry, sorted by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSet(Vec<Stream>);

impl StreamSet {
    pub fn new(mut items: Vec<Stream>) -> Result<Self> {
        items.sort_by(|a, b| a.name.cmp(&b.name));
        Self::check(&items)?;
        Ok(Self(items))
    }

    fn check(items: &[Stream]) -> Result<()> {
        if items.is_empty() {
            return Err(Error::Invalid("empty stream set"));
        }
        if items.windows(2).any(|pair| pair[0].name >= pair[1].name) {
            return Err(Error::Invalid("duplicate stream name"));
        }
        if items.iter().any(|item| {
            item.name.is_empty() || item.name.len() > MAX_STREAM_NAME || item.name.contains(&0)
        }) {
            return Err(Error::Invalid(
                "stream name must be 1..=1024 bytes without NUL",
            ));
        }
        Ok(())
    }

    pub fn items(&self) -> &[Stream] {
        &self.0
    }

    fn encode(&self, out: &mut Vec<u8>) {
        put_varint(out, self.0.len() as u64);
        for item in &self.0 {
            put_bytes(out, &item.name);
            put_varint(out, item.size);
            out.extend_from_slice(item.hash.as_bytes());
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let count = reader.count(usize::MAX, 2 + Hash::LEN)?;
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(Stream {
                name: reader.len_bytes(MAX_STREAM_NAME)?.to_vec(),
                size: reader.varint()?,
                hash: reader.hash()?,
            });
        }
        Self::check(&items)?;
        Ok(Self(items))
    }
}

/// A metadata blob, referenced from `Meta` by hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blob {
    MacAcl(RawBytes),
    WinSecurityDescriptor(RawBytes),
    Xattrs(XattrSet),
    Streams(StreamSet),
}

impl Blob {
    fn kind(&self) -> u8 {
        match self {
            Self::MacAcl(_) => 1,
            Self::WinSecurityDescriptor(_) => 2,
            Self::Xattrs(_) => 3,
            Self::Streams(_) => 4,
        }
    }
}

impl Object for Blob {
    const TYPE: ObjectType = ObjectType::Blob;

    fn encode_into(&self, out: &mut Vec<u8>) {
        put_header(out, Self::TYPE);
        out.push(self.kind());
        let mut payload = Vec::new();
        match self {
            Self::MacAcl(raw) | Self::WinSecurityDescriptor(raw) => {
                payload.extend_from_slice(raw.as_bytes());
            }
            Self::Xattrs(set) => set.encode(&mut payload),
            Self::Streams(set) => set.encode(&mut payload),
        }
        put_bytes(out, &payload);
    }

    fn decode(encoded: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(encoded);
        read_header(&mut reader, Self::TYPE)?;
        let kind = reader.u8()?;
        let payload = reader.len_bytes(MAX_BLOB_PAYLOAD)?;
        reader.finish()?;
        if payload.is_empty() {
            return Err(Error::Invalid("empty blob payload"));
        }
        let mut inner = Reader::new(payload);
        let blob = match kind {
            1 => Self::MacAcl(RawBytes::new(payload.to_vec())?),
            2 => Self::WinSecurityDescriptor(RawBytes::new(payload.to_vec())?),
            3 => Self::Xattrs(XattrSet::decode(&mut inner)?),
            4 => Self::Streams(StreamSet::decode(&mut inner)?),
            _ => return Err(Error::Invalid("unknown blob kind")),
        };
        if matches!(kind, 3 | 4) {
            inner.finish()?;
        }
        Ok(blob)
    }
}
