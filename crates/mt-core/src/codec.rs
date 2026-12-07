// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Primitive encoders and a bounds-checked reader (FORMAT.md §1).

use crate::{Error, Hash, Result};

pub(crate) fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub(crate) fn put_zvarint(out: &mut Vec<u8>, value: i64) {
    put_varint(out, ((value << 1) ^ (value >> 63)) as u64);
}

/// `None` → 0, `Some(v)` → v + 1. Callers guarantee `v < u64::MAX`.
pub(crate) fn put_ovarint(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        None => put_varint(out, 0),
        Some(value) => {
            debug_assert!(value < u64::MAX);
            put_varint(out, value + 1);
        }
    }
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

pub(crate) fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// Front coding of a strictly increasing list of names.
pub(crate) fn put_names<'a>(out: &mut Vec<u8>, names: impl IntoIterator<Item = &'a [u8]>) {
    let mut previous: &[u8] = &[];
    for name in names {
        let shared = common_prefix(previous, name);
        put_varint(out, shared as u64);
        put_bytes(out, &name[shared..]);
        previous = name;
    }
}

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub(crate) fn finish(self) -> Result<()> {
        match self.remaining() {
            0 => Ok(()),
            extra => Err(Error::TrailingBytes(extra)),
        }
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if len > self.remaining() {
            return Err(Error::Truncated);
        }
        let bytes = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(bytes)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn hash(&mut self) -> Result<Hash> {
        let bytes = self.take(Hash::LEN)?;
        Ok(Hash(bytes.try_into().expect("slice of Hash::LEN bytes")))
    }

    pub(crate) fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for i in 0..10 {
            let byte = self.u8()?;
            let bits = u64::from(byte & 0x7f);
            if i == 9 && bits > 1 {
                return Err(Error::NonCanonical("varint overflows u64"));
            }
            value |= bits << (7 * i);
            if byte & 0x80 == 0 {
                if byte == 0 && i > 0 {
                    return Err(Error::NonCanonical("varint is not minimal"));
                }
                return Ok(value);
            }
        }
        Err(Error::NonCanonical("varint longer than 10 bytes"))
    }

    pub(crate) fn varint32(&mut self) -> Result<u32> {
        u32::try_from(self.varint()?).map_err(|_| Error::Invalid("value does not fit in 32 bits"))
    }

    pub(crate) fn zvarint(&mut self) -> Result<i64> {
        let raw = self.varint()?;
        Ok((raw >> 1) as i64 ^ -((raw & 1) as i64))
    }

    pub(crate) fn ovarint(&mut self) -> Result<Option<u64>> {
        Ok(self.varint()?.checked_sub(1))
    }

    /// A count of items that each take at least `min_bytes` bytes: bounded by
    /// `max` and by the data left, so a forged count cannot force a huge allocation.
    pub(crate) fn count(&mut self, max: usize, min_bytes: usize) -> Result<usize> {
        let count = self.varint()?;
        if count > max as u64 {
            return Err(Error::Invalid("count exceeds limit"));
        }
        let count = count as usize;
        if count.saturating_mul(min_bytes) > self.remaining() {
            return Err(Error::Truncated);
        }
        Ok(count)
    }

    pub(crate) fn len_bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let len = self.varint()?;
        if len > max as u64 {
            return Err(Error::Invalid("length exceeds limit"));
        }
        self.take(len as usize)
    }

    /// Read `count` front-coded names, checking that they are strictly
    /// increasing and that every shared prefix is maximal.
    pub(crate) fn names(&mut self, count: usize, max_len: usize) -> Result<Vec<Vec<u8>>> {
        let mut names: Vec<Vec<u8>> = Vec::with_capacity(count);
        for _ in 0..count {
            let previous = names.last().map(Vec::as_slice).unwrap_or_default();
            let shared = self.varint()?;
            if shared > previous.len() as u64 {
                return Err(Error::Invalid(
                    "shared prefix longer than the previous name",
                ));
            }
            let shared = shared as usize;
            let suffix = self.len_bytes(max_len)?;
            let Some(&first) = suffix.first() else {
                return Err(Error::NonCanonical("empty name suffix"));
            };
            if let Some(&next) = previous.get(shared) {
                if next == first {
                    return Err(Error::NonCanonical("shared prefix is not maximal"));
                }
                if first < next {
                    return Err(Error::Invalid("names are not strictly increasing"));
                }
            }
            if shared + suffix.len() > max_len {
                return Err(Error::Invalid("name too long"));
            }
            let mut name = Vec::with_capacity(shared + suffix.len());
            name.extend_from_slice(&previous[..shared]);
            name.extend_from_slice(suffix);
            names.push(name);
        }
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        put_varint(&mut out, value);
        out
    }

    #[test]
    fn varint_round_trip() {
        for value in [
            0,
            1,
            127,
            128,
            300,
            16_383,
            16_384,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let bytes = encode(value);
            let mut reader = Reader::new(&bytes);
            assert_eq!(reader.varint().unwrap(), value);
            reader.finish().unwrap();
        }
        assert_eq!(encode(300), [0xac, 0x02]);
        assert_eq!(encode(u64::MAX).len(), 10);
    }

    #[test]
    fn varint_rejects_non_canonical() {
        let cases: [&[u8]; 4] = [
            &[0x80, 0x00],
            &[0xff, 0x80, 0x00],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02],
            &[0x80; 11],
        ];
        for bytes in cases {
            assert!(
                matches!(Reader::new(bytes).varint(), Err(Error::NonCanonical(_))),
                "{bytes:x?}"
            );
        }
        assert_eq!(Reader::new(&[0x80]).varint(), Err(Error::Truncated));
    }

    #[test]
    fn zigzag() {
        for value in [0, -1, 1, -2, i64::MIN, i64::MAX, 1_700_000_000_000_000_000] {
            let mut out = Vec::new();
            put_zvarint(&mut out, value);
            assert_eq!(Reader::new(&out).zvarint().unwrap(), value);
        }
        let mut out = Vec::new();
        put_zvarint(&mut out, -1);
        assert_eq!(out, [0x01]);
    }

    #[test]
    fn names_reject_non_maximal_prefix() {
        // "ab", then "ac" coded with shared = 0 instead of 1.
        let bytes = [0x00, 0x02, b'a', b'b', 0x00, 0x02, b'a', b'c'];
        assert_eq!(
            Reader::new(&bytes).names(2, 16),
            Err(Error::NonCanonical("shared prefix is not maximal"))
        );
        let bytes = [0x00, 0x02, b'a', b'b', 0x01, 0x01, b'c'];
        assert_eq!(
            Reader::new(&bytes).names(2, 16).unwrap(),
            [b"ab".to_vec(), b"ac".to_vec()]
        );
    }
}
