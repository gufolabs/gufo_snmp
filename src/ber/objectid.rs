// ------------------------------------------------------------------------
// Gufo SNMP: BER OBJECT IDENTIFIER Class
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{BerDecoder, BerEncoder, BerHeader, TAG_OBJECT_ID, Tag};
use crate::buf::{Arena, Buffer};
use crate::error::{SnmpError, SnmpResult};
use pyo3::types::PyString;
use pyo3::{Bound, IntoPyObject, PyAny, Python};
use std::borrow::Cow;

// Object identifier type
// According RFC-1442 pp 7.1.3:
// Any instance of this type may have at most
// 128 sub-identifiers.  Further, each sub-identifier must not
// exceed the value 2^32-1 (4294967295 decimal).
// We store raw BER encoding, using CoW to hold both owned or borrowed values.
#[derive(Debug, PartialEq, Clone)]
pub struct SnmpOid<'a>(pub(crate) Cow<'a, [u8]>);

impl From<Vec<u8>> for SnmpOid<'_> {
    fn from(value: Vec<u8>) -> Self {
        SnmpOid(Cow::Owned(value))
    }
}

impl<'a> BerDecoder<'a> for SnmpOid<'a> {
    const ALLOW_PRIMITIVE: bool = true;
    const ALLOW_CONSTRUCTED: bool = false;
    const TAG: Tag = TAG_OBJECT_ID;

    // Implement X.690 pp 8.19: Encoding of an object identifier value
    fn decode(i: &'a [u8], h: &BerHeader) -> SnmpResult<Self> {
        Ok(SnmpOid(Cow::Borrowed(&i[..h.length])))
    }
}

impl BerEncoder for SnmpOid<'_> {
    fn push_ber(&self, buf: &mut Buffer) -> SnmpResult<()> {
        buf.push(&self.0)?;
        buf.push_tag_len(TAG_OBJECT_ID, self.0.len())
    }
}
impl<'py> IntoPyObject<'py> for &SnmpOid<'_> {
    type Target = PyAny;
    type Output = Bound<'py, Self::Target>;
    type Error = SnmpError;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok(self.to_pystring(py)?.into_any())
    }
}

impl SnmpOid<'_> {
    // Check oid is contained within
    #[inline]
    pub fn starts_with(&self, oid: &SnmpOid) -> bool {
        oid.0.starts_with(&self.0)
    }

    /// Parse a dotted-decimal OID string into BER form,
    /// allocating the result in the session arena. Zero heap
    /// allocations; the OID outlives the current arena epoch.
    pub fn try_from_in<'a>(value: &str, arena: &'a Arena) -> SnmpResult<SnmpOid<'a>> {
        // The BER form is always shorter than the dotted form
        let raw = arena.alloc_write(value.len(), |buf| encode_oid_into(value, buf))?;
        Ok(SnmpOid(Cow::Borrowed(raw)))
    }

    /// Copy already-parsed BER OID bytes into the session arena.
    pub fn from_bytes_in<'a>(bytes: &[u8], arena: &'a Arena) -> SnmpResult<SnmpOid<'a>> {
        let raw = arena.alloc_fill(bytes.len(), |b| b.copy_from_slice(bytes))?;
        Ok(SnmpOid(Cow::Borrowed(raw)))
    }

    /// Convert the OID to a Python string, formatting the
    /// dotted form into a stack scratch buffer. Only OIDs
    /// whose dotted form exceeds the scratch (well beyond
    /// any real-world MIB OID) fall back to a heap `String`.
    pub fn to_pystring<'py>(&self, py: Python<'py>) -> SnmpResult<Bound<'py, PyAny>> {
        const SCRATCH: usize = 512;
        let mut buf = [0u8; SCRATCH];
        let pos = {
            let mut w = ByteWriter {
                pos: 0,
                buf: &mut buf,
            };
            match write_dotted(&self.0, &mut w) {
                Ok(()) => w.pos,
                Err(_) => {
                    // Dotted form overflows the scratch buffer:
                    // fall back to a heap `String`
                    let s = String::try_from(self)?;
                    return Ok(PyString::new(py, &s).into_any());
                }
            }
        };
        // SAFETY: `write_dotted` writes ASCII digits and dots only
        let s = unsafe { core::str::from_utf8_unchecked(&buf[..pos]) };
        Ok(PyString::new(py, s).into_any())
    }
}

impl TryFrom<&SnmpOid<'_>> for String {
    type Error = SnmpError;

    fn try_from(value: &SnmpOid) -> Result<Self, Self::Error> {
        let mut r = String::with_capacity(value.0.len() * 5);
        write_dotted(&value.0, &mut r).map_err(|_| SnmpError::InvalidData)?;
        Ok(r)
    }
}

/// Write the dotted-decimal form of a BER-encoded OID to `w`.
/// The first (combined) subelement is split into the two
/// arc 0/1 values; remaining bytes are 7-bit groups.
fn write_dotted(oid: &[u8], w: &mut impl std::fmt::Write) -> std::fmt::Result {
    let mut iter = oid.iter();
    // First two subelements
    let first = iter.next().ok_or(std::fmt::Error)?;
    write!(w, "{}.{}", first / 40, first % 40)?;
    let mut b = 0u32;
    for c in iter {
        b = (b << 7) + ((*c as u32) & 0x7f);
        if c & 0x80 == 0 {
            write!(w, ".{}", b)?;
            b = 0;
        }
    }
    Ok(())
}

/// A byte buffer that implements `fmt::Write`; used for the
/// allocation-free OID-to-string path under the GIL.
struct ByteWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}
impl std::fmt::Write for ByteWriter<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let b = s.as_bytes();
        let end = self.pos + b.len();
        if end > self.buf.len() {
            return Err(std::fmt::Error);
        }
        self.buf[self.pos..end].copy_from_slice(b);
        self.pos = end;
        Ok(())
    }
    fn write_char(&mut self, c: char) -> std::fmt::Result {
        if c.is_ascii() && self.pos < self.buf.len() {
            self.buf[self.pos] = c as u8;
            self.pos += 1;
            Ok(())
        } else {
            self.write_str(c.encode_utf8(&mut [0; 4]))
        }
    }
}

struct OidSubelementIterator<'a>(core::str::Split<'a, &'a str>);

impl<'a> OidSubelementIterator<'a> {
    pub fn new(oid: &'a str) -> Self {
        Self(oid.split("."))
    }
}

impl Iterator for OidSubelementIterator<'_> {
    type Item = Result<u32, SnmpError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .next()
            .map(|part| part.parse::<u32>().map_err(|_| SnmpError::InvalidData))
    }
}

impl TryFrom<&str> for SnmpOid<'_> {
    type Error = SnmpError;
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        // The BER form is always shorter than the dotted form
        let mut vec = vec![0u8; value.len()];
        let used = encode_oid_into(value, &mut vec)?;
        vec.truncate(used);
        Ok(SnmpOid(Cow::Owned(vec)))
    }
}

/// Encode a dotted-decimal OID string into BER form in `buf`;
/// returns the number of bytes written. The BER form is always
/// shorter than the dotted form, so a buffer of `value.len()`
/// bytes is sufficient.
pub(crate) fn encode_oid_into(value: &str, buf: &mut [u8]) -> SnmpResult<usize> {
    // Subelements iterator
    let mut iter = OidSubelementIterator::new(value);
    // Get first two subelements
    let first = iter.next().ok_or(SnmpError::InvalidData)??.min(6) as u8;
    let second = iter.next().ok_or(SnmpError::InvalidData)??.min(39) as u8;
    let mut pos = 0usize;
    buf.get_mut(pos).ok_or(SnmpError::OutOfBuffer)?;
    buf[pos] = 40 * first + second;
    pos += 1;
    // Push other elements
    for sr in iter {
        pos = push_sub_id(buf, pos, sr?)?;
    }
    // Done
    Ok(pos)
}

/// Append the base-128 encoding of `sub_id` at `pos`;
/// returns the new position.
fn push_sub_id(buf: &mut [u8], pos: usize, sub_id: u32) -> SnmpResult<usize> {
    let n = if sub_id <= 0x7F {
        1
    } else if sub_id <= 0x3FFF {
        2
    } else if sub_id <= 0x1F_FFFF {
        3
    } else if sub_id <= 0x0FFF_FFFF {
        4
    } else {
        5
    };
    let end = pos
        .checked_add(n)
        .filter(|e| *e <= buf.len())
        .ok_or(SnmpError::OutOfBuffer)?;
    match n {
        1 => buf[pos..end].copy_from_slice(&[sub_id as u8]),
        2 => buf[pos..end].copy_from_slice(&[((sub_id >> 7) as u8) | 0x80, (sub_id as u8) & 0x7F]),
        3 => buf[pos..end].copy_from_slice(&[
            ((sub_id >> 14) as u8) | 0x80,
            (((sub_id >> 7) as u8) & 0x7F) | 0x80,
            (sub_id as u8) & 0x7F,
        ]),
        4 => buf[pos..end].copy_from_slice(&[
            ((sub_id >> 21) as u8) | 0x80,
            (((sub_id >> 14) as u8) & 0x7F) | 0x80,
            (((sub_id >> 7) as u8) & 0x7F) | 0x80,
            (sub_id as u8) & 0x7F,
        ]),
        _ => buf[pos..end].copy_from_slice(&[
            ((sub_id >> 28) as u8) | 0x80,
            (((sub_id >> 21) as u8) & 0x7F) | 0x80,
            (((sub_id >> 14) as u8) & 0x7F) | 0x80,
            (((sub_id >> 7) as u8) & 0x7F) | 0x80,
            (sub_id as u8) & 0x7F,
        ]),
    }
    Ok(end)
}

impl From<&SnmpOid<'_>> for Vec<u8> {
    fn from(value: &SnmpOid<'_>) -> Self {
        value.0.to_vec().clone()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use test_case::test_case;

    #[test]
    fn test_parse_ber() -> SnmpResult<()> {
        let data = [0x6u8, 0x8, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00];
        let expected = [43, 6, 1, 2, 1, 1, 5, 0];
        let (tail, v) = SnmpOid::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        match v.0 {
            Cow::Borrowed(x) => assert_eq!(x, &expected),
            Cow::Owned(_) => panic!("borrowed value expected"),
        };
        Ok(())
    }
    #[test]
    fn test_encode() -> SnmpResult<()> {
        let mut buf = Buffer::default();
        let oid = SnmpOid::try_from("1.3.6.999.3")?;
        let expected = [6u8, 5, 0x2b, 0x06, 0x87, 0x67, 0x3];
        oid.push_ber(&mut buf)?;
        assert_eq!(buf.data(), &expected);
        Ok(())
    }
    #[test]
    fn test_encode_decode() -> SnmpResult<()> {
        let mut buf = Buffer::default();
        let oid = SnmpOid::try_from("1.3.6.999.3")?;
        oid.push_ber(&mut buf)?;
        let (_, oid2) = SnmpOid::from_ber(buf.data())?;
        assert_eq!(oid, oid2);
        Ok(())
    }

    #[test_case("1.3.6.999.3", vec![43, 6, 135, 103, 3]; "1")]
    #[test_case("1.3.6.1.2.1.1.5.0", vec![43, 6, 1, 2, 1, 1, 5, 0]; "2")]
    fn test_try_from_str(data: &str, expected: Vec<u8>) -> SnmpResult<()> {
        let oid = SnmpOid::try_from(data)?;
        assert_eq!(oid.0, expected);
        Ok(())
    }

    #[test_case("1.3.6", "1.3", false; "1")]
    #[test_case("1.3.6", "1.2.5", false; "2")]
    #[test_case("1.3.6", "1.3.6.1.5", true; "3")]
    fn test_starts_with(x: &str, y: &str, expected: bool) -> SnmpResult<()> {
        let oid1 = SnmpOid::try_from(x)?;
        let oid2 = SnmpOid::try_from(y)?;
        assert_eq!(oid1.starts_with(&oid2), expected);
        Ok(())
    }

    #[test_case(vec![43, 6], "1.3.6"; "1")]
    #[test_case(vec![43, 6, 135, 103, 3], "1.3.6.999.3"; "2")]
    #[test_case(vec![43, 6, 1, 2, 1, 1, 5, 0], "1.3.6.1.2.1.1.5.0"; "3")]
    fn test_to_string(data: Vec<u8>, expected: &str) -> SnmpResult<()> {
        let oid = SnmpOid::from(data);
        let s = String::try_from(&oid)?;
        assert_eq!(s, expected);
        Ok(())
    }

    #[test_case("1.3.6.999.3"; "1")]
    #[test_case("1.3.6.1.2.1.1.5.0"; "2")]
    #[test_case("1.3.6.4294967295"; "3")]
    fn test_try_from_in(data: &str) -> SnmpResult<()> {
        let arena = Arena::default();
        let arena_oid = SnmpOid::try_from_in(data, &arena)?;
        let vec_oid = SnmpOid::try_from(data)?;
        assert_eq!(arena_oid, vec_oid);
        // Arena-backed storage must be borrowed, not owned
        assert!(matches!(arena_oid.0, Cow::Borrowed(_)));
        Ok(())
    }

    #[test_case("1.3.6.999.3"; "1")]
    #[test_case("1.3.6.1.2.1.1.5.0"; "2")]
    fn test_write_dotted_bytes(data: &str) -> SnmpResult<()> {
        let oid = SnmpOid::try_from(data)?;
        let s = String::try_from(&oid)?;
        // The stack byte-writer must produce the same output
        let mut buf = [0u8; 256];
        let mut w = ByteWriter {
            pos: 0,
            buf: &mut buf,
        };
        write_dotted(&oid.0, &mut w).map_err(|_| SnmpError::InvalidData)?;
        let pos = w.pos;
        assert_eq!(&buf[..pos], s.as_bytes());
        Ok(())
    }

    #[test]
    fn test_write_dotted_overflow() -> SnmpResult<()> {
        // 4-byte input can never fit a 1-byte scratch buffer
        let oid = SnmpOid::try_from("1.3.6.1.2.1.1.5.0")?;
        let mut buf = [0u8; 1];
        let mut w = ByteWriter {
            pos: 0,
            buf: &mut buf,
        };
        assert!(write_dotted(&oid.0, &mut w).is_err());
        Ok(())
    }

    #[test]
    fn test_encode_into_exact_capacity() -> SnmpResult<()> {
        // `value.len()` must always be enough capacity
        let data = "1.3.6.1.2.1.1.5.0";
        let mut buf = [0u8; 16];
        let used = encode_oid_into(data, &mut buf)?;
        let oid = SnmpOid::try_from(data)?;
        assert_eq!(&buf[..used], oid.0.as_ref());
        Ok(())
    }

    #[test]
    fn test_from_bytes_in() -> SnmpResult<()> {
        let arena = Arena::default();
        let oid = SnmpOid::try_from("1.3.6.1.2.1")?;
        let copy = SnmpOid::from_bytes_in(&oid.0, &arena)?;
        assert_eq!(copy, oid);
        // Different base: the copy lives in the arena, not
        // sharing storage with the original
        assert_ne!(copy.0.as_ref().as_ptr(), oid.0.as_ref().as_ptr());
        Ok(())
    }
}
