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
            let mut w = ByteSink {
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
        // Worst case is 11 chars per 5-byte sub-identifier
        // (10 digits + dot), i.e. 2.2 per BER byte; 3 per byte
        // leaves headroom for the combined first arc
        let mut v = Vec::with_capacity(value.0.len() * 3 + 3);
        write_dotted(&value.0, &mut VecSink { v: &mut v }).map_err(|_| SnmpError::InvalidData)?;
        // SAFETY: `write_dotted` writes ASCII digits and dots only
        Ok(unsafe { String::from_utf8_unchecked(v) })
    }
}

/// Emit the base-10 digits of `v` to `w` using 4-digit chunks:
/// one division per chunk instead of one per digit.
#[inline]
fn write_u32(mut v: u32, w: &mut impl DottedSink) -> std::fmt::Result {
    let mut tmp = [0u8; 10];
    let mut i = tmp.len();
    while v >= 10_000 {
        i -= 4;
        let chunk = v % 10_000;
        tmp[i] = b'0' + (chunk / 1000) as u8;
        tmp[i + 1] = b'0' + (chunk / 100 % 10) as u8;
        tmp[i + 2] = b'0' + (chunk / 10 % 10) as u8;
        tmp[i + 3] = b'0' + (chunk % 10) as u8;
        v /= 10_000;
    }
    // The leading chunk is shorter and may have leading zeroes
    if v >= 1_000 {
        i -= 4;
        tmp[i] = b'0' + (v / 1000) as u8;
        tmp[i + 1] = b'0' + (v / 100 % 10) as u8;
        tmp[i + 2] = b'0' + (v / 10 % 10) as u8;
        tmp[i + 3] = b'0' + (v % 10) as u8;
    } else if v >= 100 {
        i -= 3;
        tmp[i] = b'0' + (v / 100) as u8;
        tmp[i + 1] = b'0' + (v / 10 % 10) as u8;
        tmp[i + 2] = b'0' + (v % 10) as u8;
    } else if v >= 10 {
        i -= 2;
        tmp[i] = b'0' + (v / 10) as u8;
        tmp[i + 1] = b'0' + (v % 10) as u8;
    } else {
        i -= 1;
        tmp[i] = b'0' + v as u8;
    }
    w.push_all(&tmp[i..])
}

/// Write the dotted-decimal form of a BER-encoded OID to `w`.
/// The first (combined) subelement is split into the two
/// arc 0/1 values; remaining bytes are 7-bit groups.
fn write_dotted(oid: &[u8], w: &mut impl DottedSink) -> std::fmt::Result {
    let mut iter = oid.iter().copied();
    // First combined arc: 40*a + b, a in 0..=2, b in 0..=39
    let first = iter.next().ok_or(std::fmt::Error)?;
    w.push(b'0' + first / 40)?;
    w.push(b'.')?;
    write_u32(first as u32 % 40, w)?;
    let mut v = 0u32;
    let mut nbytes = 0usize;
    let mut first_group = 0u32;
    for c in iter {
        let g = (c & 0x7f) as u32;
        if nbytes == 0 {
            first_group = g;
            nbytes = 1;
        } else {
            nbytes += 1;
        }
        // Wrapping is fine: out-of-range values are rejected
        // below before anything is printed
        v = (v << 7) | g;
        if c & 0x80 == 0 {
            // A sub-identifier is limited to 5 base-128 bytes
            // and 2^32 - 1 (RFC 1442); a 5-byte value whose
            // first group exceeds 15 does not fit into `u32`
            if nbytes > 5 || (nbytes == 5 && first_group > 0x0F) {
                return Err(std::fmt::Error);
            }
            w.push(b'.')?;
            write_u32(v, w)?;
            v = 0;
            nbytes = 0;
        }
    }
    // Reject a dangling trailing continuation byte
    if nbytes > 0 {
        return Err(std::fmt::Error);
    }
    Ok(())
}

/// A sink for the dotted-decimal OID form. The generic bound
/// is monomorphized, so all sink operations inline.
trait DottedSink {
    fn push(&mut self, b: u8) -> std::fmt::Result;
    #[inline]
    fn push_all(&mut self, s: &[u8]) -> std::fmt::Result {
        for &b in s {
            self.push(b)?;
        }
        Ok(())
    }
}

/// A stack byte buffer with a write cursor; used for the
/// allocation-free OID-to-string path under the GIL.
struct ByteSink<'a> {
    buf: &'a mut [u8],
    pos: usize,
}
impl DottedSink for ByteSink<'_> {
    #[inline]
    fn push(&mut self, b: u8) -> std::fmt::Result {
        let p = self
            .pos
            .checked_add(1)
            .filter(|p| *p <= self.buf.len())
            .ok_or(std::fmt::Error)?;
        self.buf[self.pos] = b;
        self.pos = p;
        Ok(())
    }
    #[inline]
    fn push_all(&mut self, s: &[u8]) -> std::fmt::Result {
        let end = self
            .pos
            .checked_add(s.len())
            .filter(|e| *e <= self.buf.len())
            .ok_or(std::fmt::Error)?;
        self.buf[self.pos..end].copy_from_slice(s);
        self.pos = end;
        Ok(())
    }
}

/// A pre-reserved `Vec<u8>` for the heap fallback path.
struct VecSink<'a> {
    v: &'a mut Vec<u8>,
}
impl DottedSink for VecSink<'_> {
    #[inline]
    fn push(&mut self, b: u8) -> std::fmt::Result {
        // Capacity is reserved by the caller: no reallocation
        self.v.push(b);
        Ok(())
    }
}

/// Parse one dotted arc of `s` starting at `i`; returns
/// (arc, end), where `end` is the index past the last digit.
/// Empty arcs, non-digit characters and leading zeroes are
/// rejected; the arc must fit into a `u32` (RFC 1442).
fn parse_arc(s: &[u8], mut i: usize) -> SnmpResult<(u32, usize)> {
    let n = s.len();
    let start = i;
    while i < n && s[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        // Empty arc
        return Err(SnmpError::InvalidData);
    }
    if i - start > 1 && s[start] == b'0' {
        // Leading zero
        return Err(SnmpError::InvalidData);
    }
    // More than 10 digits cannot fit a `u32`
    if i - start > 10 {
        return Err(SnmpError::InvalidData);
    }
    let mut v = 0u64;
    for &c in &s[start..i] {
        v = v * 10 + u64::from(c - b'0');
    }
    let v = u32::try_from(v).map_err(|_| SnmpError::InvalidData)?;
    Ok((v, i))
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
    let s = value.as_bytes();
    let n = s.len();
    // A trailing dot leaves an empty final arc
    if s.last() == Some(&b'.') {
        return Err(SnmpError::InvalidData);
    }
    let mut i = 0usize;
    // The first sub-identifier: 0, 1 or 2 (X.690 8.19); a dot
    // must follow
    let (first, end) = parse_arc(s, i)?;
    if end >= n || s[end] != b'.' || first > 2 {
        return Err(SnmpError::InvalidData);
    }
    i = end + 1;
    // The second sub-identifier: 0..=39; a dot follows unless
    // the OID has exactly two arcs
    let (second, end) = parse_arc(s, i)?;
    if second > 39 || (end < n && s[end] != b'.') {
        return Err(SnmpError::InvalidData);
    }
    i = end + 1;
    let mut out = 0usize;
    buf.get_mut(out).ok_or(SnmpError::OutOfBuffer)?;
    // Combined first arc: 40 * first + second, at most 40 * 2 + 39
    // = 119 thanks to the range checks above
    buf[out] = (40u32 * first + second) as u8;
    out += 1;
    // The remaining sub-identifiers
    while i < n {
        let (arc, end) = parse_arc(s, i)?;
        if end < n && s[end] != b'.' {
            return Err(SnmpError::InvalidData);
        }
        out = push_sub_id(buf, out, arc)?;
        i = end + 1;
    }
    // Done
    Ok(out)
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
    #[test_case("2.39", vec![119]; "combined arc high but fits")]
    fn test_try_from_str(data: &str, expected: Vec<u8>) -> SnmpResult<()> {
        let oid = SnmpOid::try_from(data)?;
        assert_eq!(oid.0, expected);
        Ok(())
    }

    // The first arc must be 0..=2 and the second 0..=39
    // (X.690 8.19); out-of-range arcs are rejected, not clamped
    #[test]
    fn test_try_from_str_arc_range() {
        assert!(SnmpOid::try_from("3.0").is_err());
        assert!(SnmpOid::try_from("9.0").is_err());
        assert!(SnmpOid::try_from("7.1").is_err());
        assert!(SnmpOid::try_from("1.40").is_err());
        assert!(SnmpOid::try_from("2.39").is_ok());
        assert!(SnmpOid::try_from("0.0").is_ok());
    }

    // Malformed dotted strings are rejected
    #[test]
    fn test_try_from_str_malformed() {
        for s in [
            "",
            "1",
            "1.",
            "1.3.",
            ".1.3",
            "1..3",
            "1.3.01",
            "1.3.6g",
            "1.3.g6",
            "1.3.4294967296",
            "1.3.12345678901",
        ] {
            assert!(SnmpOid::try_from(s).is_err(), "{s}");
        }
        // Valid forms
        for s in ["1.3", "2.39", "1.3.6", "1.3.4294967295"] {
            assert!(SnmpOid::try_from(s).is_ok(), "{s}");
        }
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
        // The stack byte-sink must produce the same output
        let mut buf = [0u8; 256];
        let mut w = ByteSink {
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
        // 8-byte input can never fit a 1-byte scratch buffer
        let oid = SnmpOid::try_from("1.3.6.1.2.1.1.5.0")?;
        let mut buf = [0u8; 1];
        let mut w = ByteSink {
            pos: 0,
            buf: &mut buf,
        };
        assert!(write_dotted(&oid.0, &mut w).is_err());
        Ok(())
    }

    #[test]
    fn test_write_dotted_truncated() -> SnmpResult<()> {
        // Dangling trailing continuation byte must be rejected
        let oid = SnmpOid::from(vec![43u8, 6, 0x87]);
        assert!(String::try_from(&oid).is_err());
        Ok(())
    }

    #[test]
    fn test_write_dotted_max_subid() -> SnmpResult<()> {
        // 2^32 - 1 is the largest representable sub-identifier
        let oid = SnmpOid::from(vec![43u8, 6, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F]);
        let s = String::try_from(&oid)?;
        assert_eq!(s, "1.3.6.4294967295");
        Ok(())
    }

    // write_u32 chunk boundaries: 1-4 digit leads and 4-digit
    // chunks must render exactly as std::fmt does
    #[test]
    fn test_write_u32() -> SnmpResult<()> {
        for v in [
            0u32,
            1,
            9,
            10,
            99,
            100,
            999,
            1000,
            9999,
            10_000,
            12_345,
            99_999,
            100_000,
            1_000_000,
            9_999_999,
            12_345_678,
            99_999_999,
            123_456_789,
            u32::MAX,
        ] {
            let mut buf = [0u8; 16];
            let pos = {
                let mut w = ByteSink {
                    buf: &mut buf,
                    pos: 0,
                };
                write_u32(v, &mut w).map_err(|_| SnmpError::InvalidData)?;
                w.pos
            };
            let s = core::str::from_utf8(&buf[..pos]).unwrap();
            assert_eq!(s, v.to_string(), "value {v}");
        }
        Ok(())
    }

    #[test]
    fn test_write_dotted_subid_overflow() -> SnmpResult<()> {
        // A 5-byte sub-identifier beyond 2^32 - 1 must be rejected
        let oid = SnmpOid::from(vec![43u8, 6, 0xBF, 0xFF, 0xFF, 0xFF, 0x7F]);
        assert!(String::try_from(&oid).is_err());
        Ok(())
    }

    #[test]
    fn test_write_dotted_subid_too_long() -> SnmpResult<()> {
        // A sub-identifier in 6 or more base-128 bytes must be
        // rejected even if its value would fit into `u32`
        let oid = SnmpOid::from(vec![43u8, 6, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7F]);
        assert!(String::try_from(&oid).is_err());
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
