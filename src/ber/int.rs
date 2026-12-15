// ------------------------------------------------------------------------
// Gufo SNMP: BER INTEGER Class
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{BerDecoder, BerEncoder, BerHeader, TAG_INT, Tag};
use crate::buf::Buffer;
use crate::error::{SnmpError, SnmpResult};
use pyo3::{Bound, IntoPyObject, PyAny, Python};
use std::cmp::Ordering;

pub struct SnmpInt(i64);

impl<'a> BerDecoder<'a> for SnmpInt {
    const ALLOW_PRIMITIVE: bool = true;
    const ALLOW_CONSTRUCTED: bool = false;
    const TAG: Tag = TAG_INT;

    // Implement X.690 pp 8.3: Encoding of an integer value
    fn decode(i: &'a [u8], h: &BerHeader) -> SnmpResult<Self> {
        let content = &i[..h.length.min(i.len())];
        if content.is_empty() {
            return Ok(SnmpInt(0));
        }
        // The last eight octets carry the value; everything before
        // must be redundant sign extension (non-minimal encoding).
        let (prefix, rest) = content.split_at(content.len().saturating_sub(8));
        let sign_byte: u8 = if rest[0] & 0x80 != 0 { 0xff } else { 0x00 };
        if !prefix.iter().all(|&b| b == sign_byte) {
            return Err(SnmpError::InvalidData);
        }
        let mut v: u64 = 0;
        for &b in rest {
            v = (v << 8) | u64::from(b);
        }
        let value: i64 = if rest.len() == 8 || rest[0] & 0x80 == 0 {
            v as i64
        } else {
            (v as i64) - (1i64 << (8 * rest.len()))
        };
        Ok(SnmpInt(value))
    }
}

const ZERO_BER: [u8; 3] = [TAG_INT, 1, 0];

impl BerEncoder for SnmpInt {
    fn push_ber(&self, buf: &mut Buffer) -> SnmpResult<()> {
        match self.0.cmp(&0) {
            Ordering::Equal => buf.push(&ZERO_BER),
            Ordering::Greater => {
                let start = buf.len();
                // Write body
                let mut left = self.0;
                loop {
                    buf.push_u8((left & 0xff) as u8)?;
                    if left < 0xff {
                        if left & 0x80 == 0x80 {
                            // Highest bit is 1
                            // push leading zero
                            buf.push_u8(0)?;
                        }
                        break;
                    }
                    left >>= 8;
                }
                // Write length
                buf.push_tag_len(TAG_INT, buf.len() - start)
            }
            Ordering::Less => {
                let start = buf.len();
                // Two's-complement bytes, low to high, until the
                // value equals the sign extension of the byte
                // just pushed (that byte's MSB is set, so the
                // content is minimal)
                let mut v = self.0 as u64;
                loop {
                    let b = v & 0xff;
                    buf.push_u8(b as u8)?;
                    if v == (b as i8 as i64) as u64 {
                        break;
                    }
                    v = (v as i64 >> 8) as u64;
                }
                // Write tag and length
                buf.push_tag_len(TAG_INT, buf.len() - start)
            }
        }
    }
}

impl From<i64> for SnmpInt {
    fn from(value: i64) -> Self {
        SnmpInt(value)
    }
}

impl From<SnmpInt> for u8 {
    fn from(value: SnmpInt) -> Self {
        value.0 as u8
    }
}

impl From<SnmpInt> for i64 {
    fn from(value: SnmpInt) -> Self {
        value.0
    }
}

impl SnmpInt {
    pub fn is_zero(&self) -> bool {
        self.0 == 0
    }
}

impl<'py> IntoPyObject<'py> for &SnmpInt {
    type Target = PyAny;
    type Output = Bound<'py, Self::Target>;
    type Error = SnmpError;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok(self.0.into_pyobject(py)?.into_any())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ber() -> SnmpResult<()> {
        let data = [
            vec![2u8, 1, 0],              // 0
            vec![2, 0],                   // 0
            vec![2, 1, 1],                // 1
            vec![2, 1, 0x7f],             // 127
            vec![2, 2, 0, 0x80],          // 128
            vec![2, 2, 1, 0],             // 256
            vec![2, 1, 0x80],             // -128
            vec![2, 2, 0xff, 0x7f],       // -129
            vec![2, 3, 0xff, 0, 1],       // -65535
            vec![2, 2, 0x20, 0x85],       // 0x2085
            vec![2, 3, 0x20, 0x85, 0x11], // 0x208511
        ];
        let expected = [
            0i64, 0, 1, 127, 128, 256, -128, -129, -65535, 0x2085, 0x208511,
        ];
        for i in 0..data.len() {
            let (tail, v) = SnmpInt::from_ber(&data[i])?;
            assert_eq!(v.0, expected[i]);
            assert_eq!(tail.len(), 0);
        }
        Ok(())
    }

    // A 9-octet INTEGER cannot be represented in i64: must error, not truncate.
    #[test]
    fn test_int_too_long() -> SnmpResult<()> {
        let data = [2u8, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert!(SnmpInt::from_ber(&data).is_err());
        Ok(())
    }

    // An 8-octet negative INTEGER (i64::MIN) must not overflow the sign shift
    // (`1 << 64` would panic); the accumulator is already sign-extended.
    #[test]
    fn test_int_full_width() -> SnmpResult<()> {
        let (tail, v) = SnmpInt::from_ber(&[2u8, 8, 0x80, 0, 0, 0, 0, 0, 0, 0])?;
        assert_eq!(tail.len(), 0);
        assert_eq!(v.0, i64::MIN);
        let (tail, v) =
            SnmpInt::from_ber(&[2u8, 8, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])?;
        assert_eq!(tail.len(), 0);
        assert_eq!(v.0, i64::MAX);
        Ok(())
    }

    #[test]
    fn test_encode() -> SnmpResult<()> {
        let mut buf = Buffer::default();
        let data = [
            0i64,
            1,
            127,
            128,
            256,
            -128,
            -129,
            -65535,
            -1,
            -256,
            -16777216,
            -32767,   // Corrupted band: (127 * 2^16, 128 * 2^16)
            -8388607, // Corrupted band: (127 * 2^24, 128 * 2^24)
            i64::MIN,
        ];
        let expected = [
            vec![2u8, 1, 0],                       // 0
            vec![2, 1, 1],                         // 1
            vec![2, 1, 0x7f],                      // 127
            vec![2, 2, 0, 0x80],                   // 128
            vec![2, 2, 1, 0],                      // 256
            vec![2, 1, 0x80],                      // -128
            vec![2, 2, 0xff, 0x7f],                // -129
            vec![2, 3, 0xff, 0, 1],                // -65535
            vec![2, 1, 0xff],                      // -1
            vec![2, 2, 0xff, 0],                   // -256
            vec![2, 4, 0xff, 0, 0, 0],             // -16777216
            vec![2, 2, 0x80, 0x01],                // -32767
            vec![2, 3, 0x80, 0, 0x01],             // -8388607
            vec![2, 8, 0x80, 0, 0, 0, 0, 0, 0, 0], // i64::MIN
        ];
        for i in 0..data.len() {
            let si: SnmpInt = data[i].into();
            buf.reset();
            si.push_ber(&mut buf)?;
            assert_eq!(buf.data(), &expected[i]);
        }
        Ok(())
    }

    // i64::MIN sign-extended to 9 octets: still decodes to i64::MIN.
    #[test]
    fn test_sign_extended() -> SnmpResult<()> {
        let data: [u8; 11] = [
            0x02, 0x09, 0xff, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let (tail, n) = SnmpInt::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        assert_eq!(n.0, i64::MIN);
        Ok(())
    }

    // Non-minimal (leading-zero) encoding of 42 (5 octets): still 42.
    #[test]
    fn test_leading_zero_padding() -> SnmpResult<()> {
        let data: [u8; 7] = [0x02, 0x05, 0x00, 0x00, 0x00, 0x00, 0x2a];
        let (tail, n) = SnmpInt::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        assert_eq!(n.0, 42);
        Ok(())
    }

    // A 9-octet INTEGER whose prefix contradicts the sign of the
    // significant part (equals i64::MIN - 1) must be rejected.
    #[test]
    fn test_sign_mismatch() -> SnmpResult<()> {
        let data: [u8; 11] = [
            0x02, 0x09, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert!(SnmpInt::from_ber(&data).is_err());
        Ok(())
    }
}
