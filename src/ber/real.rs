// ------------------------------------------------------------------------
// Gufo SNMP: BER REAL Class
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{BerDecoder, BerHeader, TAG_REAL, Tag};
use crate::error::{SnmpError, SnmpResult};
use core::str::from_utf8;
use pyo3::{Bound, IntoPyObject, PyAny, Python};

pub struct SnmpReal(f64);

impl<'a> BerDecoder<'a> for SnmpReal {
    const ALLOW_PRIMITIVE: bool = true;
    const ALLOW_CONSTRUCTED: bool = false;
    const TAG: Tag = TAG_REAL;

    // Implement X.690 pp 8.5: Encoding of a real value
    fn decode(i: &'a [u8], h: &BerHeader) -> SnmpResult<Self> {
        // 8.5.2: If the real value is the value plus zero,
        // there shall be no contents octets in the encoding.
        if h.is_empty() {
            return Ok(SnmpReal(0.0));
        }
        // Contents are bounded by the header length; the rest of
        // the buffer belongs to the next TLV.
        let content = &i[..h.length.min(i.len())];
        // 8.5.6: Check encoding
        Ok(SnmpReal(match content[0] {
            f if f & 0x80 == 0x80 => {
                // 8.5.7: Binary encoding

                // Bits
                // 8 7 6 5 4 3 2 1
                // | | | | | | | |
                // | | | | | | +-+-> Format of the exponent
                // | | | | +-+-> Scaling Factor: 8.5.7.3
                // | | +-+-> Base: 8.5.7.2
                // | +-> Sign: 8.5.7.1
                // +-> 1

                // 8.5.7.4 Bits 2 to 1 of the first contents octet
                // shall encode the format of the exponent as follows:
                // 00 => 1-octet, 01 => 2-octet, 10 => 4-octet, 11 => reserved
                let ln = match f & 0x03 {
                    0 => 2,
                    1 => 3,
                    2 => 5,
                    _ => return Err(SnmpError::InvalidData),
                };
                // The exponent is a two's-complement integer
                let e = match content.get(1..ln).map(Self::parse_u32) {
                    Some(e) => e as i32,
                    None => return Err(SnmpError::InvalidData),
                };
                // Mantissa: an arbitrary-length unsigned integer,
                // accumulated in f64 (values beyond 53 bits round)
                let Some(mantissa) = content.get(ln..) else {
                    return Err(SnmpError::InvalidData);
                };
                let mut v: f64 = 0.0;
                for &b in mantissa {
                    v = v * 256.0 + f64::from(b);
                }
                // 8.5.7.3: Bits 4 to 3 of the first contents octet shall
                // encode the value of the binary scaling factor F
                // as an unsigned binary integer (the mantissa is
                // multiplied by 2^F).
                match (f & 0x0c) >> 2 {
                    0 => {}
                    1 => v *= 2.0,
                    2 => v *= 4.0,
                    3 => v *= 8.0,
                    _ => unreachable!(),
                }
                // 8.5.7.2: Bits 6 to 5 of the first contents octets
                // shall encode the value of the base B' as follows:
                // Bits6to5 => Base
                // 00 => base 2
                // 01 => base 10
                // 10 => base 16
                // 11 => Reserved for further editions of this Recommendation | International Standard.
                let base: f64 = match f & 0x30 {
                    0 => 2.0,
                    0x10 => 10.0,
                    0x20 => 16.0,
                    _ => return Err(SnmpError::InvalidData),
                };
                v *= base.powi(e);
                // 8.5.7.1: Bit 7 of the first contents octets
                // shall be 1 if S is –1 and 0 otherwise.
                if f & 0x40 == 0x40 {
                    v = -v
                }
                v
            }
            f if f & 0xc0 == 0 => {
                // 8.5.8: Decimal encoding
                // When decimal encoding is used (bits 8 to 7 = 00),
                // all the contents octets following the first contents
                // octet form a field, as the term is used in ISO 6093,
                // of a length chosen by the sender, and encoded according to ISO 6093.
                // The choice of ISO 6093 number representation is specified
                // by bits 6 to 1 of the first contents octet as follows:
                match f & 0x3f {
                    // ISO 6093 NR1/NR2/NR3: i.e. 456, 456.7, 4567e-1
                    1 | 2 | 3 => {
                        let s = from_utf8(&content[1..]).map_err(|_| SnmpError::InvalidData)?;
                        s.parse::<f64>().map_err(|_| SnmpError::InvalidData)?
                    }
                    _ => return Err(SnmpError::InvalidData),
                }
            }
            0b01000000 => f64::INFINITY,
            0b01000001 => f64::NEG_INFINITY,
            0b01000010 => f64::NAN,
            0b01000011 => -0.0,
            _ => return Err(SnmpError::InvalidData),
        }))
    }
}

impl SnmpReal {
    fn parse_u32(i: &[u8]) -> u32 {
        let mut v = 0u32;
        for &n in i.iter() {
            v = (v << 8) | (n as u32);
        }
        v
    }
}

impl<'py> IntoPyObject<'py> for &SnmpReal {
    type Target = PyAny;
    type Output = Bound<'py, Self::Target>;
    type Error = SnmpError;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok(self.0.into_pyobject(py)?.into_any())
    }
}

impl From<SnmpReal> for f64 {
    fn from(value: SnmpReal) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPSILON: f64 = 1e-10;
    #[test]
    fn test_parse_ber() -> SnmpResult<()> {
        let data = [
            vec![9u8, 0],
            // Decimal encoding
            vec![9u8, 4, 0x01, 0x34, 0x35, 0x36],       // NR1
            vec![9u8, 5, 0x01, 0x2d, 0x34, 0x35, 0x36], // NR1
            vec![9u8, 6, 0x02, 0x34, 0x35, 0x36, 0x2e, 0x37], // NR2
            vec![9u8, 7, 0x02, 0x2d, 0x34, 0x35, 0x36, 0x2e, 0x37], // NR2
            vec![9u8, 8, 0x03, 0x34, 0x35, 0x36, 0x37, 0x65, 0x2d, 0x31], // NR3
            vec![9u8, 9, 0x03, 0x2d, 0x34, 0x35, 0x36, 0x37, 0x65, 0x2d, 0x31], // NR3
            vec![9u8, 5, 0x03, 0x31, 0x45, 0x2b, 0x30], // NR3
            vec![9u8, 6, 0x03, 0x31, 0x35, 0x45, 0x2d, 0x31], // NR3
        ];
        let expected = [0.0, 456.0, -456.0, 456.7, -456.7, 456.7, -456.7, 1.0, 1.5];
        for i in 0..data.len() {
            let (tail, v) = SnmpReal::from_ber(&data[i])?;
            let diff = (v.0 - expected[i]).abs();
            assert!(diff < EPSILON);
            assert_eq!(tail.len(), 0);
        }
        Ok(())
    }
    #[test]
    fn test_inf() -> SnmpResult<()> {
        let data = [9u8, 1, 0x40];
        let (tail, v) = SnmpReal::from_ber(&data)?;
        assert_eq!(v.0, f64::INFINITY);
        assert_eq!(tail.len(), 0);
        Ok(())
    }
    #[test]
    fn test_neg_inf() -> SnmpResult<()> {
        let data = [9u8, 1, 0x41];
        let (tail, v) = SnmpReal::from_ber(&data)?;
        assert_eq!(v.0, f64::NEG_INFINITY);
        assert_eq!(tail.len(), 0);
        Ok(())
    }
    #[test]
    fn test_nan() -> SnmpResult<()> {
        let data = [9u8, 1, 0x42];
        let (tail, v) = SnmpReal::from_ber(&data)?;
        assert!(v.0.is_nan());
        assert_eq!(tail.len(), 0);
        Ok(())
    }
    #[test]
    fn test_binary_real() -> SnmpResult<()> {
        // Binary encoding (bit 8 set):
        // value = mantissa * 2^F * base^exponent
        let data = [
            // base 2,  F=0, 1-octet exp, +: 5 * 1 * 2^1  = 10
            vec![9u8, 3, 0x80, 0x01, 0x05],
            // base 10, F=0, 1-octet exp, +: 5 * 1 * 10^1 = 50
            vec![9u8, 3, 0x90, 0x01, 0x05],
            // base 16, F=1, 1-octet exp, -: -(3 * 2 * 16^2) = -1536
            vec![9u8, 3, 0xe4, 0x02, 0x03],
            // base 2,  F=0, 4-octet exp, +: 5 * 1 * 2^2  = 20
            vec![9u8, 6, 0x82, 0x00, 0x00, 0x00, 0x02, 0x05],
        ];
        let expected = [10.0, 50.0, -1536.0, 20.0];
        for i in 0..data.len() {
            let (tail, v) = SnmpReal::from_ber(&data[i])?;
            let diff = (v.0 - expected[i]).abs();
            assert!(diff < EPSILON);
            assert_eq!(tail.len(), 0);
        }
        Ok(())
    }

    #[test]
    fn test_binary_real_invalid_exponent_format() -> SnmpResult<()> {
        // bits 2-1 = 11 is a reserved exponent format: must error
        let data = [9u8, 3, 0x83, 0x01, 0x05];
        let r = SnmpReal::from_ber(&data);
        assert!(r.is_err());
        Ok(())
    }

    #[test]
    fn test_decimal_real_strict_repr() -> SnmpResult<()> {
        // 8.5.8: decimal encoding requires bits 8-7 = 00 and
        // bits 6-1 to be exactly 1/2/3 (NR1/NR2/NR3).
        // A format byte with bit 6 set (e.g. 0x21, bits 6-1 = 33)
        // is invalid and must be rejected, not silently accepted.
        let data = [9u8, 2, 0x21, 0x34];
        let r = SnmpReal::from_ber(&data);
        assert!(r.is_err());
        Ok(())
    }

    #[test]
    fn test_binary_truncated() -> SnmpResult<()> {
        // Binary encoding (base 2, exp format 1 byte) but
        // the exponent does not fit: must error, not panic
        let data = [9u8, 1, 0x80];
        let r = SnmpReal::from_ber(&data);
        assert!(r.is_err());
        Ok(())
    }

    #[test]
    fn test_minus_zero() -> SnmpResult<()> {
        let data = [9u8, 1, 0x43];
        let (tail, v) = SnmpReal::from_ber(&data)?;
        assert_eq!(v.0, -0.0);
        assert!(v.0.is_sign_negative());
        assert_eq!(tail.len(), 0);
        Ok(())
    }

    // The contents must be bounded by the header length; a REAL
    // followed by another TLV must not swallow the next varbind.
    #[test]
    fn test_real_followed_by_next_tlv() -> SnmpResult<()> {
        // NR1 456 followed by a NULL TLV
        let data = [9u8, 4, 0x01, 0x34, 0x35, 0x36, 5, 0];
        let (tail, v) = SnmpReal::from_ber(&data)?;
        assert!((v.0 - 456.0).abs() < EPSILON);
        assert_eq!(tail, &[5u8, 0]);
        // Binary base 2, F=0, exp=1, mantissa=5, followed by NULL
        let data = [9u8, 3, 0x80, 0x01, 0x05, 5, 0];
        let (tail, v) = SnmpReal::from_ber(&data)?;
        assert!((v.0 - 10.0).abs() < EPSILON);
        assert_eq!(tail, &[5u8, 0]);
        Ok(())
    }

    // The mantissa may span more than four octets; it must be
    // decoded (with rounding), not truncated or panicked on.
    #[test]
    fn test_binary_real_long_mantissa() -> SnmpResult<()> {
        // base 2, F=0, exp=0, 6-octet mantissa 5 => 5.0
        let data = [9u8, 8, 0x80, 0x00, 0, 0, 0, 0, 0, 5];
        let (tail, v) = SnmpReal::from_ber(&data)?;
        assert!((v.0 - 5.0).abs() < EPSILON);
        assert_eq!(tail.len(), 0);
        Ok(())
    }

    // NR1 fields are parsed as f64: integers beyond i32 still decode.
    #[test]
    fn test_real_nr1_large() -> SnmpResult<()> {
        let data = [
            9u8, 16, 0x01, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'1', b'2',
            b'3', b'4', b'5',
        ];
        let (tail, v) = SnmpReal::from_ber(&data)?;
        assert!((v.0 - 1.23456789012345e14).abs() < 1.0);
        assert_eq!(tail.len(), 0);
        Ok(())
    }
}
