// ------------------------------------------------------------------------
// Gufo SNMP: SnmpEnumerated class
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{BerDecoder, BerHeader, TAG_ENUMERATED, Tag};
use crate::error::{SnmpError, SnmpResult};
use pyo3::{Bound, IntoPyObject, PyAny, Python};

pub struct SnmpEnumerated(u64);

impl<'a> BerDecoder<'a> for SnmpEnumerated {
    const ALLOW_PRIMITIVE: bool = true;
    const ALLOW_CONSTRUCTED: bool = false;
    const TAG: Tag = TAG_ENUMERATED;

    // X.690 8.3: an enumerated value is a non-negative integer
    // (the ordinal of the enumerated item), encoded as an unsigned
    // big-endian integer.
    fn decode(i: &'a [u8], h: &BerHeader) -> SnmpResult<Self> {
        let content = &i[..h.length.min(i.len())];
        // At least one contents octet is required
        if content.is_empty() {
            return Err(SnmpError::InvalidData);
        }
        // Skip leading zero octets (non-minimal encoding). The value
        // fits in u64 only if the significant part is at most 8
        // octets, which also keeps the shifts below overflow.
        let start = content.iter().take_while(|&&b| b == 0).count();
        let rest = &content[start..];
        if rest.len() > 8 {
            return Err(SnmpError::InvalidData);
        }
        let mut v: u64 = 0;
        for &b in rest {
            v = (v << 8) | u64::from(b);
        }
        Ok(SnmpEnumerated(v))
    }
}

impl<'py> IntoPyObject<'py> for &SnmpEnumerated {
    type Target = PyAny;
    type Output = Bound<'py, Self::Target>;
    type Error = SnmpError;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok(self.0.into_pyobject(py)?.into_any())
    }
}

impl From<SnmpEnumerated> for u64 {
    fn from(value: SnmpEnumerated) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ber() -> SnmpResult<()> {
        let data = [
            vec![10u8, 1, 0],        // 0
            vec![10, 1, 3],          // 3
            vec![10, 2, 1, 0],       // 256
            vec![10, 2, 0xff, 0xff], // 65535
        ];
        let expected = [0u64, 3, 256, 65535];
        for i in 0..data.len() {
            let (tail, v) = SnmpEnumerated::from_ber(&data[i])?;
            assert_eq!(v.0, expected[i]);
            assert_eq!(tail.len(), 0);
        }
        Ok(())
    }

    // Non-minimal (leading-zero) encoding of 5 (3 octets): still 5.
    #[test]
    fn test_leading_zero_padding() -> SnmpResult<()> {
        let data: [u8; 5] = [0x0a, 0x03, 0x00, 0x00, 0x05];
        let (tail, v) = SnmpEnumerated::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        assert_eq!(v.0, 5);
        Ok(())
    }

    // A 9-octet significant value does not fit in u64: must error, not truncate.
    #[test]
    fn test_too_long() -> SnmpResult<()> {
        let data = [10u8, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert!(SnmpEnumerated::from_ber(&data).is_err());
        Ok(())
    }

    // An empty enumerated value is invalid: must error.
    #[test]
    fn test_empty() -> SnmpResult<()> {
        let data = [10u8, 0];
        assert!(SnmpEnumerated::from_ber(&data).is_err());
        Ok(())
    }
}
