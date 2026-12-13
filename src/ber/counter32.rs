// ------------------------------------------------------------------------
// Gufo SNMP: SNMP Application Class Counter32
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{BerDecoder, BerHeader, TAG_APP_COUNTER32, Tag};
use crate::error::{SnmpError, SnmpResult};
use pyo3::{Bound, IntoPyObject, PyAny, Python};

pub struct SnmpCounter32(pub(crate) u32);

impl<'a> BerDecoder<'a> for SnmpCounter32 {
    const ALLOW_PRIMITIVE: bool = true;
    const ALLOW_CONSTRUCTED: bool = false;
    const TAG: Tag = TAG_APP_COUNTER32;

    // Implement RFC
    fn decode(i: &'a [u8], h: &BerHeader) -> SnmpResult<Self> {
        let content = &i[..h.length.min(i.len())];
        // Skip leading zero octets (non-minimal encoding). The value
        // fits in u32 only if the significant part is at most 4
        // octets, which also keeps the shifts below overflow.
        let start = content.iter().take_while(|&&b| b == 0).count();
        let rest = &content[start..];
        if rest.len() > 4 {
            return Err(SnmpError::InvalidData);
        }
        let mut v: u32 = 0;
        for &b in rest {
            v = (v << 8) | u32::from(b);
        }
        Ok(SnmpCounter32(v))
    }
}

impl<'py> IntoPyObject<'py> for &SnmpCounter32 {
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
    fn test_parse1() -> SnmpResult<()> {
        let data = [0x41, 0x4, 0, 0x89, 0x92, 0xDB];
        let (tail, tt) = SnmpCounter32::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        assert_eq!(tt.0, 0x008992DB);
        Ok(())
    }
    #[test]
    fn test_parse2() -> SnmpResult<()> {
        let data = [0x41, 4, 1, 53, 16, 171];
        let (tail, tt) = SnmpCounter32::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        assert_eq!(tt.0, 0x013510AB);
        Ok(())
    }

    // A 5-octet COUNTER32 cannot be represented in u32: must error, not truncate.
    #[test]
    fn test_too_long() -> SnmpResult<()> {
        let data = [0x41, 5, 0xaa, 0, 0x89, 0x92, 0xdb];
        assert!(SnmpCounter32::from_ber(&data).is_err());
        Ok(())
    }

    // Non-minimal (leading-zero) encoding of 5: still decodes to 5.
    #[test]
    fn test_leading_zero_padding() -> SnmpResult<()> {
        let data: [u8; 7] = [0x41, 0x05, 0x00, 0x00, 0x00, 0x00, 0x05];
        let (tail, c) = SnmpCounter32::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        assert_eq!(c.0, 5);
        Ok(())
    }
}
