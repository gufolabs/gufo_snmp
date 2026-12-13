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
        // u32 is 4 octets; longer content cannot be represented
        if h.length > 4 {
            return Err(SnmpError::InvalidData);
        }
        let v = i
            .iter()
            .take(h.length)
            .map(|x| *x as u32)
            .reduce(|acc, x| (acc << 8) | x)
            .unwrap_or(0);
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
}
