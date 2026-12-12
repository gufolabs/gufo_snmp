// ------------------------------------------------------------------------
// Gufo SNMP: BER RELATIVEE OBJECT IDENTIFIER Class
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{BerDecoder, BerHeader, SnmpOid, TAG_RELATIVE_OID, Tag};
use crate::buf::Arena;
use crate::error::SnmpResult;
use std::borrow::Cow;

#[derive(Debug, PartialEq, Clone)]
pub struct SnmpRelativeOid<'a>(&'a [u8]);

impl<'a> BerDecoder<'a> for SnmpRelativeOid<'a> {
    const ALLOW_PRIMITIVE: bool = true;
    const ALLOW_CONSTRUCTED: bool = false;
    const TAG: Tag = TAG_RELATIVE_OID;

    // Implement X.690 pp 8.20: Encoding of a relative object identifier value
    fn decode(i: &'a [u8], h: &BerHeader) -> SnmpResult<Self> {
        Ok(SnmpRelativeOid(&i[..h.length]))
    }
}

impl SnmpRelativeOid<'_> {
    /// Apply relative oid to absolute one
    /// and return normalized absolute oid.
    /// The result is allocated in the given arena,
    /// so it must not outlive it.
    pub fn normalize_in<'a>(&self, oid: &SnmpOid, arena: &'a Arena) -> SnmpResult<SnmpOid<'a>> {
        // Number of subelements
        let rel_si = SnmpRelativeOid::subelements(self.0);
        // Number of subelements in base. First octet holds 2 subidentifiers.
        let base_si = SnmpRelativeOid::subelements(&oid.0[1..]) + 2;
        // The result is allocated in one arena slice
        if rel_si < base_si - 2 {
            let offset = SnmpRelativeOid::find_subelement(&oid.0[1..], base_si - rel_si - 2)
                .unwrap_or(0)
                + 1;
            // Base prefix + relative tail
            let r = arena.alloc_fill(offset + self.0.len(), |d| {
                d[..offset].copy_from_slice(&oid.0[..offset]);
                d[offset..].copy_from_slice(self.0);
            })?;
            Ok(SnmpOid(Cow::Borrowed(r)))
        } else {
            // Replace fully: collapse the first two subidentifiers
            // into one octet and take the rest of the relative oid
            let r = arena.alloc_fill(self.0.len() - 1, |d| {
                d[0] = self.0[0] * 40 + self.0[1];
                d[1..].copy_from_slice(&self.0[2..]);
            })?;
            Ok(SnmpOid(Cow::Borrowed(r)))
        }
    }
    // Calculate number of subelements
    #[inline]
    fn subelements(data: &[u8]) -> usize {
        data.iter().filter(|&c| c & 0x80 == 0).count()
    }
    // Calculate subelement offset
    #[inline]
    fn find_subelement(data: &[u8], n: usize) -> Option<usize> {
        let mut left = n;
        let mut start = 0;
        for (offset, c) in data.iter().enumerate() {
            if left == 0 {
                return (start < data.len()).then_some(start);
            }
            if c & 0x80 == 0 {
                left -= 1;
                start = offset + 1;
            }
        }
        None
    }
}

// For tests
#[cfg(test)]
impl<'a> TryFrom<&'a [u8]> for SnmpRelativeOid<'a> {
    type Error = std::convert::Infallible;

    fn try_from(value: &'a [u8]) -> Result<Self, Self::Error> {
        Ok(Self(value))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use test_case::test_case;

    #[test_case(vec![6, 1, 2, 1, 22, 1, 10, 11], 8; "Short elements")]
    #[test_case(vec![12], 1; "Single element")]
    #[test_case(vec![6, 1, 2, 135, 103, 1], 5; "Long element")]
    fn test_subelements(data: Vec<u8>, expected: usize) {
        assert_eq!(SnmpRelativeOid::subelements(&data), expected);
    }

    #[test_case(vec![12], 0, Some(0);"Zero element 1")]
    #[test_case(vec![12, 25], 0, Some(0);"Zero element 2")]
    #[test_case(vec![12, 25], 1, Some(1);"First element short")]
    #[test_case(vec![12, 135, 103], 1, Some(1);"First element long")]
    #[test_case(vec![12, 135, 103, 12, 135, 103, 12, 135, 103, 12], 5, Some(7);"Fifth element long")]
    fn test_find_subelement(data: Vec<u8>, n: usize, expected: Option<usize>) {
        let offset = SnmpRelativeOid::find_subelement(&data, n);
        assert_eq!(offset, expected);
    }

    #[test]
    fn test_parse_ber() -> SnmpResult<()> {
        let data = [0xd, 4, 0xc2, 0x7b, 0x03, 0x02];
        let expected = [194, 123, 3, 2];
        let (tail, v) = SnmpRelativeOid::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        assert_eq!(v.0, &expected);
        Ok(())
    }
    #[test_case("1.3.6.1.2.1.2.2.1.10.11", vec![12], vec![43, 6, 1, 2, 1, 2, 2, 1, 10, 12]; "Single element")]
    #[test_case("1.3.6.1.2.1.2.2.1.10.11", vec![11,10], vec![43, 6, 1, 2, 1, 2, 2, 1, 11, 10]; "Two elements")]
    #[test_case("1.3.6.1.2", vec![1,3,6,1,2], vec![43,6,1,2]; "Replace same")]
    #[test_case("1.3.6.1.2", vec![1,3,6,2,1,5], vec![43,6,2,1,5]; "Replace all")]
    #[test_case("1.3.6.1.2", vec![2,1], vec![43,6,2,1]; "One past base")]
    #[test_case("1.3.6.1.4.1.8072.1", vec![2,1], vec![43,6,1,4,1,2,1]; "Split long element")]
    #[test_case("1.3.6.1.2", vec![1,3,0x81,0xF3,0x38], vec![43,0x81,0xF3,0x38]; "Long relative")]
    #[test_case("1.3.6.1.2", vec![2,1,3], vec![81,3]; "Replace longer")]
    fn test_normalize(base: &str, relative: Vec<u8>, expected: Vec<u8>) -> SnmpResult<()> {
        let oid = SnmpOid::try_from(base)?;
        let rel = SnmpRelativeOid::try_from(relative.as_ref())?;
        let arena = Arena::default();
        let norm = rel.normalize_in(&oid, &arena)?;
        assert_eq!(norm.0, expected);
        Ok(())
    }
}
