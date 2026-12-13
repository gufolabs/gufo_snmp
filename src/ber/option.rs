// ------------------------------------------------------------------------
// Gufo SNMP: BER Option Class
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{BerClass, BerDecoder, BerHeader, TAG_SEQUENCE, Tag};
use crate::error::{SnmpError, SnmpResult};
use nom::{Err, IResult};

pub struct SnmpOption<'a> {
    pub(crate) tag: Tag,
    pub(crate) value: &'a [u8],
}

impl<'a> BerDecoder<'a> for SnmpOption<'a> {
    const ALLOW_PRIMITIVE: bool = false;
    const ALLOW_CONSTRUCTED: bool = true;
    const TAG: Tag = TAG_SEQUENCE;

    fn decode(i: &'a [u8], h: &BerHeader) -> SnmpResult<Self> {
        Ok(SnmpOption {
            tag: h.tag,
            value: &i[..h.length],
        })
    }

    fn from_ber(i: &'a [u8]) -> IResult<&'a [u8], Self, SnmpError> {
        if i.len() < 3 {
            return Err(Err::Failure(SnmpError::Incomplete));
        }
        let (tail, hdr) = BerHeader::from_ber(i)?;
        if !hdr.constructed || (hdr.class != BerClass::Context && hdr.class != BerClass::Universal)
        {
            return Err(Err::Failure(SnmpError::UnexpectedTag));
        }
        //
        Ok((
            &tail[hdr.length..],
            Self::decode(tail, &hdr).map_err(Err::Failure)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_option_context() -> SnmpResult<()> {
        // tag 0xA0 = context class, constructed, tag number 0
        let data = [0xA0u8, 4, 1, 2, 3, 4];
        let (tail, opt) = SnmpOption::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        assert_eq!(opt.value, &[1, 2, 3, 4]);
        Ok(())
    }

    // A universal constructed option is also accepted
    #[test]
    fn test_option_universal() -> SnmpResult<()> {
        let data = [0x30u8, 4, 1, 2, 3, 4];
        let (_, opt) = SnmpOption::from_ber(&data)?;
        assert_eq!(opt.value, &[1, 2, 3, 4]);
        Ok(())
    }

    // A primitive (non-constructed) option is rejected
    #[test]
    fn test_option_primitive_rejected() {
        let data = [0x80u8, 4, 1, 2, 3, 4];
        assert!(SnmpOption::from_ber(&data).is_err());
    }

    // An application-class option is rejected
    #[test]
    fn test_option_application_rejected() {
        let data = [0x60u8, 4, 1, 2, 3, 4];
        assert!(SnmpOption::from_ber(&data).is_err());
    }

    // Too short to be a TLV
    #[test]
    fn test_option_too_short() {
        let data = [0xA0u8, 4];
        assert!(SnmpOption::from_ber(&data).is_err());
    }
}
