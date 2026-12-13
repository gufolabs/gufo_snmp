// ------------------------------------------------------------------------
// Gufo SNMP: BER SEQUENCE Class
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{BerDecoder, BerHeader, TAG_SEQUENCE, Tag};
use crate::error::SnmpResult;

pub struct SnmpSequence<'a>(pub(crate) &'a [u8]);

impl<'a> BerDecoder<'a> for SnmpSequence<'a> {
    const ALLOW_PRIMITIVE: bool = false;
    const ALLOW_CONSTRUCTED: bool = true;
    const TAG: Tag = TAG_SEQUENCE;

    // Implement X.690 pp 8.9: Encoding of a sequence value
    fn decode(i: &'a [u8], h: &BerHeader) -> SnmpResult<Self> {
        Ok(SnmpSequence(&i[..h.length]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sequence() -> SnmpResult<()> {
        // tag 0x30 = universal constructed, tag number 0x10 (SEQUENCE)
        let data = [0x30u8, 4, 1, 2, 3, 4];
        let (tail, seq) = SnmpSequence::from_ber(&data)?;
        assert_eq!(tail.len(), 0);
        assert_eq!(seq.0, &[1, 2, 3, 4]);
        Ok(())
    }

    // A primitive SEQUENCE is rejected (ALLOW_PRIMITIVE = false)
    #[test]
    fn test_sequence_primitive_rejected() {
        let data = [0x10u8, 4, 1, 2, 3, 4];
        assert!(SnmpSequence::from_ber(&data).is_err());
    }

    // A wrong tag number is rejected
    #[test]
    fn test_sequence_wrong_tag() {
        let data = [0x31u8, 4, 1, 2, 3, 4];
        assert!(SnmpSequence::from_ber(&data).is_err());
    }

    // Declared length exceeding the available content is rejected
    #[test]
    fn test_sequence_truncated() {
        let data = [0x30u8, 10, 1, 2];
        assert!(SnmpSequence::from_ber(&data).is_err());
    }
}
