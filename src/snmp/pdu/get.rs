// ------------------------------------------------------------------------
// Gufo SNMP: GET PDU Parser
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::ber::{BerDecoder, BerEncoder, SnmpInt, SnmpNull, SnmpOid, SnmpSequence};
use crate::buf::{Arena, Buffer};
use crate::error::{SnmpError, SnmpResult};
use nom::IResult;

const DOUBLE_ZEROES: [u8; 6] = [2u8, 1, 0, 2, 1, 0];

pub struct SnmpGet<'a> {
    pub(crate) request_id: i64,
    pub(crate) vars: Vec<SnmpOid<'a>, &'a Arena>,
}

impl<'a> SnmpGet<'a> {
    /// Parse a GET/GETNEXT request PDU. The varbind list is
    /// allocated in the given arena; the result must not
    /// outlive it.
    pub fn try_from_in(value: &'a [u8], arena: &'a Arena) -> SnmpResult<Self> {
        // Request id
        let (tail, request_id) = SnmpInt::from_ber(value)?;
        // error status, must be 0
        let (tail, error_status) = SnmpInt::from_ber(tail)?;
        if !error_status.is_zero() {
            return Err(SnmpError::InvalidPdu);
        }
        // error index, must be 0
        let (tail, error_index) = SnmpInt::from_ber(tail)?;
        if !error_index.is_zero() {
            return Err(SnmpError::InvalidPdu);
        }
        // varbinds
        let (tail, vb) = SnmpSequence::from_ber(tail)?;
        if !tail.is_empty() {
            return Err(SnmpError::TrailingData);
        }
        // Pre-count the varbind TLVs for the exact capacity
        let n = count_varbinds(vb.0)?;
        let mut v_tail = vb.0;
        let mut vars: Vec<SnmpOid, &Arena> = Vec::with_capacity_in(n, arena);
        while !v_tail.is_empty() {
            let (rest, oid) = SnmpGet::parse_var(v_tail)?;
            vars.push(oid);
            v_tail = rest;
        }
        Ok(SnmpGet {
            request_id: request_id.into(),
            vars,
        })
    }
}

/// Count the TLVs in a varbinds sequence (tag + length only;
/// the content is not touched). Used to pre-size the varbind
/// list so it is allocated once at the exact capacity.
pub(crate) fn count_varbinds(mut i: &[u8]) -> SnmpResult<usize> {
    let mut n = 0;
    while !i.is_empty() {
        let (rest, hdr) = crate::ber::BerHeader::from_ber(i)?;
        n += 1;
        i = &rest[hdr.length..];
    }
    Ok(n)
}

impl BerEncoder for SnmpGet<'_> {
    fn push_ber(&self, buf: &mut Buffer) -> SnmpResult<()> {
        // Push all vars in the reversed order
        let rest = buf.len();
        let null = SnmpNull {};
        for oid in self.vars.iter().rev() {
            let start = buf.len();
            // Trailing null
            null.push_ber(buf)?;
            // OID
            oid.push_ber(buf)?;
            // Enclosing sequence
            buf.push_tag_len(0x30, buf.len() - start)?;
        }
        // Enclosing sequence for varbinds
        // Spans for the end
        buf.push_tag_len(0x30, buf.len() - rest)?;
        // Error index + error status, both zeroes
        buf.push(&DOUBLE_ZEROES)?;
        // Request id
        let r_id: SnmpInt = self.request_id.into();
        r_id.push_ber(buf)?;
        Ok(())
    }
}

impl SnmpGet<'_> {
    fn parse_var(i: &[u8]) -> IResult<&[u8], SnmpOid<'_>, SnmpError> {
        // Parse enclosing sequence
        let (rest, vs) = SnmpSequence::from_ber(i)?;
        // Parse oid
        let (tail, oid) = SnmpOid::from_ber(vs.0)?;
        // Parse null
        let (_, _) = SnmpNull::from_ber(tail)?;
        Ok((rest, oid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A non-zero error-status is not a valid request PDU
    #[test]
    fn test_nonzero_error_status() {
        let arena = Arena::default();
        let data = [
            0x02, 0x01, 0x01, // rid
            0x02, 0x01, 0x01, // error-status = 1 (must be 0)
            0x02, 0x01, 0x00, // error-index
            0x30, 0x00, // no varbinds
        ];
        assert!(matches!(
            SnmpGet::try_from_in(&data, &arena),
            Err(SnmpError::InvalidPdu)
        ));
    }

    // A trailing byte after the varbind-list is rejected
    #[test]
    fn test_trailing_data() {
        let arena = Arena::default();
        let mut data: Vec<u8> = vec![
            0x02, 0x01, 0x01, // rid
            0x02, 0x01, 0x00, // error-status
            0x02, 0x01, 0x00, // error-index
            0x30, 0x09, // varbind-list
            0x30, 0x07, // varbind
            0x06, 0x03, 0x2b, 0x06, 0x01, // OID 1.3.6.1
            0x05, 0x00, // NULL
        ];
        data.push(0xff);
        assert!(matches!(
            SnmpGet::try_from_in(&data, &arena),
            Err(SnmpError::TrailingData)
        ));
    }
}
