// ------------------------------------------------------------------------
// Gufo SNMP: SNMP PDU
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

pub mod get;
pub mod getbulk;
pub mod getresponse;
pub mod report;

use crate::ber::{BerDecoder, BerEncoder, SnmpOption, Tag};
use crate::buf::{Arena, Buffer};
use crate::error::{SnmpError, SnmpResult};
use crate::reqid::RequestId;

use self::get::SnmpGet;
use self::getbulk::SnmpGetBulk;
use self::getresponse::SnmpGetResponse;
use self::report::SnmpReport;

// PDU type tags (context-class tag, lower 5 bits)
const PDU_GET_REQUEST: Tag = 0;
const PDU_GETNEXT_REQUEST: Tag = 1;
const PDU_GET_RESPONSE: Tag = 2;
// const PDU_SET_REQUEST: Tag = 3;
// const PDU_TRAP: Tag = 4;
const PDU_GET_BULK_REQUEST: Tag = 5;
const PDU_REPORT: Tag = 8;

#[allow(clippy::enum_variant_names)]
pub enum SnmpPdu<'a> {
    GetRequest(SnmpGet<'a>),
    GetNextRequest(SnmpGet<'a>),
    GetResponse(SnmpGetResponse<'a>),
    GetBulkRequest(SnmpGetBulk<'a>),
    Report(SnmpReport<'a>),
}

impl<'a> SnmpPdu<'a> {
    // Parse PDU, allocating response varbinds
    // in the given arena. The result must
    // not outlive the arena.
    pub fn try_from_in(value: &'a [u8], arena: &'a Arena) -> SnmpResult<Self> {
        let (_, opt) = SnmpOption::from_ber(value)?;
        Ok(match opt.tag {
            PDU_GET_REQUEST => SnmpPdu::GetRequest(SnmpGet::try_from_in(opt.value, arena)?),
            PDU_GETNEXT_REQUEST => SnmpPdu::GetNextRequest(SnmpGet::try_from_in(opt.value, arena)?),
            PDU_GET_RESPONSE => {
                SnmpPdu::GetResponse(SnmpGetResponse::try_from_in(opt.value, arena)?)
            }
            PDU_GET_BULK_REQUEST => {
                SnmpPdu::GetBulkRequest(SnmpGetBulk::try_from_in(opt.value, arena)?)
            }
            PDU_REPORT => SnmpPdu::Report(SnmpReport::try_from(opt.value)?),
            _ => return Err(SnmpError::UnknownPdu),
        })
    }
}

impl BerEncoder for SnmpPdu<'_> {
    fn push_ber(&self, buf: &mut Buffer) -> SnmpResult<()> {
        let rest = buf.len();
        match self {
            SnmpPdu::GetRequest(req) => {
                req.push_ber(buf)?;
                buf.push_tag_len(160, buf.len() - rest) // Context + Constructed + PDU_GET_REQUEST(0)
            }
            SnmpPdu::GetNextRequest(req) => {
                req.push_ber(buf)?;
                buf.push_tag_len(161, buf.len() - rest) // Context + Constructed + PDU_GETNEXT_REQUEST(1)
            }
            SnmpPdu::GetBulkRequest(req) => {
                req.push_ber(buf)?;
                buf.push_tag_len(165, buf.len() - rest) // Context + Constructed + PDU_GETBULK_REQUEST(5)
            }
            _ => Err(SnmpError::NotImplemented),
        }
    }
}

impl SnmpPdu<'_> {
    /// Check if request id is match
    pub fn check(&self, request_id: &RequestId) -> bool {
        match self {
            SnmpPdu::GetRequest(pdu) => request_id.check(pdu.request_id),
            SnmpPdu::GetNextRequest(pdu) => request_id.check(pdu.request_id),
            SnmpPdu::GetBulkRequest(pdu) => request_id.check(pdu.request_id),
            SnmpPdu::GetResponse(pdu) => request_id.check(pdu.request_id),
            SnmpPdu::Report(_) => true,
        }
    }
    /// Get GERRESPONSE pdu
    pub fn as_getresponse(&self) -> Option<&SnmpGetResponse<'_>> {
        if let SnmpPdu::GetResponse(pdu) = self {
            Some(pdu)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ber::SnmpOid;

    #[test]
    fn test_unknown_pdu() {
        let arena = Arena::default();
        // Context-constructed tag 3 (0xA3) is not a known
        // PDU type
        let data = [0xA3u8, 0x02, 0x00, 0x00];
        assert!(matches!(
            SnmpPdu::try_from_in(&data, &arena),
            Err(SnmpError::UnknownPdu)
        ));
    }

    #[test]
    fn test_get_roundtrip() -> SnmpResult<()> {
        let arena = Arena::default();
        let mut vars = Vec::with_capacity_in(1, &arena);
        vars.push(SnmpOid::try_from_in("1.3.6.1.2.1.1", &arena)?);
        let req = SnmpGet {
            request_id: 1,
            vars,
        };
        let mut buf = Buffer::default();
        SnmpPdu::GetRequest(req).push_ber(&mut buf)?;
        let pdu = SnmpPdu::try_from_in(buf.data(), &arena)?;
        match pdu {
            SnmpPdu::GetRequest(g) => {
                assert_eq!(g.request_id, 1);
                assert_eq!(g.vars.len(), 1);
                assert_eq!(g.vars[0].0.as_ref(), &[43, 6, 1, 2, 1, 1]);
            }
            _ => panic!("expected GetRequest"),
        }
        Ok(())
    }

    #[test]
    fn test_getnext_roundtrip() -> SnmpResult<()> {
        let arena = Arena::default();
        let mut vars = Vec::with_capacity_in(2, &arena);
        vars.push(SnmpOid::try_from_in("1.3.6.1", &arena)?);
        vars.push(SnmpOid::try_from_in("1.3.6.1.6.3", &arena)?);
        let req = SnmpGet {
            request_id: 42,
            vars,
        };
        let mut buf = Buffer::default();
        SnmpPdu::GetNextRequest(req).push_ber(&mut buf)?;
        let pdu = SnmpPdu::try_from_in(buf.data(), &arena)?;
        match pdu {
            SnmpPdu::GetNextRequest(g) => {
                assert_eq!(g.request_id, 42);
                assert_eq!(g.vars.len(), 2);
                assert_eq!(g.vars[1].0.as_ref(), &[43, 6, 1, 6, 3]);
            }
            _ => panic!("expected GetNextRequest"),
        }
        Ok(())
    }

    #[test]
    fn test_getbulk_roundtrip() -> SnmpResult<()> {
        let arena = Arena::default();
        let mut vars = Vec::with_capacity_in(1, &arena);
        vars.push(SnmpOid::try_from_in("1.3.6.1.2", &arena)?);
        let req = SnmpGetBulk {
            request_id: 7,
            non_repeaters: 1,
            max_repetitions: 10,
            vars,
        };
        let mut buf = Buffer::default();
        SnmpPdu::GetBulkRequest(req).push_ber(&mut buf)?;
        let pdu = SnmpPdu::try_from_in(buf.data(), &arena)?;
        match pdu {
            SnmpPdu::GetBulkRequest(g) => {
                assert_eq!(g.request_id, 7);
                assert_eq!(g.non_repeaters, 1);
                assert_eq!(g.max_repetitions, 10);
                assert_eq!(g.vars.len(), 1);
            }
            _ => panic!("expected GetBulkRequest"),
        }
        Ok(())
    }
}
