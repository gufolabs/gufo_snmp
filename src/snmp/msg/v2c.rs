// ------------------------------------------------------------------------
// Gufo SNMP: SNMP v2c Message
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------
use crate::ber::{
    BerDecoder, BerEncoder, SnmpInt, SnmpOctetString, SnmpSequence, TAG_INT, TAG_OCTET_STRING,
};
use crate::buf::{Arena, Buffer};
use crate::error::{SnmpError, SnmpResult};
use crate::reqid::RequestId;
use crate::snmp::SNMP_V2C;
use crate::snmp::pdu::SnmpPdu;

pub struct SnmpV2cMessage<'a> {
    pub(crate) community: &'a [u8],
    pub(crate) pdu: SnmpPdu<'a>,
}

const V2C_BER: [u8; 3] = [TAG_INT, 1, SNMP_V2C];

impl<'a> SnmpV2cMessage<'a> {
    // Parse the message, allocating PDU varbinds
    // in the given arena. The result must
    // not outlive the arena.
    pub fn try_from_in(i: &'a [u8], arena: &'a Arena) -> SnmpResult<Self> {
        // Top-level sequence
        let (tail, envelope) = SnmpSequence::from_ber(i)?;
        if !tail.is_empty() {
            return Err(SnmpError::TrailingData);
        }
        // Version
        let (tail, v_code) = SnmpInt::from_ber(envelope.0)?;
        let vc = v_code.into();
        if vc != SNMP_V2C {
            return Err(SnmpError::InvalidVersion(vc));
        }
        // Parse community
        let (tail, community) = SnmpOctetString::from_ber(tail)?;
        // Parse PDU
        let pdu = SnmpPdu::try_from_in(tail, arena)?;
        //
        Ok(SnmpV2cMessage {
            community: community.0,
            pdu,
        })
    }
    /// Encode a request PDU with the community into the
    /// session buffer (send path).
    pub fn encode_pdu(community: &'a str, pdu: SnmpPdu<'a>, buf: &mut Buffer) -> SnmpResult<()> {
        let msg = Self {
            community: community.as_bytes(),
            pdu,
        };
        msg.push_ber(buf)
    }
    /// Check the community and the request id of a received
    /// message (recv path).
    pub fn check(&self, community: &[u8], request_id: &RequestId) -> bool {
        self.community == community && self.pdu.check(request_id)
    }
}

impl BerEncoder for SnmpV2cMessage<'_> {
    fn push_ber(&self, buf: &mut Buffer) -> SnmpResult<()> {
        // Push PDU
        self.pdu.push_ber(buf)?;
        // Push community
        buf.push_tagged(TAG_OCTET_STRING, self.community)?;
        // Push version
        buf.push(&V2C_BER)?;
        // Push top-level sequence
        buf.push_tag_len(0x30, buf.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ber::SnmpOid;
    use crate::snmp::pdu::get::SnmpGet;
    use crate::snmp::value::SnmpValue;

    #[test]
    fn test_parse_snmp_get() -> SnmpResult<()> {
        let data = [
            0x30u8, 0x35, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0xa0,
            0x28, 0x02, 0x04, 0x63, 0xcc, 0xac, 0x7d, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30,
            0x1a, 0x30, 0x0b, 0x06, 0x07, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x03, 0x05, 0x00,
            0x30, 0x0b, 0x06, 0x07, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x02, 0x05, 0x00,
        ];
        let vars: Vec<SnmpOid> = vec![
            SnmpOid::try_from("1.3.6.1.2.1.1.3")?,
            SnmpOid::try_from("1.3.6.1.2.1.1.2")?,
        ];
        let arena = Arena::default();
        let msg = SnmpV2cMessage::try_from_in(data.as_ref(), &arena)?;
        // community == public
        assert_eq!(msg.community, [0x70u8, 0x75, 0x62, 0x6c, 0x69, 0x63]);
        // Analyze PDU
        match msg.pdu {
            SnmpPdu::GetRequest(pdu) => {
                assert_eq!(pdu.request_id, 0x63ccac7d);
                assert_eq!(pdu.vars, vars);
            }
            _ => return Err(SnmpError::InvalidPdu),
        }
        Ok(())
    }

    #[test]
    fn test_parse_snmp_getresponse_exception() -> SnmpResult<()> {
        let data = [
            48u8, 40, // Seq 40 bytes
            2, 1, 1, // INTEGER 1, v2C
            4, 6, 112, 117, 98, 108, 105, 99, // "public"
            162, 27, // 27 bytes
            2, 4, 94, 189, 217, 172, // Request id, 0x5ebdd9ac
            2, 1, 0, // Error status = 0
            2, 1, 0, // Error index = 0
            48, 13, // Varbinds, 13 bytes
            48, 11, // Var, 11 bytes
            6, 7, 43, 6, 1, 2, 1, 1, 6, // Oid 1.3.6.1.2.1.1.6
            129, 0, // NoSuchObject
        ];
        let arena = Arena::default();
        let msg = SnmpV2cMessage::try_from_in(data.as_ref(), &arena)?;
        // community == public
        assert_eq!(msg.community, [0x70u8, 0x75, 0x62, 0x6c, 0x69, 0x63]);
        //
        match msg.pdu {
            SnmpPdu::GetResponse(pdu) => {
                assert_eq!(pdu.request_id, 0x5ebdd9ac);
                assert_eq!(pdu.vars.len(), 1);
                if let SnmpValue::NoSuchInstance = pdu.vars[0].value {
                } else {
                    return Err(SnmpError::InvalidData);
                }
            }
            _ => return Err(SnmpError::InvalidPdu),
        }
        //
        Ok(())
    }
    #[test]
    fn test_parse_snmp_getresponse() -> SnmpResult<()> {
        let data = [
            48u8, 55, // Seq 55 bytes
            2, 1, 1, // INTEGER, v2c
            4, 6, 112, 117, 98, 108, 105, 99, // "public"
            162, 42, // PDU, Get-Response, 42 bytes
            2, 4, 40, 86, 116, 146, // Request id
            2, 1, 0, // error status = 0
            2, 1, 0, // error index = 0
            48, 28, // Varbinds, 28 bytes
            48, 26, // Var item, 26 bytes
            6, 8, 43, 6, 1, 2, 1, 1, 6, 0, // OID 1.3.6.1.2.1.1.6.0
            4, 14, 71, 117, 102, 111, 32, 83, 78, 77, 80, 32, 84, 101, 115, 116, // String
        ];
        let arena = Arena::default();
        let msg = SnmpV2cMessage::try_from_in(data.as_ref(), &arena)?;
        // community == public
        assert_eq!(msg.community, [0x70u8, 0x75, 0x62, 0x6c, 0x69, 0x63]);
        //
        match msg.pdu {
            SnmpPdu::GetResponse(pdu) => {
                assert_eq!(pdu.request_id, 0x28567492);
                assert_eq!(pdu.error_status, 0);
                assert_eq!(pdu.error_index, 0);
                assert_eq!(pdu.vars.len(), 1);
                assert_eq!(pdu.vars[0].oid, SnmpOid::try_from("1.3.6.1.2.1.1.6.0")?);
                match &pdu.vars[0].value {
                    SnmpValue::OctetString(s) => assert_eq!(
                        s.0,
                        &[71, 117, 102, 111, 32, 83, 78, 77, 80, 32, 84, 101, 115, 116]
                    ),
                    _ => return Err(SnmpError::InvalidData),
                }
            }
            _ => return Err(SnmpError::InvalidPdu),
        }
        Ok(())
    }
    #[test]
    fn test_parse_snmp_getresponse_many() -> SnmpResult<()> {
        let data = [
            48u8, 129, 134, // Sequence, 134 bytes
            2, 1, 1, // ITEGER, v2c
            4, 6, 112, 117, 98, 108, 105, 99, // OCTET STRING, "public"
            162, 121, // PDU, Get-Response, 121 byte
            2, 4, 91, 63, 155, 39, // Request ID, 0x5B3F9B27
            2, 1, 0, // error-status, 0
            2, 1, 0, // error-index, 0
            48, 107, // Varbinds, sequence, 107 bytes
            48, 22, // Var, sequence, 22 bytes
            6, 8, 43, 6, 1, 2, 1, 1, 2, 0, // OBJECT IDENTIFIER, 1.3.6.1.2.1.1.2.0
            6, 10, 43, 6, 1, 4, 1, 191, 8, 3, 2,
            10, // OBJECT IDENTIFIER, 1.3.6.1.4.1.1.8072.3.2.10
            48, 16, // Var, sequence, 16  bytes
            6, 8, 43, 6, 1, 2, 1, 1, 3, 0, // OBJECT IDENTIFIER, 1.3.6.1.2.1.1.3.0
            67, 4, 1, 53, 16, 171, // TimeTicks, 0x013510AB
            48, 26, // Var, sequennce, 26 bytes
            6, 8, 43, 6, 1, 2, 1, 1, 6, 0, // OBJECT IDENTIFIER, 1.3.6.1.2.1.1.6.0
            4, 14, 71, 117, 102, 111, 32, 83, 78, 77, 80, 32, 84, 101, 115,
            116, // OCTET STRING
            48, 35, // Var, sequence, 35 bytes
            6, 8, 43, 6, 1, 2, 1, 1, 4, 0, // OBJECT IDENTIFIER, 1.3.6.1.2.1.1.4.0
            4, 23, 116, 101, 115, 116, 32, 60, 116, 101, 115, 116, 64, 101, 120, 97, 109, 112, 108,
            101, 46, 99, 111, 109, 62, // OCTET STRING
        ];
        let arena = Arena::default();
        let msg = SnmpV2cMessage::try_from_in(data.as_ref(), &arena)?;
        // community == public
        assert_eq!(msg.community, [0x70u8, 0x75, 0x62, 0x6c, 0x69, 0x63]);
        //
        match msg.pdu {
            SnmpPdu::GetResponse(pdu) => {
                assert_eq!(pdu.request_id, 0x5B3F9B27);
                assert_eq!(pdu.error_status, 0);
                assert_eq!(pdu.error_index, 0);
                assert_eq!(pdu.vars.len(), 4);
                // Var 0
                assert_eq!(pdu.vars[0].oid, SnmpOid::try_from("1.3.6.1.2.1.1.2.0")?);
                match &pdu.vars[0].value {
                    SnmpValue::Oid(s) => {
                        assert_eq!(*s, SnmpOid::try_from("1.3.6.1.4.1.8072.3.2.10")?)
                    }
                    _ => return Err(SnmpError::InvalidData),
                }
                // Var 1
                assert_eq!(pdu.vars[1].oid, SnmpOid::try_from("1.3.6.1.2.1.1.3.0")?);
                match &pdu.vars[1].value {
                    SnmpValue::TimeTicks(s) => assert_eq!(s.0, 0x013510AB),
                    _ => return Err(SnmpError::InvalidData),
                }
                // Var 2
                assert_eq!(pdu.vars[2].oid, SnmpOid::try_from("1.3.6.1.2.1.1.6.0")?);
                match &pdu.vars[2].value {
                    SnmpValue::OctetString(s) => assert_eq!(s.0, b"Gufo SNMP Test"),
                    _ => return Err(SnmpError::InvalidData),
                }
                // Var 3
                assert_eq!(pdu.vars[3].oid, SnmpOid::try_from("1.3.6.1.2.1.1.4.0")?);
                match &pdu.vars[3].value {
                    SnmpValue::OctetString(s) => assert_eq!(s.0, b"test <test@example.com>"),
                    _ => return Err(SnmpError::InvalidData),
                }
            }
            _ => return Err(SnmpError::InvalidPdu),
        }
        Ok(())
    }
    #[test]
    fn test_parse_snmp_getresponse_many_rel() -> SnmpResult<()> {
        let data = [
            48u8, 116, // Sequence, 116 bytes
            2, 1, 1, // ITEGER, v2c
            4, 6, 112, 117, 98, 108, 105, 99, // OCTET STRING, "public"
            162, 103, // PDU, Get-Response, 103 byte
            2, 4, 91, 63, 155, 39, // Request ID, 0x5B3F9B27
            2, 1, 0, // error-status, 0
            2, 1, 0, // error-index, 0
            48, 89, // Varbinds, sequence, 107 bytes
            48, 22, // Var, sequence, 22 bytes
            6, 8, 43, 6, 1, 2, 1, 1, 2, 0, // OBJECT IDENTIFIER, 1.3.6.1.2.1.1.2.0
            6, 10, 43, 6, 1, 4, 1, 191, 8, 3, 2,
            10, // OBJECT IDENTIFIER, 1.3.6.1.4.1.1.8072.3.2.10
            48, 10, // Var, sequence, 10  bytes
            13, 2, 3, 0, // OBJECT IDENTIFIER, 1.3.6.1.2.1.1.[3.0]
            67, 4, 1, 53, 16, 171, // TimeTicks, 0x013510AB
            48, 20, // Var, sequennce, 20 bytes
            13, 2, 6, 0, // OBJECT IDENTIFIER, 1.3.6.1.2.1.1.[6.0]
            4, 14, 71, 117, 102, 111, 32, 83, 78, 77, 80, 32, 84, 101, 115,
            116, // OCTET STRING
            48, 29, // Var, sequence, 29 bytes
            13, 2, 4, 0, // OBJECT IDENTIFIER, 1.3.6.1.2.1.1.[4.0]
            4, 23, 116, 101, 115, 116, 32, 60, 116, 101, 115, 116, 64, 101, 120, 97, 109, 112, 108,
            101, 46, 99, 111, 109, 62, // OCTET STRING
        ];
        let arena = Arena::default();
        let msg = SnmpV2cMessage::try_from_in(data.as_ref(), &arena)?;
        // community == public
        assert_eq!(msg.community, [0x70u8, 0x75, 0x62, 0x6c, 0x69, 0x63]);
        //
        match msg.pdu {
            SnmpPdu::GetResponse(pdu) => {
                assert_eq!(pdu.request_id, 0x5B3F9B27);
                assert_eq!(pdu.error_status, 0);
                assert_eq!(pdu.error_index, 0);
                assert_eq!(pdu.vars.len(), 4);
                // Var 0
                assert_eq!(pdu.vars[0].oid, SnmpOid::try_from("1.3.6.1.2.1.1.2.0")?);
                match &pdu.vars[0].value {
                    SnmpValue::Oid(s) => {
                        assert_eq!(*s, SnmpOid::try_from("1.3.6.1.4.1.8072.3.2.10")?)
                    }
                    _ => return Err(SnmpError::InvalidData),
                }
                // Var 1
                assert_eq!(pdu.vars[1].oid, SnmpOid::try_from("1.3.6.1.2.1.1.3.0")?);
                match &pdu.vars[1].value {
                    SnmpValue::TimeTicks(s) => assert_eq!(s.0, 0x013510AB),
                    _ => return Err(SnmpError::InvalidData),
                }
                // Var 2
                assert_eq!(pdu.vars[2].oid, SnmpOid::try_from("1.3.6.1.2.1.1.6.0")?);
                match &pdu.vars[2].value {
                    SnmpValue::OctetString(s) => assert_eq!(s.0, b"Gufo SNMP Test"),
                    _ => return Err(SnmpError::InvalidData),
                }
                // Var 3
                assert_eq!(pdu.vars[3].oid, SnmpOid::try_from("1.3.6.1.2.1.1.4.0")?);
                match &pdu.vars[3].value {
                    SnmpValue::OctetString(s) => assert_eq!(s.0, b"test <test@example.com>"),
                    _ => return Err(SnmpError::InvalidData),
                }
            }
            _ => return Err(SnmpError::InvalidPdu),
        }
        Ok(())
    }

    #[test]
    fn test_encode_snmp_get() -> SnmpResult<()> {
        let expected = [
            0x30u8, 0x35, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63, 0xa0,
            0x28, 0x02, 0x04, 0x63, 0xcc, 0xac, 0x7d, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30,
            0x1a, 0x30, 0x0b, 0x06, 0x07, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x03, 0x05, 0x00,
            0x30, 0x0b, 0x06, 0x07, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x02, 0x05, 0x00,
        ];
        let community = [0x70u8, 0x75, 0x62, 0x6c, 0x69, 0x63];
        let arena = crate::buf::Arena::default();
        let mut vars = Vec::with_capacity_in(2, &arena);
        vars.push(SnmpOid::try_from_in("1.3.6.1.2.1.1.3", &arena)?);
        vars.push(SnmpOid::try_from_in("1.3.6.1.2.1.1.2", &arena)?);
        let msg = SnmpV2cMessage {
            community: &community,
            pdu: SnmpPdu::GetRequest(SnmpGet {
                request_id: 0x63ccac7d,
                vars,
            }),
        };
        let mut buf = Buffer::default();
        msg.push_ber(&mut buf)?;
        assert_eq!(buf.data(), &expected);
        Ok(())
    }
}
