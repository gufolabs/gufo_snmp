// ------------------------------------------------------------------------
// Gufo SNMP: Scoped PDU
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::ber::{BerDecoder, BerEncoder, SnmpOctetString, SnmpSequence, TAG_OCTET_STRING};
use crate::buf::{Arena, Buffer};
use crate::error::SnmpResult;
use crate::snmp::pdu::SnmpPdu;

pub struct ScopedPdu<'a> {
    pub(crate) engine_id: &'a [u8],
    pub(crate) pdu: SnmpPdu<'a>,
}

const EMPTY_BER: [u8; 2] = [TAG_OCTET_STRING, 0];

impl<'a> ScopedPdu<'a> {
    // Parse the scoped PDU, allocating PDU varbinds
    // in the given arena. The result must
    // not outlive the arena.
    pub fn try_from_in(i: &'a [u8], arena: &'a Arena) -> SnmpResult<Self> {
        let (_, envelope) = SnmpSequence::from_ber(i)?;
        // Context engine id
        let (tail, engine_id) = SnmpOctetString::from_ber(envelope.0)?;
        // Context engine name
        let (tail, _ctx_engine_name) = SnmpOctetString::from_ber(tail)?;
        // Decode PDU and return
        Ok(ScopedPdu {
            engine_id: engine_id.0,
            pdu: SnmpPdu::try_from_in(tail, arena)?,
        })
    }
}

impl BerEncoder for ScopedPdu<'_> {
    fn push_ber(&self, buf: &mut Buffer) -> SnmpResult<()> {
        let rest = buf.len();
        // Push PDU
        self.pdu.push_ber(buf)?;
        // Push context engine name
        buf.push(&EMPTY_BER)?;
        // Push context engine id
        if self.engine_id.is_empty() {
            buf.push(&EMPTY_BER)?;
        } else {
            buf.push_tagged(TAG_OCTET_STRING, self.engine_id)?;
        }
        // Push option header
        buf.push_tag_len(0x30, buf.len() - rest)?;
        Ok(())
    }
}
