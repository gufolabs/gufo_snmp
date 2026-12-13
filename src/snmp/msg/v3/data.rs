// ------------------------------------------------------------------------
// Gufo SNMP: MsgData
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::scoped::ScopedPdu;
use crate::ber::{BerDecoder, BerEncoder, SnmpOctetString, TAG_OCTET_STRING};
use crate::buf::{Arena, Buffer};
use crate::error::{SnmpError, SnmpResult};

pub enum MsgData<'a> {
    Plaintext(ScopedPdu<'a>),
    Encrypted(&'a [u8]),
}

impl<'a> MsgData<'a> {
    // Parse the message data, allocating PDU varbinds
    // in the given arena. The result must
    // not outlive the arena.
    pub fn try_from_in(i: &'a [u8], arena: &'a Arena) -> SnmpResult<Self> {
        if i.is_empty() {
            return Err(SnmpError::Incomplete);
        }
        Ok(if i[0] == TAG_OCTET_STRING {
            // Encrypted
            let (_, os) = SnmpOctetString::from_ber(i)?;
            MsgData::Encrypted(os.0)
        } else {
            // Plaintext
            MsgData::Plaintext(ScopedPdu::try_from_in(i, arena)?)
        })
    }
}

impl BerEncoder for MsgData<'_> {
    fn push_ber(&self, buf: &mut Buffer) -> SnmpResult<()> {
        match self {
            MsgData::Plaintext(x) => x.push_ber(buf),
            MsgData::Encrypted(x) => buf.push_tagged(TAG_OCTET_STRING, x),
        }
    }
}
