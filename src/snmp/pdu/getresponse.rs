// ------------------------------------------------------------------------
// Gufo SNMP: GETRESPONSE PDU Parser
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::get::count_varbinds;
use crate::ber::{
    BerDecoder, SnmpInt, SnmpOid, SnmpRelativeOid, SnmpSequence, TAG_OBJECT_ID, TAG_RELATIVE_OID,
    Tag,
};
use crate::buf::Arena;
use crate::error::{SnmpError, SnmpResult};
use crate::snmp::value::SnmpValue;

// Error-status value that maps to an authentication
// failure (RFC 3416, table 12).
const ERR_AUTHORIZATION_ERROR: u8 = 16;

#[allow(dead_code)]
pub struct SnmpGetResponse<'a> {
    pub(crate) request_id: i64,
    pub(crate) error_status: u8,
    pub(crate) error_index: u8,
    pub(crate) vars: Vec<SnmpVar<'a>, &'a Arena>,
}

pub struct SnmpVar<'a> {
    pub(crate) oid: SnmpOid<'a>,
    pub(crate) value: SnmpValue<'a>,
}

impl<'a> SnmpGetResponse<'a> {
    // Parse the GETRESPONSE PDU, allocating the varbind
    // list (and normalized OIDs) in the given arena.
    // The result must not outlive the arena.
    pub fn try_from_in(value: &'a [u8], arena: &'a Arena) -> SnmpResult<Self> {
        // Request id
        let (tail, request_id) = SnmpInt::from_ber(value)?;
        // error status
        let (tail, error_status) = SnmpInt::from_ber(tail)?;
        // error index
        let (tail, error_index) = SnmpInt::from_ber(tail)?;
        // varbinds
        let (tail, vb) = SnmpSequence::from_ber(tail)?;
        if !tail.is_empty() {
            return Err(SnmpError::TrailingData);
        }
        // Pre-count the varbind TLVs for the exact capacity
        let n = count_varbinds(vb.0)?;
        let mut v_tail = vb.0;
        let mut vars: Vec<SnmpVar, &Arena> = Vec::with_capacity_in(n, arena);
        while !v_tail.is_empty() {
            // Parse enclosing sequence
            let (rest, vs) = SnmpSequence::from_ber(v_tail)?;
            // Parse oid. May be either absolute or relative
            let Some(&first) = vs.0.first() else {
                // An empty varbind sequence is malformed
                return Err(SnmpError::InvalidData);
            };
            let (tail, oid) = match first as Tag {
                TAG_OBJECT_ID => SnmpOid::from_ber(vs.0)?,
                TAG_RELATIVE_OID => {
                    if vars.is_empty() {
                        // Relative oid must follow absolute one
                        return Err(SnmpError::UnexpectedTag);
                    }
                    // Parse relative oid
                    let (t, r_oid) = SnmpRelativeOid::from_ber(vs.0)?;
                    let oid = r_oid.normalize_in(&vars[vars.len() - 1].oid, arena)?;
                    // Apply relative oid
                    (t, oid)
                }
                _ => return Err(SnmpError::UnexpectedTag),
            };
            // Parse value
            let (_, value) = SnmpValue::from_ber(tail)?;
            // Append an item
            vars.push(SnmpVar { oid, value });
            // Shift to the next var
            v_tail = rest;
        }
        Ok(SnmpGetResponse {
            request_id: request_id.into(),
            error_status: error_status.into(),
            error_index: error_index.into(),
            vars,
        })
    }
    pub fn check_error(&self) -> Result<(), SnmpError> {
        match self.error_status {
            ERR_AUTHORIZATION_ERROR => Err(SnmpError::AuthenticationFailed),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // request-id=5, error-status=0, error-index=0,
    // one varbind: (OID 1.3.6.1, INTEGER 42)
    const VALID: [u8; 21] = [
        0x02, 0x01, 0x05, // rid
        0x02, 0x01, 0x00, // error-status
        0x02, 0x01, 0x00, // error-index
        0x30, 0x0a, // varbind-list
        0x30, 0x08, // varbind
        0x06, 0x03, 0x2b, 0x06, 0x01, // OID 1.3.6.1
        0x02, 0x01, 0x2a, // INTEGER 42
    ];

    #[test]
    fn test_valid() -> SnmpResult<()> {
        let arena = Arena::default();
        let resp = SnmpGetResponse::try_from_in(&VALID, &arena)?;
        assert_eq!(resp.request_id, 5);
        assert_eq!(resp.error_status, 0);
        assert_eq!(resp.error_index, 0);
        assert_eq!(resp.vars.len(), 1);
        assert_eq!(resp.vars[0].oid.0.as_ref(), &[43, 6, 1]);
        assert!(matches!(resp.vars[0].value, SnmpValue::Int(_)));
        Ok(())
    }

    // Bytes after the varbind-list are rejected
    #[test]
    fn test_trailing_data() {
        let arena = Arena::default();
        let mut data = VALID.to_vec();
        data.push(0xff);
        assert!(matches!(
            SnmpGetResponse::try_from_in(&data, &arena),
            Err(SnmpError::TrailingData)
        ));
    }

    // An empty varbind sequence is malformed
    #[test]
    fn test_empty_varbind() {
        let arena = Arena::default();
        let data = [
            0x02, 0x01, 0x05, // rid
            0x02, 0x01, 0x00, // error-status
            0x02, 0x01, 0x00, // error-index
            0x30, 0x02, // varbind-list
            0x30, 0x00, // empty varbind
        ];
        assert!(matches!(
            SnmpGetResponse::try_from_in(&data, &arena),
            Err(SnmpError::InvalidData)
        ));
    }

    // A truncated PDU (missing error-index and varbinds) is rejected
    #[test]
    fn test_truncated() {
        let arena = Arena::default();
        let data = [0x02u8, 0x01, 0x05, 0x02, 0x01, 0x00];
        assert!(SnmpGetResponse::try_from_in(&data, &arena).is_err());
    }

    // error-status 16 (authorizationError) maps to AuthenticationFailed
    #[test]
    fn test_auth_error() -> SnmpResult<()> {
        let arena = Arena::default();
        let data = [
            0x02, 0x01, 0x05, // rid
            0x02, 0x01, 0x10, // error-status = 16
            0x02, 0x01, 0x00, // error-index
            0x30, 0x00, // no varbinds
        ];
        let resp = SnmpGetResponse::try_from_in(&data, &arena)?;
        assert!(matches!(
            resp.check_error(),
            Err(SnmpError::AuthenticationFailed)
        ));
        Ok(())
    }
}
