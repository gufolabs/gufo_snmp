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
