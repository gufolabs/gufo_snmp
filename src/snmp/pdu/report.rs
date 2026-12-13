// ------------------------------------------------------------------------
// Gufo SNMP: Report PDU Parser
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::error::SnmpError;

// The report payload is not inspected by the client;
// the struct exists only to identify the PDU type.
pub struct SnmpReport;

impl<'a> TryFrom<&'a [u8]> for SnmpReport {
    type Error = SnmpError;

    fn try_from(_value: &'a [u8]) -> Result<Self, Self::Error> {
        Ok(SnmpReport)
    }
}
