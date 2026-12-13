// ------------------------------------------------------------------------
// Gufo SNMP: SNMP module definition
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

const SNMP_V1: u8 = 0;
const SNMP_V2C: u8 = 1;
const SNMP_V3: u8 = 3;

pub mod iter;
pub mod msg;
pub mod op;
pub mod pdu;
pub mod value;
