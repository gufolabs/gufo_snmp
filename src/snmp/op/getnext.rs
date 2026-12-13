// ------------------------------------------------------------------------
// Gufo SNMP: GetNext operation
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::ber::SnmpOid;
use crate::buf::Arena;
use crate::error::SnmpError;
use crate::snmp::iter::GetIter;
use crate::snmp::iter::NextReq;
use crate::snmp::{msg::SnmpPdu, pdu::get::SnmpGet, value::SnmpValue};
use pyo3::{
    exceptions::{PyStopAsyncIteration, PyValueError},
    prelude::*,
    types::PyTuple,
};

// obj is a NextReq snapshot (next OID), copied from the
// iterator without any allocation.
pub(crate) fn from_py<'a>(
    obj: NextReq,
    request_id: i64,
    arena: &'a Arena,
) -> PyResult<SnmpPdu<'a>> {
    let oid = SnmpOid::from_bytes_in(obj.oid(), arena)?;
    let mut vars = Vec::with_capacity_in(1, arena);
    vars.push(oid);
    Ok(SnmpPdu::GetNextRequest(SnmpGet { request_id, vars }))
}

pub(crate) fn to_py<'py>(
    pdu: &SnmpPdu,
    iter: Option<&mut GetIter>,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyAny>> {
    let b_iter = iter.ok_or_else(|| PyValueError::new_err("GetIter expected"))?;
    match pdu {
        SnmpPdu::GetResponse(resp) => {
            // Check varbinds size
            match resp.vars.len() {
                // Empty response, stop iteration
                0 => Err(PyStopAsyncIteration::new_err("stop")),
                // Return value
                1 => {
                    // Extract iterator
                    let var = &resp.vars[0];
                    // Check if we can continue
                    if !b_iter.set_next_oid(&var.oid) {
                        return Err(PyStopAsyncIteration::new_err("stop"));
                    }
                    // v1 may return Null at end of mib
                    match &var.value {
                        SnmpValue::EndOfMibView | SnmpValue::Null => {
                            Err(PyStopAsyncIteration::new_err("stop"))
                        }
                        value => {
                            let oid = var.oid.to_pystring(py)?;
                            let value = value.into_pyobject(py)?;
                            Ok(PyTuple::new(py, [oid, value])?.as_any().to_owned())
                        }
                    }
                }
                // Multiple response, surely an error
                _ => Err(SnmpError::InvalidPdu.into()),
            }
        }
        SnmpPdu::Report(_) => Err(SnmpError::AuthenticationFailed.into()),
        _ => Err(SnmpError::InvalidPdu.into()),
    }
}
