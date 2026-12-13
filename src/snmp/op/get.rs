// ------------------------------------------------------------------------
// Gufo SNMP: Get operation
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::snmp::iter::GetIter;
use crate::{
    ber::SnmpOid,
    buf::Arena,
    error::SnmpError,
    snmp::{msg::SnmpPdu, pdu::get::SnmpGet, value::SnmpValue},
};
use pyo3::{IntoPyObject, prelude::*, pybacked::PyBackedStr, types::PyNone};

// Obj is str. The request PDU borrows the session arena:
// the OID is parsed directly into it (no intermediate Vec).
pub(crate) fn from_py<'a>(
    obj: PyBackedStr,
    request_id: i64,
    arena: &'a Arena,
) -> PyResult<SnmpPdu<'a>> {
    let mut vars = Vec::with_capacity_in(1, arena);
    vars.push(SnmpOid::try_from_in(obj.as_ref(), arena)?);
    Ok(SnmpPdu::GetRequest(SnmpGet { request_id, vars }))
}

pub(crate) fn to_py<'py>(
    pdu: &SnmpPdu,
    _iter: Option<&mut GetIter>,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyAny>> {
    match pdu {
        SnmpPdu::GetResponse(resp) => {
            // Check for errors
            resp.check_error()?;
            // Check varbinds size
            match resp.vars.len() {
                // Empty response, return None
                0 => Ok(PyNone::get(py).as_any().to_owned()),
                // Return value
                1 => {
                    let var = &resp.vars[0];
                    let value = &var.value;
                    match value {
                        SnmpValue::NoSuchObject
                        | SnmpValue::NoSuchInstance
                        | SnmpValue::EndOfMibView => Err(SnmpError::NoSuchInstance.into()),
                        SnmpValue::Null => Ok(PyNone::get(py).as_any().to_owned()),
                        _ => Ok(value.into_pyobject(py)?),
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
