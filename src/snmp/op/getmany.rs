// ------------------------------------------------------------------------
// Gufo SNMP: GetMany operation
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::ber::SnmpOid;
use crate::buf::Arena;
use crate::error::SnmpError;
use crate::snmp::iter::GetIter;
use crate::snmp::{msg::SnmpPdu, pdu::get::SnmpGet, value::SnmpValue};
use pyo3::{exceptions::PyRuntimeError, prelude::*, pybacked::PyBackedStr, types::PyDict};

// obj is list[str]. OIDs are parsed directly into the
// session arena, pre-sized to the input length.
pub(crate) fn from_py<'a>(
    obj: Vec<PyBackedStr>,
    request_id: i64,
    arena: &'a Arena,
) -> PyResult<SnmpPdu<'a>> {
    let mut vars = Vec::with_capacity_in(obj.len(), arena);
    for x in obj {
        vars.push(SnmpOid::try_from_in(x.as_ref(), arena)?);
    }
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
            // Build resulting dict
            let dict = PyDict::new(py);
            for var in resp.vars.iter() {
                match &var.value {
                    SnmpValue::Null
                    | SnmpValue::NoSuchObject
                    | SnmpValue::NoSuchInstance
                    | SnmpValue::EndOfMibView => continue,
                    _ => dict
                        .set_item(&var.oid, &var.value)
                        .map_err(|e| PyRuntimeError::new_err(e.to_string()))?,
                }
            }
            Ok(dict.as_any().to_owned())
        }
        SnmpPdu::Report(_) => Err(SnmpError::AuthenticationFailed.into()),
        _ => Err(SnmpError::InvalidPdu.into()),
    }
}
