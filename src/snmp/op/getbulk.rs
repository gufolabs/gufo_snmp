// ------------------------------------------------------------------------
// Gufo SNMP: GetBulk operation
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::ber::SnmpOid;
use crate::buf::Arena;
use crate::error::SnmpError;
use crate::snmp::iter::GetIter;
use crate::snmp::iter::NextReq;
use crate::snmp::msg::SnmpPdu;
use crate::snmp::pdu::getbulk::SnmpGetBulk;
use crate::snmp::value::SnmpValue;
use pyo3::{
    exceptions::{PyRuntimeError, PyStopAsyncIteration, PyValueError},
    prelude::*,
    types::{PyList, PyTuple},
};

// obj is a NextReq snapshot (next OID + max_repetitions),
// copied from the iterator without any allocation.
pub(crate) fn from_py<'a>(
    obj: NextReq,
    request_id: i64,
    arena: &'a Arena,
) -> PyResult<SnmpPdu<'a>> {
    let oid = SnmpOid::from_bytes_in(obj.oid(), arena)?;
    let mut vars = Vec::with_capacity_in(1, arena);
    vars.push(oid);
    Ok(SnmpPdu::GetBulkRequest(SnmpGetBulk {
        request_id,
        non_repeaters: 0,
        max_repetitions: obj.max_repetitions(),
        vars,
    }))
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
            if resp.vars.is_empty() {
                return Err(PyStopAsyncIteration::new_err("stop"));
            }
            let list = PyList::empty(py);
            for var in resp.vars.iter() {
                match &var.value {
                    SnmpValue::Null
                    | SnmpValue::NoSuchObject
                    | SnmpValue::NoSuchInstance
                    | SnmpValue::EndOfMibView => continue,
                    _ => {
                        // Check if we can continue
                        if !b_iter.set_next_oid(&var.oid) {
                            let _ = list.append(py.None());
                            break;
                        }
                        // Append to list
                        let oid = var.oid.to_pystring(py)?;
                        let value = var.value.into_pyobject(py)?;
                        let tuple = PyTuple::new(py, [oid, value])?;
                        list.append(tuple)
                            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?
                    }
                }
            }
            if list.is_empty() {
                return Err(PyStopAsyncIteration::new_err("stop"));
            }
            Ok(list.as_any().to_owned())
        }
        SnmpPdu::Report(_) => Err(SnmpError::AuthenticationFailed.into()),
        _ => Err(SnmpError::InvalidPdu.into()),
    }
}
