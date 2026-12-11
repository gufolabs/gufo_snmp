// ------------------------------------------------------------------------
// Gufo SNMP: Get+Report operation
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::GetIter;
use crate::snmp::get::SnmpGet;
use crate::snmp::msg::SnmpPdu;
use pyo3::{prelude::*, types::PyNone};

// Obj is ()
pub(crate) fn from_py(_obj: (), request_id: i64) -> PyResult<SnmpPdu<'static>> {
    Ok(SnmpPdu::GetRequest(SnmpGet {
        request_id,
        vars: vec![],
    }))
}

pub(crate) fn to_py<'py>(
    _pdu: &SnmpPdu,
    _iter: Option<&mut GetIter>,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(PyNone::get(py).as_any().to_owned())
}
