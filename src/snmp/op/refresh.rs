// ------------------------------------------------------------------------
// Gufo SNMP: Get+Report operation
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::buf::Arena;
use crate::snmp::iter::GetIter;
use crate::snmp::msg::SnmpPdu;
use crate::snmp::pdu::get::SnmpGet;
use pyo3::{prelude::*, types::PyNone};

// Obj is (). No varbinds, so nothing is allocated
// in the arena (an empty vector never touches memory).
pub(crate) fn from_py<'a>(_obj: (), request_id: i64, arena: &'a Arena) -> PyResult<SnmpPdu<'a>> {
    Ok(SnmpPdu::GetRequest(SnmpGet {
        request_id,
        vars: Vec::new_in(arena),
    }))
}

pub(crate) fn to_py<'py>(
    _pdu: &SnmpPdu,
    _iter: Option<&mut GetIter>,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(PyNone::get(py).as_any().to_owned())
}
