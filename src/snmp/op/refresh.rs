// ------------------------------------------------------------------------
// Gufo SNMP: Get+Report operation
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{GetIter, PyOp};
use crate::snmp::get::SnmpGet;
use crate::snmp::msg::SnmpPdu;
use pyo3::{prelude::*, types::PyNone};

pub struct OpRefresh;

impl PyOp<()> for OpRefresh {
    // Obj is ()
    fn from_python(_obj: (), request_id: i64) -> PyResult<SnmpPdu<'static>> {
        Ok(SnmpPdu::GetRequest(SnmpGet {
            request_id,
            vars: vec![],
        }))
    }
    fn to_python<'py>(
        _pdu: &SnmpPdu,
        _iter: Option<&mut GetIter>,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, PyAny>> {
        Ok(PyNone::get(py).as_any().to_owned())
    }
}
