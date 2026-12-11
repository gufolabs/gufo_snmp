// ------------------------------------------------------------------------
// Gufo SNMP: Python interface for requests and reply
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

pub mod get;
pub mod getbulk;
pub mod getiter;
pub mod getmany;
pub mod getnext;
pub mod refresh;

use super::msg::SnmpPdu;
pub use get::OpGet;
pub use getbulk::OpGetBulk;
pub use getiter::GetIter;
pub use getmany::OpGetMany;
pub use getnext::OpGetNext;
use pyo3::prelude::*;
pub use refresh::OpRefresh;

/// Python object conversion for a single operation.
///
/// `from_python` builds an owned request PDU: the request varbinds
/// are always owned (`Cow::Owned`), so the returned PDU is `'static`
/// and no Python-side borrow leaks into the socket signature.
pub trait PyOp<T> {
    fn from_python(obj: T, request_id: i64) -> PyResult<SnmpPdu<'static>>;
    fn to_python<'py>(
        pdu: &SnmpPdu,
        iter: Option<&mut GetIter>,
        py: Python<'py>,
    ) -> PyResult<Bound<'py, PyAny>>;
}
