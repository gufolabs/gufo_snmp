// ------------------------------------------------------------------------
// Gufo SNMP: Python interface for requests and reply
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

//! One module per SNMP PDU flavor.
//!
//! Every operation module exposes two plain functions:
//!
//! * `from_py(obj, request_id) -> SnmpPdu<'static>` -- build an owned
//!   request PDU from already-extracted Python arguments. Request
//!   varbinds are always owned, so the PDU can safely outlive the GIL
//!   window and the Python borrow.
//! * `to_py(pdu, iter, py) -> Bound<PyAny>` -- convert a decoded response
//!   PDU to a Python object (called under the GIL).
//!
//! No trait, no generics: the shared send/recv loops in
//! `crate::socket::snmpsocket` take these as function pointers.

pub mod get;
pub mod getbulk;
pub mod getiter;
pub mod getmany;
pub mod getnext;
pub mod refresh;

pub use getiter::GetIter;
