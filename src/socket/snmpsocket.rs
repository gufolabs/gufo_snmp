// ------------------------------------------------------------------------
// Gufo SNMP: Socket operations
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::buf::{Arena, Buffer};
use crate::reqid::RequestId;
use crate::snmp::op::GetIter;
use crate::snmp::pdu::SnmpPdu;
use pyo3::prelude::*;

/// Type of the request-PDU builder, one per operation module.
///
/// `from_py` works on already-extracted owned arguments
/// (PyBackedStr owns its bytes), so it does not need the GIL and
/// safely runs in the detached section. It parses OIDs and the
/// varbind list into the session arena, so the returned PDU
/// borrows the arena and must not outlive the operation.
pub(crate) type FromPy<T> = fn(T, i64, &Arena) -> PyResult<SnmpPdu<'_>>;

/// Type of the response-to-Python converter, one per operation module.
///
/// The converter runs under the GIL (re-acquired inside `_recv_inner`);
/// it is a plain function pointer, so no generics and no captures.
pub(crate) type ToPy = for<'p, 'd, 'i> fn(
    &'d SnmpPdu,
    Option<&'i mut GetIter>,
    Python<'p>,
) -> PyResult<Bound<'p, PyAny>>;

/// Run `f` on the session buffer and arena.
///
/// Both are reset before the operation and after it (the trailing
/// reset also covers error paths). `Buffer` is a bump slab and
/// `Arena` a bump arena, so a reset is a single cursor store and
/// does not touch the memory itself. The closure must not return
/// references into the buffer or the arena: they belong to the
/// currently running operation only. The arena backs per-operation
/// allocations (request OIDs and varbind lists, decoded response
/// varbinds and normalized OIDs), so each operation frees its
/// scratch memory by the trailing `Arena::reset` instead of a
/// heap `free` per allocation.
pub(crate) fn with_buf<R>(
    buf: &mut Buffer,
    arena: &Arena,
    f: impl FnOnce(&mut Buffer, &Arena) -> R,
) -> R {
    buf.reset();
    arena.reset();
    let r = f(buf, arena);
    buf.reset();
    arena.reset();
    r
}

/// A session socket for a specific SNMP protocol version.
///
/// `Self` is `Send` because `py.detach` moves the `&mut` borrow
/// into the detached section. All methods take `&mut self`, so
/// no `Sync` is required.
pub trait SnmpSocket
where
    Self: Send,
{
    fn get_request_id(&mut self) -> &mut RequestId;
    // Build the request PDU with `from_py` (on the session arena),
    // encode it into the session buffer and send the datagram.
    // Each implementation works on the session-owned buffer and
    // arena via `with_buf`.
    fn _send_inner<T>(&mut self, request_id: i64, req: T, from_py: FromPy<T>) -> PyResult<()>
    where
        T: Send;
    // Receive, decode and validate a response, then convert it to a
    // Python object via `to_py` (called under the GIL).
    fn _recv_inner(&mut self, iter: Option<&mut GetIter>, to_py: ToPy) -> PyResult<Py<PyAny>>;
}

/// Send a request built by `from_py` with the GIL released.
pub(crate) fn send_request<S, T>(
    sock: &mut S,
    py: Python,
    request_id: i64,
    req: T,
    from_py: FromPy<T>,
) -> PyResult<()>
where
    S: SnmpSocket,
    T: Send,
{
    py.detach(|| sock._send_inner(request_id, req, from_py))
}

/// Receive and convert a response with the GIL released.
pub(crate) fn recv_reply<S>(
    sock: &mut S,
    py: Python,
    iter: Option<&mut GetIter>,
    to_py: ToPy,
) -> PyResult<Py<PyAny>>
where
    S: SnmpSocket,
{
    py.detach(|| sock._recv_inner(iter, to_py))
}

/// Send a request and then receive and convert the reply,
/// all with the GIL released.
pub(crate) fn send_and_recv<S, T>(
    sock: &mut S,
    py: Python,
    request_id: i64,
    req: T,
    iter: Option<&mut GetIter>,
    from_py: FromPy<T>,
    to_py: ToPy,
) -> PyResult<Py<PyAny>>
where
    S: SnmpSocket,
    T: Send,
{
    py.detach(|| {
        sock._send_inner(request_id, req, from_py)?;
        sock._recv_inner(iter, to_py)
    })
}
