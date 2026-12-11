// ------------------------------------------------------------------------
// Gufo SNMP: Socket operations
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::buf::Buffer;
use crate::reqid::RequestId;
use crate::snmp::op::{GetIter, PyOp};
use crate::snmp::pdu::SnmpPdu;
use pyo3::prelude::*;

/// Run `f` on the session buffer.
///
/// The buffer is reset before the operation and after it (the trailing
/// reset also covers error paths). `Buffer` is a bump slab, so a reset
/// is a single pointer store and it does not touch the memory itself.
/// The closure must not return references into the buffer: the buffer
/// belongs to the currently running operation only.
pub(crate) fn with_buf<R>(buf: &mut Buffer, f: impl FnOnce(&mut Buffer) -> R) -> R {
    buf.reset();
    let r = f(buf);
    buf.reset();
    r
}

pub(crate) trait SnmpSocket
where
    Self: Send + Sync,
{
    fn get_request_id(&mut self) -> &mut RequestId;
    // Core send/recv implementations, one per protocol version.
    // Each of them works on the session-owned buffer via `with_buf`.
    fn _send_inner(&mut self, pdu: SnmpPdu) -> PyResult<()>;
    fn _recv_inner<'a, T, V>(&mut self, iter: Option<&mut GetIter>) -> PyResult<Py<PyAny>>
    where
        T: PyOp<'a, V>,
        V: 'a;
    // Send section with released GIL
    fn send_request<'a, T, V>(&mut self, req: V, py: Python) -> PyResult<()>
    where
        T: PyOp<'a, V>,
        V: 'a,
    {
        // Parse python arguments, under GIL
        let request_id = self.get_request_id().get_next();
        let pdu = T::from_python(req, request_id)?;
        // Release GIL
        py.detach(|| self._send_inner(pdu))
    }

    fn recv_reply<'a, T, V>(
        &mut self,
        iter: Option<&mut GetIter>,
        py: Python,
    ) -> PyResult<Py<PyAny>>
    where
        T: PyOp<'a, V>,
        V: 'a,
    {
        py.detach(|| self._recv_inner::<T, V>(iter))
    }

    fn send_and_recv<'a, T, V>(
        &mut self,
        req: V,
        iter: Option<&mut GetIter>,
        py: Python,
    ) -> PyResult<Py<PyAny>>
    where
        T: PyOp<'a, V>,
        V: 'a,
    {
        let request_id = self.get_request_id().get_next();
        let pdu = T::from_python(req, request_id)?;
        py.detach(|| {
            self._send_inner(pdu)?;
            self._recv_inner::<T, V>(iter)
        })
    }
}
