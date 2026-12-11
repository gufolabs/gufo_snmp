// ------------------------------------------------------------------------
// Gufo SNMP: SnmpV2cClientSocket
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{
    snmpsocket::{SnmpSocket, with_buf},
    udp::{get_socket, recv_socket},
};
use crate::{
    ber::BerEncoder,
    buf::Buffer,
    error::SnmpError,
    reqid::RequestId,
    snmp::{
        msg::SnmpV2cMessage,
        op::{GetIter, OpGet, OpGetBulk, OpGetMany, OpGetNext, PyOp},
        pdu::SnmpPdu,
    },
};
use pyo3::{prelude::*, pybacked::PyBackedStr};
use socket2::Socket;
use std::os::fd::AsRawFd;

/// Python class wrapping socket implementation
#[pyclass]
pub struct SnmpV2cClientSocket {
    io: Socket,
    buf: Buffer,
    community: String,
    request_id: RequestId,
}

#[pymethods]
impl SnmpV2cClientSocket {
    /// Python constructor
    #[new]
    fn new(
        addr: String,
        community: String,
        tos: u32,
        send_buffer_size: usize,
        recv_buffer_size: usize,
        timeout_ns: u64,
    ) -> PyResult<Self> {
        Ok(Self {
            io: get_socket(addr, tos, send_buffer_size, recv_buffer_size, timeout_ns)?,
            buf: Buffer::default(),
            community,
            request_id: RequestId::default(),
        })
    }
    /// Get socket's file descriptor
    fn get_fd(&self) -> PyResult<i32> {
        Ok(self.io.as_raw_fd())
    }
    // .get()
    // Prepare send GET request with single oid and receive reply
    fn get(&mut self, py: Python, oid: PyBackedStr) -> PyResult<Py<PyAny>> {
        Self::send_and_recv::<OpGet, _>(self, oid, None, py)
    }
    // Prepare and send GET request with single oid
    fn send_get(&mut self, py: Python, oid: PyBackedStr) -> PyResult<()> {
        Self::send_request::<OpGet, _>(self, oid, py)
    }
    // Try to receive GETRESPONSE
    fn recv_get(&mut self, py: Python) -> PyResult<Py<PyAny>> {
        Self::recv_reply::<OpGet, _>(self, None, py)
    }
    // .get_many()
    // Prepare and send GET request with multiple oids and receive reply
    fn get_many(&mut self, py: Python, oids: Vec<PyBackedStr>) -> PyResult<Py<PyAny>> {
        Self::send_and_recv::<OpGetMany, _>(self, oids, None, py)
    }
    // Prepare and send GET request with multiple oids
    fn send_get_many(&mut self, py: Python, oids: Vec<PyBackedStr>) -> PyResult<()> {
        Self::send_request::<OpGetMany, _>(self, oids, py)
    }
    fn recv_get_many(&mut self, py: Python) -> PyResult<Py<PyAny>> {
        Self::recv_reply::<OpGetMany, _>(self, None, py)
    }
    // .get_next()
    fn get_next(&mut self, py: Python, iter: &mut GetIter) -> PyResult<Py<PyAny>> {
        let oid = iter.get_next_oid();
        Self::send_and_recv::<OpGetNext, _>(self, oid, Some(iter), py)
    }
    fn send_get_next(&mut self, py: Python, iter: &GetIter) -> PyResult<()> {
        let oid = iter.get_next_oid();
        Self::send_request::<OpGetNext, _>(self, oid, py)
    }
    fn recv_get_next(&mut self, py: Python, iter: &mut GetIter) -> PyResult<Py<PyAny>> {
        Self::recv_reply::<OpGetNext, _>(self, Some(iter), py)
    }
    // .get_bulk()
    fn get_bulk(&mut self, py: Python, iter: &mut GetIter) -> PyResult<Py<PyAny>> {
        Self::send_and_recv::<OpGetBulk, _>(
            self,
            (iter.get_next_oid(), iter.get_max_repetitions()),
            Some(iter),
            py,
        )
    }
    // Send GetBulk request according to iter
    fn send_get_bulk(&mut self, py: Python, iter: &GetIter) -> PyResult<()> {
        Self::send_request::<OpGetBulk, _>(
            self,
            (iter.get_next_oid(), iter.get_max_repetitions()),
            py,
        )
    }
    // Try to receive GETRESPONSE for GETBULK
    fn recv_get_bulk(&mut self, iter: &mut GetIter, py: Python) -> PyResult<Py<PyAny>> {
        Self::recv_reply::<OpGetBulk, _>(self, Some(iter), py)
    }
}

impl SnmpSocket for SnmpV2cClientSocket {
    fn get_request_id(&mut self) -> &mut RequestId {
        &mut self.request_id
    }

    fn _send_inner(&mut self, pdu: SnmpPdu) -> PyResult<()> {
        let Self {
            io, buf, community, ..
        } = self;
        with_buf(buf, |buf| -> PyResult<()> {
            let msg = SnmpV2cMessage {
                community: community.as_ref(),
                pdu,
            };
            msg.push_ber(buf)?;
            io.send(buf.data())
                .map_err(|e| SnmpError::SocketError(e.to_string()))?;
            Ok(())
        })
    }

    fn _recv_inner<'a, T, V>(&mut self, iter: Option<&mut GetIter>) -> PyResult<Py<PyAny>>
    where
        T: PyOp<'a, V>,
        V: 'a,
    {
        let Self {
            io,
            buf,
            community,
            request_id,
        } = self;
        // We can catch unwanted replies, so loop until
        // the reply matches
        with_buf(buf, |buf| -> PyResult<Py<PyAny>> {
            loop {
                let data = recv_socket(io, buf)?;
                // Decode message
                let msg = SnmpV2cMessage::try_from(data)?;
                // Check community and request id
                if msg.community != community.as_bytes() || !msg.pdu.check(request_id) {
                    continue;
                }
                // Convert to Python while the buffer is live
                return Python::attach(|py| T::to_python(&msg.pdu, iter, py).map(Into::into));
            }
        })
    }
}
