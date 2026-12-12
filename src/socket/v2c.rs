// ------------------------------------------------------------------------
// Gufo SNMP: SnmpV2cClientSocket
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{
    snmpsocket::{SnmpSocket, ToPy, recv_reply, send_and_recv, send_request, with_buf},
    udp::{get_socket, recv_socket},
};
use crate::{
    ber::BerEncoder,
    buf::{Arena, Buffer},
    error::SnmpError,
    reqid::RequestId,
    snmp::{
        msg::SnmpV2cMessage,
        op::{GetIter, get, getbulk, getmany, getnext},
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
    arena: Arena,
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
            arena: Arena::default(),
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
        let request_id = self.get_request_id().get_next();
        send_and_recv(self, py, request_id, oid, None, get::from_py, get::to_py)
    }
    // Prepare and send GET request with single oid
    fn send_get(&mut self, py: Python, oid: PyBackedStr) -> PyResult<()> {
        let request_id = self.get_request_id().get_next();
        send_request(self, py, request_id, oid, get::from_py)
    }
    // Try to receive GETRESPONSE
    fn recv_get(&mut self, py: Python) -> PyResult<Py<PyAny>> {
        recv_reply(self, py, None, get::to_py)
    }
    // .get_many()
    // Prepare and send GET request with multiple oids and receive reply
    fn get_many(&mut self, py: Python, oids: Vec<PyBackedStr>) -> PyResult<Py<PyAny>> {
        let request_id = self.get_request_id().get_next();
        send_and_recv(
            self,
            py,
            request_id,
            oids,
            None,
            getmany::from_py,
            getmany::to_py,
        )
    }
    // Prepare and send GET request with multiple oids
    fn send_get_many(&mut self, py: Python, oids: Vec<PyBackedStr>) -> PyResult<()> {
        let request_id = self.get_request_id().get_next();
        send_request(self, py, request_id, oids, getmany::from_py)
    }
    fn recv_get_many(&mut self, py: Python) -> PyResult<Py<PyAny>> {
        recv_reply(self, py, None, getmany::to_py)
    }
    // .get_next()
    fn get_next(&mut self, py: Python, iter: &mut GetIter) -> PyResult<Py<PyAny>> {
        let oid = iter.get_next_oid();
        let request_id = self.get_request_id().get_next();
        send_and_recv(
            self,
            py,
            request_id,
            oid,
            Some(iter),
            getnext::from_py,
            getnext::to_py,
        )
    }
    fn send_get_next(&mut self, py: Python, iter: &GetIter) -> PyResult<()> {
        let oid = iter.get_next_oid();
        let request_id = self.get_request_id().get_next();
        send_request(self, py, request_id, oid, getnext::from_py)
    }
    fn recv_get_next(&mut self, py: Python, iter: &mut GetIter) -> PyResult<Py<PyAny>> {
        recv_reply(self, py, Some(iter), getnext::to_py)
    }
    // .get_bulk()
    fn get_bulk(&mut self, py: Python, iter: &mut GetIter) -> PyResult<Py<PyAny>> {
        let request_id = self.get_request_id().get_next();
        send_and_recv(
            self,
            py,
            request_id,
            (iter.get_next_oid(), iter.get_max_repetitions()),
            Some(iter),
            getbulk::from_py,
            getbulk::to_py,
        )
    }
    // Send GetBulk request according to iter
    fn send_get_bulk(&mut self, py: Python, iter: &GetIter) -> PyResult<()> {
        let request_id = self.get_request_id().get_next();
        send_request(
            self,
            py,
            request_id,
            (iter.get_next_oid(), iter.get_max_repetitions()),
            getbulk::from_py,
        )
    }
    // Try to receive GETRESPONSE for GETBULK
    fn recv_get_bulk(&mut self, iter: &mut GetIter, py: Python) -> PyResult<Py<PyAny>> {
        recv_reply(self, py, Some(iter), getbulk::to_py)
    }
}

impl SnmpSocket for SnmpV2cClientSocket {
    fn get_request_id(&mut self) -> &mut RequestId {
        &mut self.request_id
    }

    fn _send_inner(&mut self, pdu: SnmpPdu) -> PyResult<()> {
        let Self {
            io,
            buf,
            arena,
            community,
            ..
        } = self;
        with_buf(buf, arena, |buf, _arena| -> PyResult<()> {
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

    fn _recv_inner(&mut self, iter: Option<&mut GetIter>, to_py: ToPy) -> PyResult<Py<PyAny>> {
        let Self {
            io,
            buf,
            arena,
            community,
            request_id,
        } = self;
        // We can catch unwanted replies, so loop until
        // the reply matches
        with_buf(buf, arena, |buf, arena| -> PyResult<Py<PyAny>> {
            loop {
                let data = recv_socket(io, buf)?;
                // Decode message
                let msg = SnmpV2cMessage::try_from_in(data, arena)?;
                // Check community and request id
                if msg.community != community.as_bytes() || !msg.pdu.check(request_id) {
                    // Foreign datagram: its decoded varbinds
                    // occupy the arena, and the loop decodes
                    // the next datagram into the same epoch.
                    // Reclaim them (`msg` drops here; `Vec`
                    // deallocation is a no-op).
                    arena.reset();
                    continue;
                }
                // Convert to Python while the buffer is live
                return Python::attach(|py| to_py(&msg.pdu, iter, py).map(Into::into));
            }
        })
    }
}
