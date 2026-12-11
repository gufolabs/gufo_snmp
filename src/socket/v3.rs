// ------------------------------------------------------------------------
// Gufo SNMP: SnmpV3ClientSocket
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{
    snmpsocket::{with_buf, SnmpSocket},
    udp::{get_socket, recv_socket},
};
use crate::{
    auth::{AuthKey, SnmpAuth},
    ber::BerEncoder,
    buf::Buffer,
    error::SnmpError,
    privacy::{PrivKey, SnmpPriv},
    reqid::RequestId,
    snmp::{
        msg::v3::{MsgData, ScopedPdu, SnmpV3Message, UsmParameters},
        op::{GetIter, OpGet, OpGetBulk, OpGetMany, OpGetNext, OpRefresh, PyOp},
        pdu::SnmpPdu,
    },
};
use pyo3::types::PyBytes;
use pyo3::{prelude::*, pybacked::PyBackedStr};
use socket2::Socket;
use std::os::fd::AsRawFd;

/// Python class wrapping socket implementation
#[pyclass]
pub struct SnmpV3ClientSocket {
    io: Socket,
    buf: Buffer,
    engine_id: Vec<u8>,
    engine_boots: i64,
    engine_time: i64,
    user_name: String,
    auth_key: AuthKey,
    priv_key: PrivKey,
    msg_id: RequestId,
    request_id: RequestId,
}

const EMPTY: [u8; 0] = [];

#[pymethods]
impl SnmpV3ClientSocket {
    /// Python constructor
    #[allow(clippy::too_many_arguments)] // Internal interface
    #[new]
    fn new(
        addr: String,
        engine_id: Vec<u8>,
        user_name: String,
        auth_alg: u8,
        auth_key: &[u8],
        priv_alg: u8,
        priv_key: &[u8],
        tos: u32,
        send_buffer_size: usize,
        recv_buffer_size: usize,
        timeout_ns: u64,
    ) -> PyResult<Self> {
        // Auth key
        let mut auth = AuthKey::try_from(auth_alg)?;
        auth.as_key_type(auth_alg, auth_key, &engine_id)?;
        // Priv key
        let mut pk = PrivKey::try_from(priv_alg)?;
        if pk.has_priv() {
            // Localize key
            let mut pk_auth = AuthKey::try_from(auth_alg)?;
            pk_auth.as_key_type(priv_alg, priv_key, &engine_id)?;
            pk.as_localized(pk_auth.get_key())?;
        }
        //
        Ok(Self {
            io: get_socket(addr, tos, send_buffer_size, recv_buffer_size, timeout_ns)?,
            buf: Buffer::default(),
            engine_id,
            engine_boots: 0,
            engine_time: 0,
            user_name,
            auth_key: auth,
            priv_key: pk,
            msg_id: RequestId::default(),
            request_id: RequestId::default(),
        })
    }
    /// Change keys
    fn set_keys(
        &mut self,
        user_name: String,
        auth_alg: u8,
        auth_key: &[u8],
        priv_alg: u8,
        priv_key: &[u8],
    ) -> PyResult<()> {
        // Replace user
        self.user_name = user_name;
        // Auth key
        let mut auth = AuthKey::try_from(auth_alg)?;
        auth.as_key_type(auth_alg, auth_key, &self.engine_id)?;
        // Priv key
        let mut pk = PrivKey::try_from(priv_alg)?;
        if pk.has_priv() {
            // Localize key
            let mut pk_auth = AuthKey::try_from(auth_alg)?;
            pk_auth.as_key_type(priv_alg, priv_key, &self.engine_id)?;
            pk.as_localized(pk_auth.get_key())?;
        }
        self.auth_key = auth;
        self.priv_key = pk;
        Ok(())
    }
    /// Get socket's file descriptor
    fn get_fd(&self) -> PyResult<i32> {
        Ok(self.io.as_raw_fd())
    }
    /// Get engine id
    fn get_engine_id(&self, py: Python) -> PyResult<Py<PyAny>> {
        Ok(PyBytes::new(py, &self.engine_id).into())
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
    // Send GET+Report to adjust boots and time
    fn refresh(&mut self, py: Python) -> PyResult<Py<PyAny>> {
        Self::send_and_recv::<OpRefresh, _>(self, (), None, py)
    }
    //
    fn send_refresh(&mut self, py: Python) -> PyResult<()> {
        Self::send_request::<OpRefresh, _>(self, (), py)
    }
    //
    fn recv_refresh(&mut self, py: Python) -> PyResult<Py<PyAny>> {
        Self::recv_reply::<OpRefresh, _>(self, None, py)
    }
}

impl SnmpSocket for SnmpV3ClientSocket {
    fn get_request_id(&mut self) -> &mut RequestId {
        &mut self.request_id
    }

    fn _send_inner(&mut self, pdu: SnmpPdu) -> PyResult<()> {
        let Self {
            io,
            buf,
            engine_id,
            engine_boots,
            engine_time,
            user_name,
            auth_key,
            priv_key,
            msg_id,
            ..
        } = self;
        with_buf(buf, |buf| -> PyResult<()> {
            let flag_priv = priv_key.has_priv();
            let scoped_pdu = ScopedPdu {
                engine_id,
                pdu,
            };
            let (privacy_params, data) = if flag_priv {
                // Encrypted
                let (enc_data, privacy_params) = priv_key.encrypt(
                    &scoped_pdu,
                    *engine_boots as u32,
                    *engine_time as u32,
                )?;
                (privacy_params, MsgData::Encrypted(enc_data))
            } else {
                (EMPTY.as_ref(), MsgData::Plaintext(scoped_pdu))
            };
            // Prepare message
            let msg = SnmpV3Message {
                msg_id: msg_id.get_next(),
                flag_auth: auth_key.has_auth(),
                flag_priv,
                flag_report: true, // Some crazy boxes answer incorrectly if not set
                usm: UsmParameters {
                    engine_id,
                    engine_boots: *engine_boots,
                    engine_time: *engine_time,
                    user_name: user_name.as_ref(),
                    auth_params: auth_key.placeholder(),
                    privacy_params,
                },
                data,
            };
            // Serialize BER to buffer
            msg.push_ber(buf)?;
            // Apply auth
            let offset = buf.get_bookmark();
            auth_key.sign(buf.data_mut(), offset)?;
            // Send message
            io.send(buf.data())
                .map_err(|e| SnmpError::SocketError(e.to_string()))?;
            Ok(())
        })
    }

    fn _recv_inner<'a, T, V>(
        &mut self,
        iter: Option<&mut GetIter>,
    ) -> PyResult<Py<PyAny>>
    where
        T: PyOp<'a, V>,
        V: 'a,
    {
        let Self {
            io,
            buf,
            engine_id,
            engine_boots,
            engine_time,
            user_name,
            priv_key,
            msg_id,
            request_id,
            ..
        } = self;
        // We can catch unwanted replies, so loop until
        // the reply matches
        with_buf(buf, |buf| -> PyResult<Py<PyAny>> {
            loop {
                let data = recv_socket(io, buf)?;
                // Decode message
                let msg = SnmpV3Message::try_from(data)?;
                // Get and decode scoped pdu
                let scoped = match msg.data {
                    MsgData::Plaintext(x) => x,
                    MsgData::Encrypted(x) => match priv_key.decrypt(x, &msg.usm) {
                        Ok(x) => x,
                        Err(_) => continue, // Failed to decrypt
                    },
                };
                // Global header check
                if !(user_name.as_bytes() == msg.usm.user_name
                    && (engine_id.is_empty() || msg.usm.engine_id == engine_id.as_slice())
                    && msg_id.check(msg.msg_id)
                    && scoped.pdu.check(request_id))
                {
                    continue;
                }
                // Update engine parameters
                *engine_boots = msg.usm.engine_boots;
                *engine_time = msg.usm.engine_time;
                if engine_id.is_empty() {
                    // Auto-detect engine id
                    engine_id.extend_from_slice(msg.usm.engine_id);
                }
                // Convert to Python while the buffer is live
                return Python::attach(|py| T::to_python(&scoped.pdu, iter, py).map(Into::into));
            }
        })
    }
}
