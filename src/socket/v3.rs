// ------------------------------------------------------------------------
// Gufo SNMP: SnmpV3ClientSocket
// ------------------------------------------------------------------------
// Copyright (C) 2023-26, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use super::{
    snmpsocket::{SnmpSocket, ToPy, recv_reply, send_and_recv, send_request, with_buf},
    udp::{get_socket, recv_socket},
};
use crate::{
    auth::{AuthAlgo, AuthKey, KeyExpansion, KeyType, expand_blumenthal, expand_cisco},
    ber::BerEncoder,
    buf::{Arena, Buffer},
    error::{SnmpError, SnmpResult},
    privacy::PrivKey,
    reqid::RequestId,
    snmp::{
        msg::v3::{MsgData, ScopedPdu, SnmpV3Message, UsmParameters},
        op::{GetIter, get, getbulk, getmany, getnext, refresh},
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
    arena: Arena,
    engine_id: Vec<u8>,
    engine_boots: i64,
    engine_time: i64,
    user_name: String,
    auth_key: Option<AuthKey>,
    priv_key: PrivKey,
    msg_id: RequestId,
    request_id: RequestId,
}

const EMPTY: [u8; 0] = [];

// Build the auth key, or None for no auth
fn make_auth_key(
    alg: u8,
    key_type: u8,
    key: &[u8],
    engine_id: &[u8],
) -> SnmpResult<Option<AuthKey>> {
    if alg == 0 {
        return Ok(None);
    }
    let algo = AuthAlgo::try_from(alg)?;
    let kt = KeyType::try_from(key_type)?;
    Ok(Some(AuthKey::new(algo, kt, key, engine_id)?))
}

// Derive the privacy key material from the auth algorithm.
// The raw key is converted to the localized form, then expanded
// when the privacy key needs more material than the auth key
// provides.
fn priv_material<'a>(
    algo: AuthAlgo,
    key_type: KeyType,
    key: &[u8],
    expansion: KeyExpansion,
    engine_id: &[u8],
    out: &'a mut [u8; 64],
) -> SnmpResult<&'a [u8]> {
    let ks = algo.key_size();
    match key_type {
        KeyType::Password => {
            let mut master = [0u8; 64];
            algo.password_to_master(key, &mut master[..ks]);
            algo.localize(&master[..ks], engine_id, &mut out[..ks]);
        }
        KeyType::Master => algo.localize(key, engine_id, &mut out[..ks]),
        KeyType::Localized => {
            if key.len() < ks {
                return Err(SnmpError::InvalidKey);
            }
            out[..ks].copy_from_slice(&key[..ks]);
        }
    }
    // No expansion needed
    if expansion == KeyExpansion::None || ks >= 32 {
        return Ok(&out[..ks]);
    }
    let mut expanded = [0u8; 32];
    if expansion == KeyExpansion::Cisco && key_type == KeyType::Localized {
        // Legacy behavior: Cisco does not expand localized keys
        expanded[..ks].copy_from_slice(&out[..ks]);
    } else if expansion == KeyExpansion::Blumenthal {
        expand_blumenthal(algo, &out[..ks], &mut expanded);
    } else {
        expand_cisco(algo, &out[..ks], engine_id, &mut expanded);
    }
    out[..32].copy_from_slice(&expanded);
    Ok(&out[..32])
}

// Build the privacy key
fn make_priv_key(
    alg: u8,
    key_type: u8,
    key: &[u8],
    expansion: u8,
    engine_id: &[u8],
    auth: Option<&AuthKey>,
) -> SnmpResult<PrivKey> {
    let mut pk = PrivKey::new(alg)?;
    if pk.has_priv() {
        let Some(auth) = auth else {
            return Err(SnmpError::InvalidKey);
        };
        let kt = KeyType::try_from(key_type)?;
        let exp = KeyExpansion::try_from(expansion)?;
        let mut out = [0u8; 64];
        let material = priv_material(auth.algo(), kt, key, exp, engine_id, &mut out)?;
        pk.as_localized(material)?;
    }
    Ok(pk)
}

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
        auth_key_type: u8,
        auth_key: &[u8],
        priv_alg: u8,
        priv_key_type: u8,
        priv_key: &[u8],
        expansion: u8,
        tos: u32,
        send_buffer_size: usize,
        recv_buffer_size: usize,
        timeout_ns: u64,
    ) -> PyResult<Self> {
        let auth = make_auth_key(auth_alg, auth_key_type, auth_key, &engine_id)?;
        let pk = make_priv_key(
            priv_alg,
            priv_key_type,
            priv_key,
            expansion,
            &engine_id,
            auth.as_ref(),
        )?;
        //
        Ok(Self {
            io: get_socket(addr, tos, send_buffer_size, recv_buffer_size, timeout_ns)?,
            buf: Buffer::default(),
            arena: Arena::default(),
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
    #[allow(clippy::too_many_arguments)]
    fn set_keys(
        &mut self,
        user_name: String,
        auth_alg: u8,
        auth_key_type: u8,
        auth_key: &[u8],
        priv_alg: u8,
        priv_key_type: u8,
        priv_key: &[u8],
        expansion: u8,
    ) -> PyResult<()> {
        // Replace user
        self.user_name = user_name;
        // Set keys
        let auth = make_auth_key(auth_alg, auth_key_type, auth_key, &self.engine_id)?;
        let pk = make_priv_key(
            priv_alg,
            priv_key_type,
            priv_key,
            expansion,
            &self.engine_id,
            auth.as_ref(),
        )?;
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
    // Send GET+Report to adjust boots and time
    fn refresh(&mut self, py: Python) -> PyResult<Py<PyAny>> {
        let request_id = self.get_request_id().get_next();
        send_and_recv(
            self,
            py,
            request_id,
            (),
            None,
            refresh::from_py,
            refresh::to_py,
        )
    }
    //
    fn send_refresh(&mut self, py: Python) -> PyResult<()> {
        let request_id = self.get_request_id().get_next();
        send_request(self, py, request_id, (), refresh::from_py)
    }
    //
    fn recv_refresh(&mut self, py: Python) -> PyResult<Py<PyAny>> {
        recv_reply(self, py, None, refresh::to_py)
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
            arena,
            engine_id,
            engine_boots,
            engine_time,
            user_name,
            auth_key,
            priv_key,
            msg_id,
            ..
        } = self;
        with_buf(buf, arena, |buf, _arena| -> PyResult<()> {
            let flag_priv = priv_key.has_priv();
            let scoped_pdu = ScopedPdu { engine_id, pdu };
            // Scratch for encryption: the session buffer must
            // stay free for the message serialization
            let mut enc = Buffer::default();
            let (privacy_params, data) = if flag_priv {
                // Encrypted
                let (enc_data, privacy_params) = priv_key.encrypt(
                    &scoped_pdu,
                    *engine_boots as u32,
                    *engine_time as u32,
                    &mut enc,
                )?;
                (privacy_params, MsgData::Encrypted(enc_data))
            } else {
                (EMPTY.as_ref(), MsgData::Plaintext(scoped_pdu))
            };
            // Prepare message
            let msg = SnmpV3Message {
                msg_id: msg_id.get_next(),
                flag_auth: auth_key.is_some(),
                flag_priv,
                flag_report: true, // Some crazy boxes answer incorrectly if not set
                usm: UsmParameters {
                    engine_id,
                    engine_boots: *engine_boots,
                    engine_time: *engine_time,
                    user_name: user_name.as_ref(),
                    auth_params: auth_key
                        .as_ref()
                        .map(|k| k.placeholder())
                        .unwrap_or(EMPTY.as_ref()),
                    privacy_params,
                },
                data,
            };
            // Serialize BER to buffer
            msg.push_ber(buf)?;
            // Apply auth
            let offset = buf.get_bookmark();
            if let Some(k) = auth_key {
                k.sign(buf.data_mut(), offset)?;
            }
            // Send message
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
        with_buf(buf, arena, |buf, arena| -> PyResult<Py<PyAny>> {
            loop {
                let data = recv_socket(io, buf)?;
                // Decode message
                let msg = SnmpV3Message::try_from_in(data, arena)?;
                // Scratch for decryption: the main buffer is busy
                // with the received packet
                let mut dec = Buffer::default();
                // Get and decode scoped pdu
                let scoped = match msg.data {
                    MsgData::Plaintext(x) => x,
                    MsgData::Encrypted(x) => match priv_key.decrypt(x, &msg.usm, &mut dec, arena) {
                        Ok(x) => x,
                        Err(_) => {
                            // Failed to decrypt: a foreign or
                            // corrupted datagram. Reclaim its
                            // decoded varbinds from the arena
                            // before decoding the next one.
                            arena.reset();
                            continue;
                        }
                    },
                };
                // Global header check
                if !(user_name.as_bytes() == msg.usm.user_name
                    && (engine_id.is_empty() || msg.usm.engine_id == engine_id.as_slice())
                    && msg_id.check(msg.msg_id)
                    && scoped.pdu.check(request_id))
                {
                    // Foreign datagram: reclaim its decoded
                    // varbinds from the arena before decoding
                    // the next one (`msg` drops here; `Vec`
                    // deallocation is a no-op).
                    arena.reset();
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
                return Python::attach(|py| to_py(&scoped.pdu, iter, py).map(Into::into));
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &[u8] = b"maplesyrup";
    const ENGINE: [u8; 13] = [128, 0, 31, 136, 4, 50, 55, 103, 83, 56, 54, 116, 104];

    #[test]
    fn test_make_auth_key() {
        // No auth
        assert!(make_auth_key(0, 0, b"", &ENGINE).unwrap().is_none());
        // MD5 password
        let key = make_auth_key(1, 0, PASSWORD, &ENGINE).unwrap().unwrap();
        let expected = [
            169, 167, 14, 64, 159, 136, 195, 22, 229, 5, 175, 148, 248, 41, 153, 0,
        ];
        assert_eq!(key.key(), &expected);
        // Invalid alg
        assert!(make_auth_key(5, 0, PASSWORD, &ENGINE).is_err());
        // Invalid key type
        assert!(make_auth_key(1, 3, PASSWORD, &ENGINE).is_err());
    }

    #[test]
    fn test_priv_material_none() {
        let mut out = [0u8; 64];
        let material = priv_material(
            AuthAlgo::Md5,
            KeyType::Password,
            PASSWORD,
            KeyExpansion::None,
            &ENGINE,
            &mut out,
        )
        .unwrap();
        let expected = [
            169, 167, 14, 64, 159, 136, 195, 22, 229, 5, 175, 148, 248, 41, 153, 0,
        ];
        assert_eq!(material, &expected);
    }

    #[test]
    fn test_priv_material_blumenthal() {
        let mut out = [0u8; 64];
        let material = priv_material(
            AuthAlgo::Md5,
            KeyType::Password,
            PASSWORD,
            KeyExpansion::Blumenthal,
            &ENGINE,
            &mut out,
        )
        .unwrap();
        let expected = [
            169, 167, 14, 64, 159, 136, 195, 22, 229, 5, 175, 148, 248, 41, 153, 0, 52, 20, 123,
            62, 37, 14, 228, 245, 164, 216, 42, 82, 39, 203, 41, 89,
        ];
        assert_eq!(material, &expected);
    }

    #[test]
    fn test_priv_material_cisco_localized() {
        let mut out = [0u8; 64];
        let key = [
            169, 167, 14, 64, 159, 136, 195, 22, 229, 5, 175, 148, 248, 41, 153, 0,
        ];
        let material = priv_material(
            AuthAlgo::Md5,
            KeyType::Localized,
            &key,
            KeyExpansion::Cisco,
            &ENGINE,
            &mut out,
        )
        .unwrap();
        // Legacy behavior: localized Cisco key is not expanded,
        // padded to 32 bytes with zeros
        let mut expected = [0u8; 32];
        expected[..16].copy_from_slice(&key);
        assert_eq!(material, &expected);
        // Short localized key
        let mut out = [0u8; 64];
        assert!(
            priv_material(
                AuthAlgo::Md5,
                KeyType::Localized,
                b"short",
                KeyExpansion::None,
                &ENGINE,
                &mut out
            )
            .is_err()
        );
    }
}
