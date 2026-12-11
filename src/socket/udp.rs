// ------------------------------------------------------------------------
// Gufo SNMP: UDP transport helpers
// ------------------------------------------------------------------------
// Copyright (C) 2026, Gufo Labs
// See LICENSE.md for details
// ------------------------------------------------------------------------

use crate::buf::Buffer;
use crate::error::{SnmpError, SnmpResult};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::time::Duration;

/// Create a connected UDP socket
pub(crate) fn get_socket(
    addr: String,
    tos: u32,
    send_buffer_size: usize,
    recv_buffer_size: usize,
    timeout_ns: u64,
) -> SnmpResult<Socket> {
    // Parse address
    let sock_addr = addr
        .parse()
        .map_err(|_| SnmpError::SocketError("invalid address".into()))?;
    // Detect the socket domain
    let domain = match sock_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    // Create internal socket
    let io = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| SnmpError::SocketError(e.to_string()))?;
    if timeout_ns > 0 {
        // Blocking mode
        io.set_read_timeout(Some(Duration::from_nanos(timeout_ns)))
            .map_err(|e| SnmpError::SocketError(e.to_string()))?;
    } else {
        // Mark socket as non-blocking
        io.set_nonblocking(true)
            .map_err(|e| SnmpError::SocketError(e.to_string()))?;
    }
    // Set ToS
    if tos > 0 {
        io.set_tos_v4(tos)
            .map_err(|e| SnmpError::SocketError(e.to_string()))?;
    }
    // Set buffers
    if send_buffer_size > 0 {
        set_send_buffer_size(&io, send_buffer_size)?;
    }
    if recv_buffer_size > 0 {
        set_recv_buffer_size(&io, recv_buffer_size)?;
    }
    // Make socket connected
    io.connect(&sock_addr.into())
        .map_err(|e| SnmpError::SocketError(e.to_string()))?;
    Ok(io)
}

/// Set internal socket's send buffer size
pub(crate) fn set_send_buffer_size(io: &Socket, size: usize) -> SnmpResult<()> {
    // @todo: get wmem_max limit on Linux
    let mut effective_size = size;
    while effective_size > 0 {
        if io.set_send_buffer_size(effective_size).is_ok() {
            return Ok(());
        }
        effective_size >>= 1;
    }
    Err(SnmpError::SocketError(
        "unable to set buffer size".into(),
    ))
}

/// Set internal socket's receive buffer size
pub(crate) fn set_recv_buffer_size(io: &Socket, size: usize) -> SnmpResult<()> {
    let mut effective_size = size;
    while effective_size > 0 {
        if io.set_recv_buffer_size(effective_size).is_ok() {
            return Ok(());
        }
        effective_size >>= 1;
    }
    Err(SnmpError::SocketError(
        "unable to set buffer size".into(),
    ))
}

/// Receive a datagram into the session buffer.
///
/// The receive path writes to the slab from its base pointer, so the
/// stack position is irrelevant here.
pub(crate) fn recv_socket<'a>(io: &mut Socket, buf: &'a mut Buffer) -> SnmpResult<&'a [u8]> {
    match io.recv(buf.as_mut()) {
        Ok(s) => Ok(buf.as_slice(s)),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Err(SnmpError::WouldBlock),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            Err(SnmpError::ConnectionRefused)
        }
        Err(e) => Err(SnmpError::SocketError(e.to_string())),
    }
}
