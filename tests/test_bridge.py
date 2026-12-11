# ---------------------------------------------------------------------
# Gufo SNMP: Python-Rust bridge cost benchmarks
# ---------------------------------------------------------------------
# Copyright (C) 2023-26, Gufo Labs
# See LICENSE.md for details
# ---------------------------------------------------------------------

"""
Benchmark the Python to Rust transition cost.

The v3 constructor pays for argument marshalling, UDP socket
creation, and the RFC 3414 1 MB password derivation. These
benchmarks pin each part down so regressions are visible.
"""

# Python modules
from typing import Any, Protocol

# Gufo Labs modules
from gufo.snmp._fast import SnmpV1ClientSocket, SnmpV3ClientSocket


class _Benchmark(Protocol):
    """
    pytest-benchmark fixture contract.

    The library ships no py.typed marker, so the fixture is
    typed by the minimal call interface only.
    """

    def __call__(self, func: Any, *args: Any, **kwargs: Any) -> Any: ...


ENGINE_ID = b"\x80\x00\x1f\x88\x04\x32\x37\x67\x53\x38\x36\x74\x64"


def test_bridge_call(benchmark: _Benchmark) -> None:
    """Minimal bridge call: one method, one int return."""
    sock = SnmpV1ClientSocket("127.0.0.1:161", "public", 0, 0, 0, 0)
    benchmark(sock.get_fd)


def test_bridge_v1_init(benchmark: _Benchmark) -> None:
    """v1 constructor: marshalling plus UDP socket, no keys.

    The cheapest possible v1 constructor call.
    """
    benchmark(SnmpV1ClientSocket, "127.0.0.1:161", "public", 0, 0, 0, 0)


def test_bridge_v3_init(benchmark: _Benchmark) -> None:
    """v3 constructor: full setup path.

    Argument marshalling plus UDP socket creation plus
    RFC 3414 key derivation (1 MB password hashing for
    auth and priv keys).
    """
    benchmark(
        SnmpV3ClientSocket,
        "127.0.0.1:161",
        ENGINE_ID,
        "user",
        1,
        0,
        b"password",
        2,
        0,
        b"passphrase",
        0,
        0,
        4096,
        4096,
        500_000_000,
    )


def test_bridge_v3_set_keys(benchmark: _Benchmark) -> None:
    """Deferred key setup on an existing socket.

    Same marshalling and key derivation as the
    constructor.
    """
    sock = SnmpV3ClientSocket(
        "127.0.0.1:161",
        ENGINE_ID,
        "",
        0,
        0,
        b"",
        0,
        0,
        b"",
        0,
        0,
        4096,
        4096,
        500_000_000,
    )
    benchmark(
        sock.set_keys,
        "user",
        1,
        0,
        b"password",
        2,
        0,
        b"passphrase",
        0,
    )
