---
hide:
    - navigation
---
# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

To see unreleased changes, please see the [CHANGELOG on the main branch guide](https://github.com/gufolabs/gufo_snmp/blob/main/CHANGELOG.md).

## 0.14.0 - 2026-12-15

### Added

* Python 3.15 support.
* Support for the ENUMERATED (tag 10) value type: the ordinal is returned as a Python `int`.

### Changed

* Rewrote the negative INTEGER encoder: the multi-step complement arithmetic is replaced by a direct two's-complement byte emission. The old algorithm also silently corrupted values whose magnitude fell in the bands (127 · 2^(8k), 128 · 2^(8k)) for k = 1..=7, e.g. `-32767` was encoded as the single octet `0x81` (−127), and it panicked on `i64::MIN` (negation overflow in debug builds, shift overflow otherwise).
* The decimal rendering of OID sub-identifiers now emits 4-digit chunks (division by 10000) instead of one division per digit, roughly halving the integer division count in the dotted-OID output path.
* Rewrote the dotted-decimal OID parser as a single-pass byte scan, replacing per-arc `str::split` + `parse` machinery: the request-encoding path no longer does per-arc allocations and generic validation, and now also rejects leading zeros and trailing dots.
* The HMAC inner/outer pads (RFC 2104) are now precomputed once at key setup and reused for every signed message, instead of being rebuilt on each sign (SNMPv3 auth path).
* Bumped Rust to 1.100.1.
* The dotted form of an OID is now rendered with direct decimal digit emission instead of the `std::fmt` formatting machinery, roughly tripling the OID-to-string conversion speed in the `getnext`/`getbulk` response path. The renderer also validates sub-identifiers against the 2^32 - 1 bound and rejects truncated base-128 sequences.
* Bumped PyO3 to 0.30.
* Hot-path scratch memory (request OIDs and response varbind lists) is allocated from a per-session arena allocator, eliminating per-allocation heap traffic and reducing allocator pressure.

### Fixed

* Fixed silent corruption when encoding OIDs with an out-of-range first arc: a first arc above 2 or a second arc above 39 was clamped to a silently wrong encoding (e.g. `9.0` was encoded as `6.0`). Per X.690 8.19 the first sub-identifier is 0-2 and the second 0-39; such OIDs are now rejected with an error.
* Fixed parsing of REAL values in SNMP responses: the decoder was passed the full TLV instead of the content octets, so any non-empty REAL value failed to decode.
* Fixed the binary REAL decoder: a scaling factor of 0 (multiplier 1) was wrongly rejected, and exponents were read with the wrong offset.
* Fixed the binary REAL exponent handling: exponent-format field `10` read a 4-octet exponent instead of 3, the variable-length format (`11`, octet count in the second contents octet) was rejected, and the two's-complement exponent was not sign-extended from the field width, so fractional REALs (negative exponents) decoded to wildly wrong values. Also restored base field `01` to base 8 per X.690 8.5.7.2.
* Fixed the REAL decoder contents bounding: the decimal field and the binary mantissa were read past the TLV contents octets into the following varbinds, failing the whole response (decimal) or producing a wrong value and a debug-build panic (binary). The mantissa is now accepted at any length, and NR1 decimal integers beyond 32-bit range are decoded with `f64` rounding.
* Hardened BER parsing against malformed input: truncated long-form tags, truncated long-form lengths, indefinite-length encodings, empty varbind sequences, and truncated binary REAL encodings now return a clean error instead of panicking.
* Fixed a potential integer overflow when encoding OIDs whose combined first arc exceeds 255 (e.g. `6.16`); such values now raise an error instead of panicking (debug) or producing a corrupted encoding (release).
* Fixed the BIT STRING decoder: a 10-octet value triggered a usize underflow, an unused-bits octet of 64 or more triggered a shift overflow (both panics), and the decoder read past the value's content into following varbinds. All three now return a clean error or the correct value.
* Fixed the integer-family decoders (INTEGER, COUNTER32, GAUGE32, COUNTER64, UINTEGER32, TIMETICKS): content longer than the value's width was silently truncated to a wrong value instead of being rejected, and a full-width negative INTEGER (e.g. `i64::MIN`) overflowed the sign shift. Over-length content now raises an error.
* Expanded the malformed-input test suite: every BER value decoder and the PDU parsers (GET, GETBULK, GETRESPONSE) now have regression tests for truncated, over-length, wrong-tag, and otherwise corrupt encodings, in addition to the existing header/OID/REAL coverage.

### Removed

* Python 3.10 support.

## 0.13.0 - 2026-09-22

### Breaking changes

* `gufo.snmp.sync_client` has been renamed to `gufo.snmp.sync`.
* `gufo.snmp.async_client` has been renamed to `gufo.snmp.aio`.
* `SnmpSession` is no longer exported from `gufo.snmp`. Import it directly from `gufo.snmp.aio`.

### Fixed

* #64 - BUG: IPv6 requires bracketed address in Gufo

### Added

* AES-192 and AES-256 privacy algorithms.
* SHA-224, SHA-256, SHA-384, and SHA-512 auth algorithms.
* Blumenthal and Cisco/Reeder key expansion schemes.

### Changed

* Prefer Homebrew-installed snmpd on macOS when available.
* `Snmpd` path parameter is `Path` instead of `str`.

### Removed

* Python 3.9 support.

### Infrastructure

* Rust 1.98.1
* mypy 2.1.0
* ruff 0.15.18

## 0.12.0 - 2026-04-13

### Changed

* Raise SnmpAuthError when error status set to proper code.

### Changed

* Raise SnmpAuthError when error status set to proper code.

### Infrastructure

* Rust 1.94.1
* PyO3 0.28

## 0.11.0 - 2025-12-30

### Added

* BIT STRING support

### Removed

* manylinux2014 builds

### Infrastructure

* Rust 1.92

## 0.10.0 - 2025-10-17

### Added

* Python 3.14 support.
* gufo-snmp command utility.

### Infrastructure

* Use python:3.14-slim-trixie for devcontainer.
* devcontainer: Setup python tests.
* Ruff 0.14.0
* Mypy 1.18.2
* Pytest 8.4.2
* IPython 9.6.0
* Codecov integration.
* socket2 0.6
* nom 0.8

## 0.9.1 - 2025-09-23

### Fixed

* MacOS wheels uploading

## 0.9.0 - 2025-09-23

### Added

* MacOS ARM64 binary wheels.

### Security

* Install security updates during devcontainer build.
* Use python:3.13-slim-trixie as base for devcontainer.

### Infrastructure

* Rust 1.90.0
* PyO3 0.26
* Codecov integration.

## 0.8.4 - 2025-08-29

### Infrastructure

* Move dependencies to pyproject.toml

## 0.8.3 - 2025-07-21

### Changed

* SNMPv3: Always set REPORT flag for improved compatibility with wierd implementations.

## 0.8.2 - 2025-07-21

### Fixed

* Bug-per-bug compatibility with Net-SNMP: Fill encryption padding with padding length.

## 0.8.1 - 2025-07-18

### Fixed

* Fixed DES privacy padding in SNMP v3.

## 0.8.0 - 2025-04-15

### Added

* Benchmarks.
* Enable PGO on productive builds.

### Changed

* Change OID internal format, reduce memory allocations.
* Optimized internal ObjectId processing.

### Infrastructure

* Ruff 0.11.2
* Rust 1.86.0
* PyO3 0.24
* mkdocs-material 9.6.11

## 0.7.1 - 2025-03-23

### Added

* LTO is switched on.

### Fixed

* #17: Fix premature end of getbulk.

## 0.7.0 - 2025-03-05

### Added

* Musl and ARM64 binary wheels

### Changed

* Massive internals refactoring caused by moving to a new PyO3 API.

### Infrastructure

* Rust 1.85.0
* Rust edition 2024
* PyO3 0.23

## 0.6.0 - 2024-11-06

### Fixed

* Fix [#16][#16]: SNMPv3 requests not works with Mikrotik RouterOS devices.
* Fix [#15][#15]: sync client not releasing Python GIL on blocking operations.

### Added

* Python 3.13 binary wheels.

### Changed

* Dropping support of Python 3.8
* Massive refactoring of internals to support PyO3 0.22 and to remove duplicated code.
* Use reusable buffers pool insead of allocating buffer along with each socket.

### Infrastructure

* Rust 1.82.0
* mypy 1.13.0
* Ruff 0.7.2
* pytest 8.3.3
* coverage 7.6.4
* mkdocs-material 9.5.44
* Black formatter replaced by Ruff.

## 0.5.2 - 2024-07-30

### Added
* `SnmpAuthError` is exposed to `gufo.snmp` root module.

### Infrastructure

* Rust 1.80.0

## 0.5.1 - 2024-02-28

### Added
* Pack rust benchmarks into sdist.

### Infrastructure
* Rust 1.76.0
* Remove `setup.py` file.

## 0.5.0 - 2024-02-02

### Added
* Synchronous SNMP client.
* `Snmpd`: `verbose` option.

### Changed
* Improved password to master key translation performance: ~35%.
* Optimized SNMPv3 message signing.
* Examples split to sync and async versions.

### Fixed
* Default key type for auth keys set to Password.

## 0.4.0 - 2024-01-29

### Added
* SNMP v3 support.
* Snmpd.engine_id property.
* Tests for all SNMP versions.

## 0.3.0 - 2024-01-10

### Added

* Python 3.12 builds
* Optimized performance (measured L.A. reduction in 1.5 times)

### Changed

* docs: Fancy front page
* Build on GLibc 2.28 rather than on 2.24

### Infrastructure

* devcontainer: Move `settings` to the `customisations.vscode.settings`
* docs: mkdocs-material 9.2.3
* Rust 1.75.0
* PyO3 0.20
* socket2 0.5
* devcontainer: Use Python 3.12

## 0.2.0 - 2023-02-27

### Added

* docs: Benchmarks
* SnmpSession `policer` and `limit_rps` parameters
  for query rate limiting.

### Changed

* Improve BER decoder performance:

  * BER Header: ~18%
  * Typical Get Response: ~25%
  * Object Identifier: ~46%

### Infrastructure

* Iai benchmarks
* `fmt-iai.py` tool

## 0.1.1 - 2023-02-17

### Fixed

* Fix SnmpSession allow_bulk handling.
* Fix [#1][#1]: Getting FileNotFoundError exception if multiple instances
  of SnmpSession were previously used.

### Infrastructure

* Rust 1.67.1
* Ruff 0.0.246
* Criterion Benchmarks

## 0.1.0 - 2023-02-02

### Added

* Initial implementation

[#1]: https://github.com/gufolabs/gufo_snmp/issues/1
[#15]: https://github.com/gufolabs/gufo_snmp/issues/16
[#16]: https://github.com/gufolabs/gufo_snmp/issues/16
