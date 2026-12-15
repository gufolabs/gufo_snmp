# Agent Notes -- gufo_snmp

## Identity

- PyPI package, BSD-3-Clause, part of Gufo Stack (gufolabs).
- GitHub: https://github.com/gufolabs/gufo_snmp/
- Docs: https://docs.gufolabs.com/gufo_snmp/ (MkDocs Material)

## What it is

Accelerated Python SNMP client: async and sync `SnmpSession` over a Rust core that does BER parsing and socket I/O (PyO3, native `gufo.snmp._fast` module).

- SNMP v1/v2c/v3; USM with MD5, SHA-1, SHA-224/256/384/512 auth and DES, AES-128/192/256 privacy; Blumenthal and Cisco/Reeder key expansion.
- Zero-copy BER parsing, built-in rate limiting, full Python typing, `gufo-snmp` CLI.

## File map

```
src/               Rust core -> gufo.snmp._fast
  ber/             X.690 subset: one file per type + header.rs
  snmp/
    pdu/           PDU structures + tag constants (mod.rs)
    op/            get, getbulk, getiter, getnext, getmany, refresh
    msg/           v1, v2c, v3 (usm, scoped, data)
    iter.rs, value.rs, mod.rs
  socket/          udp.rs, v1.rs, v2c.rs, v3.rs, session.rs
  auth/            USM digests + key expansion (digest, blumenthal, cisco)
  privacy/         des, aes (cfb-mode)
  buf/             buffer, arena, pool
src/gufo/snmp/     Python API
  aio/client.py    async SnmpSession (hot path)
  sync/client.py   sync SnmpSession
  user.py, policer.py, cli.py, snmpd.py, utils.py
tests/             pytest suite (snmp_async, snmp_sync, cli, user, policer, fast, docs, ci)
```

## API design

- Same constructor signature for both variants; `user=None` -> v2c, `user` set -> v3. `fetch()` -> `getbulk()` (v2c+) or `getnext()` (v1).
- Rate limiting: `limit_rps=` or a manual `policer=`.
- SNMPv3 deferred auth: when `engine_id` is not given, the first data call sends a REPORT to discover the engine (two packets total), then localizes keys. Handled by the `_deferred_user` pattern in both clients.

## Gotchas

- Async and sync sessions are separate packages with identical signatures — do not mix imports (`gufo.snmp.aio` vs `gufo.snmp.sync`).
- Timeout units differ: sync passes nanoseconds to the Rust socket; async uses float seconds.
- PDU tag constants live in `src/snmp/pdu/mod.rs`; SET_REQUEST and TRAP are not implemented (commented out).

## Dev environment

Everything runs through the devcontainer wrapper — direct `pip`, `pytest`, `ruff`, `mypy` calls outside it will fail (no venv, wrong Python):

```bash
# Format after the edits — write only minimal formatting sufficient for syntactic correctness, the formatters fix the rest.
./scripts/run-dev ruff format src/ tests/
./scripts/run-dev cargo fmt

# Then the gates, all must pass before every commit.
./scripts/run-dev ruff check src/ tests/
./scripts/run-dev ruff format --check src/ tests/
./scripts/run-dev mypy src/
./scripts/run-dev pytest -v
./scripts/run-dev pytest --cov --cov-branch --cov-report=xml
./scripts/run-dev cargo check
./scripts/run-dev cargo clippy --all-targets -- -D warnings
./scripts/run-dev cargo fmt --check
```

- Build: `pip install -e ".[build]"`; release builds via `tools/build/build-many.sh` / `build-linux.sh`.
- On macOS `cargo test --lib` cannot link Python (pyo3 `extension-module`); the test binary must not use pyo3 GIL functions.

## Conventions

- Python style: double quotes, Google-style docstrings, mypy strict + ruff type lints (exact settings live in `pyproject.toml`).
- Every Python/Rust file starts with a banner header: `Gufo SNMP: <what>` + `Copyright (C) 2023-<yy>, Gufo Labs` (e.g. `2023-26`). When touching a file, the end year in its banner must be the last two digits of the current year.
- Commits: single-line imperative title (<=100 chars); prefix with the subsystem when the change concerns one (`int: ...`, `oid: ...`, `auth: ...`). No body — the PR description is written separately.
- CHANGELOG: one `### Changed` section per version; performance and non-functional changes go there, not under a separate heading.
- Markdown: never hard-wrap paragraphs or list items — each paragraph and each list item is a single line; only code blocks and tables use explicit line breaks.

## CI

- `tests.yml` — pytest version matrix + darwin + rust-test, per push/PR.
- `package.yml` — PyPI builds; `build-docs.yml` — docs; `security.yml` — scanning.
- Codecov for coverage. Known flake: the run can be cancelled at ~10 min; `gh run rerun --failed` is the fix.
