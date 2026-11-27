# MPCC over Unix domain sockets — v0.1 (experimental, simulation only)

Implementations: Python `physical_protocols.unix_transport` (with
`LifecycleServer.serve_unix` and `ObservationReceiver.serve_unix`) and Rust
`mpcc_quic::uds`. Both serve the same MRP lifecycle and MSP stream semantics
as the mTLS and QUIC transports and share their SQLite formats.

## When to use it
Co-located processes on one host (a model runtime and a robot-side bridge on
the same machine, for example). Nothing leaves the host, so there is no TLS;
identity comes from the kernel instead of a certificate.

## Identity and authentication
1. At accept time the server reads the peer's credentials from the kernel
   (`SO_PEERCRED` on Linux; Rust also supports `getpeereid` platforms through
   tokio). Payloads never carry identity.
2. The peer's effective UID must be in an explicit allowlist
   (`UnixPeerPolicy`); otherwise the socket closes before any frame is read.
3. The policy identity is `unix-uid:<uid>`. Grants, ledger rows, MSP stream
   grants and revocation use that string exactly like a certificate
   fingerprint. The prefix keeps it disjoint from 64-hex-digit fingerprints,
   so a UID identity can never satisfy a certificate grant or own a
   certificate's commands, and vice versa.
4. Python fails closed (refuses every connection) on platforms without
   `SO_PEERCRED`; an unset credential (pid 0) is also refused.

## Socket file
- Created with mode `0600` (umask `0177` during `bind`, then an explicit `chmod`).
- The parent directory must be owned by the server's user (or root) and not
  group- or world-writable, so another user cannot swap the path.
- A stale socket at the path is replaced; a regular file or symlink is
  refused, never removed. Abstract-namespace and over-long (>107 byte) paths
  are refused.
- Closing the server removes the path only if it is still the inode the
  server created.

File mode and peer credentials are independent layers: tests show a foreign
UID is blocked by the file mode, and is still refused by credentials when the
file mode is deliberately opened to `0666`.

## Framing and bounds
MPCC v0.1 frames back to back on one stream socket. The header is validated
before the payload is allocated (max 1 MiB). Each read has a 5-second timeout.

- **MRP lifecycle:** up to 32 `submit`/`status`/`cancel` requests per
  connection, envelopes exactly as in [mrp-lifecycle-v0.1](mrp-lifecycle-v0.1.md).
  Each request gets one `ACTION_RESULT` reply `{"command_id","state"}`. Any
  rejection (unknown UID, revoked identity, capability, replayed or expired
  command, malformed frame or envelope) closes the connection with no reply.
- **MSP observations:** up to 1024 `OBSERVATION` frames per connection, no
  replies. The first rejected frame (no grant, wrong sensor, replayed
  sequence, timestamp regression, revoked publisher) closes the connection;
  frames accepted before it stay accepted. Sequence/timestamp high-water marks
  persist across reconnects and restarts.

## Verification
- `tests/test_unix_transport.py`: lifecycle, restart recovery, replay after
  restart, UID allowlist, revocation, request bound, framing abuse, file mode
  and cleanup, foreign-UID refusal (as root, by file mode and by
  credentials), MSP streams with restart, path safety.
- `rust/quic/tests/uds_lifecycle.rs`: the same lifecycle, MSP and path cases in Rust.
- `tests/test_rust_unix_interop.py`: a Python client drives the Rust server,
  then a Rust client drives the Python server on the same socket path and
  ledger, then back to Rust.

## Limitations
- UID is the identity: every process of an allowed user is the same peer.
  Isolate the robot bridge under its own UID.
- No per-process (PID/executable) binding; PIDs can be reused.
- Linux is the only platform exercised. Shared memory is not implemented.
- Simulation only; no actuator integration or safety supervision.
