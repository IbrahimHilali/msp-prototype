# Experimental Rust QUIC/TLS 1.3 transport

Source: `rust/quic` (`mpcc-quic` crate).

## Design
- Quinn QUIC transport with rustls TLS 1.3 and ALPN `mpcc/0.1`.
- Server validates client certificates against configured CA roots; client validates server chain and requested DNS hostname. No insecure certificate verifier.
- Peer identity is SHA-256 of the leaf certificate returned by the established authenticated QUIC connection.
- Exact `(certificate fingerprint, action, target)` grants; no user-supplied identity accepted.
- QUIC stream carries exactly one MPCC v0.1 frame; max 1 MiB payload, header validated before allocation, 5-second handshake and IO timeouts.
- One concurrent bidirectional stream and no unidirectional streams or datagram receive buffer; 0-RTT early data disabled.
- Experimental server bind is loopback-only.
- `handle_simulated_action` validates JSON action `{"name":"inspect","target":"sim-room"}`, verifies certificate identity and exact grant, then responds with `simulated-only` on a new stream. **No actuator integration**.

## Build
```sh
cargo test --manifest-path rust/quic/Cargo.toml --all-targets
cargo clippy --manifest-path rust/quic/Cargo.toml --all-targets -- -D warnings
```

## Verification and limitations
**The crate has been pushed but has not yet been compiled or exercised in a real QUIC handshake in this session.** The CI job is configured but its result has not been observed. Real QUIC integration tests, negative untrusted-peer/hostname/capability tests, Rust/Python transport interoperability, and replay-safe command envelopes remain outstanding. The existing SQLite replay ledger belongs to the separate Python TLS/TCP reference and is **not wired into Rust QUIC**. No physical actuation, production deployment, revocation, key rotation, hard real-time guarantees or independent safety supervisor.
